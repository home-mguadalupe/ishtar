// Which rule a connection hits, in an NSG or an Azure Firewall.
//
// A test answers true, false or null: null when the snapshot can't tell, e.g. whether an address
// is in the service tag "Storage", or which IP a name has. Nothing is guessed: when a rule that
// may match would change the answer, the answer is that it is not known.
const { parseRange, contains, overlaps, isPrivate, isPublic, portsInclude } = require('./net');
const { addressesOf, lastName } = require('./model');

const and = (...v) => (v.includes(false) ? false : v.includes(null) ? null : true);
const or = (v) => (v.includes(true) ? true : v.includes(null) ? null : false);
const ANY = new Set(['*', '0.0.0.0/0', '::/0', 'any']);
const isAny = (s) => ANY.has(String(s).toLowerCase());

// Whether `end` is in the VirtualNetwork tag as seen from `subnet`. The tag is more than the VNet: also
// its peers, what is behind its gateway and the prefixes of the route table of the subnet. With a
// 0.0.0.0/0 route, that is everything.
function inVirtualNetwork(end, subnet) {
  if (end.unknown) return null;
  const v = subnet.vnet;
  const routes = (subnet.table?.routes || []).map((r) => parseRange(r.prefix)).filter(Boolean);
  if (!end.range) return routes.some((r) => r.lo === 0n && r.v === 4) ? true : false;
  const peers = v.peerings.filter((p) => p.state === 'Connected');
  const known = [...v.ranges, ...peers.flatMap((p) => p.prefixes.map(parseRange).filter(Boolean)), ...routes,
    ...v.gateways.flatMap((g) => g.prefixes).map(parseRange).filter(Boolean)];
  if (known.some((r) => contains(r, end.range))) return true;
  if (known.some((r) => overlaps(r, end.range))) return null; // a part of the range
  // What the gateway learns over BGP is not in the configuration.
  return isPrivate(end.range) && (v.gateways.length || v.vwan || peers.some((p) => p.useRemoteGateways)) ? null : false;
}

// The answer for the whole range: null when only a part of it is in.
const within = (r, range) => (contains(r, range) ? true : overlaps(r, range) ? null : false);

// end: { range } for an IP or a network, { fqdn } for a name, or { unknown } for an address that an
// appliance on the way may have put there.
function addressTest(end, text, subnet) {
  const s = String(text);
  if (s === '*' || /^any$/i.test(s)) return true;
  const r = parseRange(s);
  if (r) {
    if (!end.range) return s === '0.0.0.0/0' ? true : null;
    return within(r, end.range);
  }
  if (end.unknown) return null;
  const tag = s.toLowerCase();
  if (tag === 'virtualnetwork') return subnet ? inVirtualNetwork(end, subnet) : null;
  if (tag === 'azureloadbalancer') return !!end.range && contains(parseRange('168.63.129.16'), end.range);
  if (tag === 'internet') {
    if (end.range && !isPublic(end.range)) return false;
    const inside = subnet ? inVirtualNetwork(end, subnet) : false;
    return inside === null ? null : !inside;
  }
  if (tag.startsWith('/subscriptions/')) return null; // an IP group that is not in the snapshot
  return end.range && !isPublic(end.range) ? false : null; // any other service tag has public addresses
}

const protocolTest = (list, protocol) => list.some((p) => p === '*' || /^any$/i.test(p) || p.toLowerCase() === protocol);
const portTest = (ports, t) => (t.protocol === 'icmp' ? ports.some((p) => p === '*') || !ports.length : portsInclude(ports, t.port));

// The first rule that matches for certain, and those before it that may match: `maybe` has the ones that
// would change the answer, `passed` all of them.
function firstMatch(rules, test, action) {
  const maybe = [];
  for (const r of rules) {
    const hit = test(r);
    if (hit === null) maybe.push(r);
    if (hit !== true) continue;
    const other = maybe.filter((x) => action(x) !== action(r));
    return other.length ? { verdict: 'unknown', rule: r, maybe: other, passed: maybe } : { verdict: action(r), rule: r, maybe: [], passed: maybe };
  }
  const other = maybe.filter((x) => action(x) !== 'deny');
  return { verdict: other.length ? 'unknown' : 'deny', rule: null, maybe: other, passed: maybe };
}

// t: { src, dst, protocol, port }. src and dst can have `asgs`, the application security groups of their NIC.
function nsgTest(t, subnet) {
  const side = (end, list, asgs) => or([...list.map((a) => addressTest(end, a, subnet)), ...asgs.map((a) => (end.asgs || []).includes(a))]);
  return (r) => and(protocolTest([r.protocol], t.protocol), portTest(r.ports, t), side(t.src, r.src, r.srcAsgs), side(t.dst, r.dst, r.dstAsgs));
}
const evalNsg = (nsg, direction, t, subnet) => firstMatch(nsg.rules.filter((r) => r.direction === direction), nsgTest(t, subnet), (r) => r.access.toLowerCase());
// Every rule for this protocol and port, in order, with whether it matches: [{ rule, hit }].
function nsgRules(nsg, direction, t, subnet) {
  const test = nsgTest(t, subnet);
  return nsg.rules.filter((r) => r.direction === direction && protocolTest([r.protocol], t.protocol) && portTest(r.ports, t)).map((rule) => ({ rule, hit: test(rule) }));
}

const wild = (pattern, name) => {
  const p = pattern.toLowerCase();
  if (p === '*') return true;
  return p.startsWith('*') ? name.endsWith(p.slice(1)) : p === name;
};
// Names against the destination of the connection.
function nameTest(end, names) {
  if (!names.length) return false;
  if (names.includes('*')) return true;
  if (!end.fqdn) return isPrivate(end.range) || isPublic(end.range) ? null : false;
  return names.some((n) => wild(n, end.fqdn));
}

const APP_PORT = { http: 80, https: 443, mssql: 1433 };

function firewallTest(m, t) {
  const src = (r) => or(addressesOf(m, r.src, r.srcGroups).map((a) => addressTest(t.src, a)));
  return (r) => {
    if (r.kind === 'network') {
      const dst = or([...addressesOf(m, r.dst, r.dstGroups).map((a) => addressTest(t.dst, a)), nameTest(t.dst, r.fqdns)]);
      return and(protocolTest(r.protocols, t.protocol), portTest(r.ports, t), src(r), dst);
    }
    if (t.protocol !== 'tcp') return false;
    const port = r.protocols.some((p, i) => Number(r.ports[i] || APP_PORT[p.toLowerCase()]) === t.port);
    const dst = or([nameTest(t.dst, r.fqdns), ...(r.urls.length || r.fqdnTags.length || r.webCategories.length ? [null] : [])]);
    return and(port, src(r), dst);
  };
}
// Azure Firewall: network rules, then application rules, then everything is denied. (DNAT: evalNat.)
function evalFirewall(m, fw, t) {
  if (fw.unknownRules) return { verdict: 'unknown', rule: null, maybe: [], note: 'Its rules are in a firewall policy that is not in the snapshot.' };
  return firstMatch(fw.rules.filter((r) => r.kind !== 'nat'), firewallTest(m, t), (r) => r.action.toLowerCase());
}
// The rules that match or may match, in order: [{ rule, hit }]. The others are too many to list.
function firewallRules(m, fw, t) {
  if (fw.unknownRules) return [];
  const test = firewallTest(m, t);
  return fw.rules.filter((r) => r.kind !== 'nat').map((rule) => ({ rule, hit: test(rule) })).filter((x) => x.hit !== false);
}

// The DNAT rule for a connection to an address of the firewall itself.
function evalNat(m, fw, t) {
  if (fw.unknownRules) return { verdict: 'unknown', rule: null, maybe: [], note: 'Its rules are in a firewall policy that is not in the snapshot.' };
  const test = (r) => and(protocolTest(r.protocols, t.protocol), portTest(r.ports, t),
    or(addressesOf(m, r.src, r.srcGroups).map((a) => addressTest(t.src, a))), or(r.dst.map((a) => addressTest(t.dst, a))));
  return firstMatch(fw.rules.filter((r) => r.kind === 'nat'), test, () => 'allow');
}

const label = (r) => [r.group, r.collection, r.name].filter(Boolean).join(' › ') || lastName(r.owner);

module.exports = { evalNsg, nsgRules, evalFirewall, firewallRules, evalNat, addressTest, isAny, label };

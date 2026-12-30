// Traffic check: the way a connection takes through Azure, and what allows or stops it there.
// NSGs, routes and Azure Firewall rules are worked out from the snapshot; nothing is sent.
// The answer is followed back too: NSGs and firewalls let it through because they saw the connection,
// so what counts there is which way it goes. What the snapshot can't tell is never allowed or blocked.
const net = require('node:net');
const { parseRange, contains, overlaps, isPrivate, isPublic } = require('./net');
const { evalNsg, nsgRules, evalFirewall, firewallRules, evalNat, label } = require('./match');
const { route, nextHop, crossing, gatewayVnet, tunnels } = require('./routes');

const MAX_CONNECTIONS = 20;
const MAX_PATHS = 20; // shown for one connection, when an address is in several VNets
const MAX_TRIED = 400;
const bad = (message) => Object.assign(new Error(message), { status: 400 });

// A network, as one end that is outside Azure: { range }, or null when the text is not one.
function parseNetwork(m, text, what) {
  if (!/^[\da-f.:]+\/\d{1,3}$/i.test(text)) return null;
  const range = parseRange(text);
  if (!range) throw bad(`${what}: ${text} is not a network`);
  if (range.lo === range.hi) return { range };
  if (!isPrivate(range) && !isPublic(range)) throw bad(`${what}: ${text} has both private and public addresses; check them apart`);
  const inside = m.vnets.find((v) => v.ranges.some((r) => overlaps(r, range)));
  if (inside) throw bad(`${what}: ${text} has addresses of ${inside.name}. Only the end outside Azure can be a network: enter one address`);
  const pip = m.publicIps.find((p) => p.ip && contains(range, parseRange(p.ip)));
  if (pip) throw bad(`${what}: ${text} has the public IP ${pip.name}. Only the end outside Azure can be a network: enter one address`);
  return { range, network: true };
}

function parseTraffic(m, b) {
  // "10.1.2.3/32" is one address.
  const clean = (v) => String(v ?? '').trim().replace(/^([\d.]+)\/32$|^([\da-f:.]+)\/128$/i, '$1$2');
  const source = clean(b.source), destination = clean(b.destination).toLowerCase().replace(/\.$/, '');
  const [from, to] = [parseNetwork(m, source, 'Source'), parseNetwork(m, destination, 'Destination')];
  if (from && to) throw bad('Only one end can be a network: enter one address at the other');
  if (!from && (!net.isIP(source) || source.includes('%'))) throw bad('Source: enter one IP address, e.g. 10.1.2.3, or a network outside Azure');
  const isName = /^(?=.{3,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(destination);
  if (!to && (!net.isIP(destination) || destination.includes('%')) && !isName) throw bad('Destination: enter one IP address or a name, e.g. 10.1.2.3 or example.com, or a network outside Azure');
  const src = from || { range: parseRange(source) }, dst = to || (isName ? { fqdn: destination } : { range: parseRange(destination) });
  if (!isName && src.range.v !== dst.range.v) throw bad('Source and destination must both be IPv4 or both IPv6');
  const protocol = String(b.protocol || '').toLowerCase();
  if (!['tcp', 'udp', 'icmp'].includes(protocol)) throw bad('Protocol must be TCP, UDP or ICMP');
  const text = String(b.port ?? '').trim();
  const port = protocol === 'icmp' ? null : Number(text);
  if (port !== null && (!/^\d{1,5}$/.test(text) || port < 1 || port > 65535)) throw bad('Port must be a number from 1 to 65535');
  return { source, destination, protocol, port, src, dst };
}

const ruleInfo = (r) => r && (r.kind ? { name: label(r), action: r.action, kind: r.kind, policy: r.ownerName, priority: r.priority,
  src: [...r.src, ...r.srcGroups.map((g) => `IP group ${g.split('/').at(-1)}`)], dst: [...r.dst, ...r.dstGroups.map((g) => `IP group ${g.split('/').at(-1)}`), ...r.fqdns, ...r.urls, ...r.fqdnTags, ...r.webCategories],
  protocols: r.protocols, ports: r.ports }
  : { name: r.name, action: r.access, priority: r.priority, src: [...r.src, ...r.srcAsgs.map((g) => `ASG ${g.split('/').at(-1)}`)], dst: [...r.dst, ...r.dstAsgs.map((g) => `ASG ${g.split('/').at(-1)}`)],
    protocols: [r.protocol], ports: r.ports, isDefault: r.isDefault });

// Everywhere an address is: [{ subnet, nic, config }]. Without a NIC it is only known to be in the
// range of a subnet; as a source that only counts when no NIC has it.
function placesOf(m, range, isSource) {
  const found = m.places.filter((p) => p.range && contains(p.range, range) && p.config.subnet).map((p) => ({ subnet: p.config.subnet, nic: p.nic, config: p.config }));
  if (isSource && found.length) return found;
  const seen = new Set(found.map((x) => x.subnet.vnet));
  return [...found, ...m.subnets.filter((s) => !seen.has(s.vnet) && s.ranges.some((r) => contains(r, range))).map((subnet) => ({ subnet, nic: null, config: null }))];
}

const UNKNOWN = { unknown: true }; // the source, after something that may have changed it
const NO_ADDRESS = { range: null, fqdn: 'unknown.invalid' }; // a public address that is not known
const FORWARDING = 'IP forwarding is off on this NIC, so Azure drops what is not for its own address';

// The address that what a firewall sends out itself comes from: any one of its subnet.
const ownAddress = (fw) => { const range = fw.subnet?.ranges[0] || parseRange(fw.privateIp); return range ? { range } : UNKNOWN; };

// Whether a firewall puts its own address as the source of what `r`, its answer, lets through. It
// always does for application rules, and for network rules when the destination is not private.
function changesSource(fw, r, dst) {
  const byNetwork = () => {
    if (!dst.range) return true;
    if (!fw.keepsSource) return null;
    const { ranges, learns } = fw.keepsSource;
    if (ranges.some((x) => contains(x, dst.range))) return false;
    return learns || ranges.some((x) => overlaps(x, dst.range)) ? null : true;
  };
  const answers = [r.rule, ...(r.passed || [])].filter((x) => x && /^allow$/i.test(x.action)).map((x) => (x.kind === 'application' ? true : byNetwork()));
  return answers.length && answers.every((x) => x === answers[0]) ? answers[0] : null;
}

// One way of reading a connection: from `src` to `dst`, places in the snapshot or null when outside.
function follow(m, t, src, dst) {
  const steps = [];
  const notes = new Set();
  const hops = { there: [], back: [] };
  let way = 'there';
  let doubt = false; // it may not come this way, or not with this source
  let misrouted = false; // it goes to another VNet that has the same addresses
  let ways = [];
  let links = []; // the connections of the gateway that can carry it
  let reached = false; // it got to the destination, though an NSG there may still stop it

  const step = (stage, name, verdict, text, { firm, ...extra } = {}) => {
    const soft = verdict === 'deny' && doubt && !firm;
    steps.push({ way, hop: Math.max(0, hops[way].length - 1), stage, name, verdict: soft ? 'unknown' : verdict, text: soft ? `${text} (but it is not certain that it comes this way)` : text, ...extra });
    return steps.at(-1).verdict;
  };
  const hop = (kind, name, id) => { const l = hops[way]; if (!l.length || l.at(-1).kind !== kind || l.at(-1).name !== name || l.at(-1).id !== id) l.push({ kind, name, id }); };
  // One end of the connection, also when both are in the same VNet.
  const endHop = (x) => hops[way].push({ kind: 'VNet', name: x.subnet.vnet.name, id: x.subnet.vnet.id });
  const done = () => {
    const verdict = steps.some((s) => s.verdict === 'deny') ? 'deny' : steps.some((s) => s.verdict === 'unknown') ? 'unknown' : 'allow';
    return { verdict, misrouted, steps, notes: [...notes], hops, ways, links, reached, ends: { src: endOf(src, t.source), dst: endOf(dst, t.destination) }, from: src ? where(src) : 'Outside Azure', to: dst ? where(dst) : 'Outside Azure' };
  };
  // A rule set's answer as a step.
  const judge = (stage, name, r, none, id, extra) => step(stage, name, r.verdict,
    r.note || (r.verdict === 'unknown' ? `May match ${r.maybe.map((x) => (x.kind ? label(x) : x.name)).slice(0, 3).join(', ')}${r.maybe.length > 3 ? '…' : ''}: the snapshot can't tell. ${r.rule ? `Otherwise it hits ${r.rule.kind ? label(r.rule) : r.rule.name}.` : 'Otherwise it is denied.'}`
      : r.rule ? `${r.verdict === 'allow' ? 'Allowed' : 'Denied'} by ${r.rule.kind ? label(r.rule) : r.rule.name}` : none), { rule: ruleInfo(r.rule), id, ...extra });
  // The answer for every source the connection may have by now.
  const forAnySource = (flow, evaluate) => {
    const [first, ...others] = [flow.src, ...(flow.others || [])].map((s) => evaluate({ ...flow, src: s }));
    return others.every((r) => r.verdict === first.verdict) ? first
      : { ...first, verdict: 'unknown', note: 'It depends on the source address: whether something on the way puts its own there is not known' };
  };

  function nsgs(direction, at, flow) {
    const { subnet, nic } = at;
    const onNic = nic?.hasNsg && ['NIC', nic.name, nic.nsg];
    // A private endpoint is only filtered when the subnet turns network policies on.
    const skip = nic?.privateEndpoint && !subnet.peNsg;
    const onSubnet = subnet.hasNsg && !skip && ['subnet', subnet.name, subnet.nsg];
    if (subnet.hasNsg && skip) notes.add(`${nic.name} is a private endpoint and NSGs are not enabled for private endpoints in ${subnet.name}, so its NSG does not apply.`);
    const list = (direction === 'Outbound' ? [onNic, onSubnet] : [onSubnet, onNic]).filter(Boolean);
    if (!list.length) return step(`NSG ${direction.toLowerCase()}`, subnet.name, 'allow', 'There is no NSG on the subnet or the NIC, so nothing is filtered');
    for (const [kind, name, nsg] of list) {
      const stage = `NSG ${direction.toLowerCase()} (${kind} ${name})`;
      if (!nsg) { step(stage, '', 'unknown', 'The NSG is not in the snapshot'); continue; }
      const r = forAnySource(flow, (f) => evalNsg(nsg, direction, f, subnet));
      const rules = nsgRules(nsg, direction, flow, subnet).map(({ rule, hit }) => ({ ...ruleInfo(rule), hit, used: rule === r.rule }));
      if (judge(stage, nsg.name, r, '', nsg.id, { rules, firm: true }) === 'deny') return 'deny';
    }
  }

  const by = (x) => (x.source === 'User' ? `route ${x.name} of ${x.table}` : x.source === 'Gateway' ? 'the gateway' : 'a system route');
  const cross = (from, to, source) => { const c = crossing(from, to, source); return c && step('Peering', c.name, c.verdict, c.text) === 'deny'; };

  // Follows the routes from a subnet to `packet().dst`. `goal`: { vnet, key? } in Azure, `key` when it
  // is a firewall itself; null when it is outside. `visit` is asked at every appliance on the way and
  // answers false when it ends there. Says how it got out: vnet, gateway or internet; null if it did not.
  function walk(from, packet, goal, visit) {
    let at = from;
    const seen = new Set();
    const target = () => (way === 'there' ? t.destination : goal?.key ? 'the firewall' : t.source);
    for (;;) {
      const { dst: end, src: source } = packet();
      const v = at.vnet;
      const r = route(m, at, end, { inAzure: !!goal });
      for (const n of r.notes || []) notes.add(n);
      const extra = { at: `${v.name} / ${at.name}`, routes: r.routes, id: at.table?.id };
      const say = (name, verdict, text, more) => step('Route', name || extra.at, verdict, text, { ...extra, id: name && name === at.table?.name ? at.table.id : undefined, ...more });
      if (r.type === 'Unknown') { say('', 'unknown', r.notes[0]); doubt = true; return null; }
      if (r.inner) {
        say('', 'unknown', `${r.prefix} takes it to ${r.type}${r.ip ? ` ${r.ip}` : ''}, but ${r.inner.prefix}, a part of ${target()}, goes to ${r.inner.type}${r.inner.ip ? ` ${r.inner.ip}` : ''}`);
        doubt = true;
      } else if (r.learnable) {
        say('', 'unknown', `${extra.at} takes routes from ${v.vwan ? 'a virtual WAN hub' : 'the gateway'}. One more specific than ${r.prefix} would win, and those are not in the snapshot`);
        doubt = true;
      }

      if (r.type === 'VirtualAppliance') {
        const next = nextHop(m, r.ip, v);
        const text = `${r.prefix} goes to ${next.fw || next.nic ? next.name : 'the appliance'} at ${r.ip}, by ${by(r)}`;
        if (goal?.key && next.key === goal.key) { say(at.table.name, 'info', text); return { exit: 'vnet' }; }
        if (next.reach === false) { say(at.table.name, 'deny', `${text}, but ${v.name} has no direct way to that address: it is dropped`); return null; }
        if (seen.has(next.key) || next.subnet && next.subnet === at) {
          say(at.table.name, next.fw ? 'deny' : 'unknown', `${text}, where it comes from: ${next.fw ? 'it goes round in circles' : 'whether the appliance has another way out is not known'}`);
          doubt ||= !next.fw;
          return null;
        }
        seen.add(next.key);
        say(at.table.name, 'info', text);
        if (cross(v, next.vnet, source)) return null;
        hop(next.fw ? 'Azure Firewall' : 'Appliance', next.name, next.id);
        if (next.nic && !next.nic.forwarding && step('Appliance', next.name, 'deny', FORWARDING, { id: next.id }) === 'deny') return null;
        if (visit(next) === false) return null;
        if (!next.subnet) { step('Route', next.name, 'unknown', 'What the appliance does next is not known, because its subnet is not in the snapshot'); doubt = true; return null; }
        at = next.subnet;
        continue;
      }
      if (r.type === 'VnetLocal' || r.type === 'VNetPeering') {
        const to = r.type === 'VnetLocal' ? v : m.vnetById.get(r.remoteId);
        const name = r.type === 'VnetLocal' ? v.name : r.peer;
        if (r.type === 'VNetPeering' && !r.open) { say(name, 'deny', `The peering ${r.peer} does not allow access to the other VNet`); return null; }
        if (!to) { say(name, 'unknown', `It goes over the peering ${r.peer}, to a VNet that is not in the snapshot`); return null; }
        if (!goal) { say(name, 'unknown', `It goes to ${to.name}, which has the address in its range, but no subnet there has it`); return null; }
        if (to !== goal.vnet) {
          misrouted = say(name, 'deny', `It goes to ${to.name}, which has the same addresses, and not to ${goal.vnet.name}`) === 'deny' && way === 'there';
          return null;
        }
        say(name, 'info', r.type === 'VNetPeering' ? `Over the peering ${r.peer}` : 'Inside the VNet');
        // What a gateway lends to a peer needs no forwarded traffic.
        const lent = v.gateways.some((g) => g.subnet === at) && to.peerings.some((p) => p.remoteId === v.id && p.useRemoteGateways);
        return !lent && cross(v, to, source) ? null : { exit: 'vnet' };
      }
      if (r.type === 'VirtualNetworkGateway') {
        const lender = gatewayVnet(m, v);
        if (lender === null) { say('Gateway', 'unknown', `${r.prefix} goes to a gateway, by ${by(r)}, but ${v.name} has none in the snapshot`); return null; }
        if (goal) { say(r.gateway || 'Gateway', 'unknown', `It leaves through the gateway instead of going to ${goal.vnet.name}: what is behind it is not known here`); doubt = true; return null; }
        say(r.gateway || 'Gateway', r.learned ? 'unknown' : 'info', r.learned ? `It can only leave through the gateway. Whether the gateway has a route to ${target()} is learned over BGP, which is not in the snapshot` : `${r.prefix} is behind the gateway ${r.gateway || ''}`);
        if (lender && cross(v, lender, source)) return null;
        hop('Gateway', r.gateway || lender?.gateways.map((g) => g.name).join(', ') || 'Gateway', lender?.gateways.find((g) => g.name === r.gateway)?.id);
        return { exit: 'gateway', lender };
      }
      if (r.type === 'Internet') {
        if (goal || end.range && !isPublic(end.range)) {
          const verdict = say('Internet', 'deny', goal ? `It goes to the Internet and not to ${goal.vnet.name}` : `It goes to the Internet, by ${by(r)}, where a private address can't be reached`);
          misrouted = !!goal && way === 'there' && verdict === 'deny';
          return null;
        }
        say('Internet', 'info', seen.size ? 'It goes out to the Internet from there' : `Goes straight out to the Internet, by ${by(r)}`);
        return { exit: 'internet' };
      }
      if (r.type === 'None') say(at.table?.name, 'deny', `There is no route to ${target()}: it is dropped (${r.prefix}, by ${by(r)})`);
      else { say('', 'unknown', `The next hop ${r.type} is not followed here`); doubt = true; }
      return null;
    }
  }

  let flow = { ...t, src: { ...t.src, asgs: src?.config?.asgs }, dst: { ...t.dst, asgs: dst?.config?.asgs } };
  const crossed = []; // firewalls and appliances on the way there: { key, name, subnet, snat }

  // An appliance on the way there: its rules, and the connection as it leaves it.
  function pass(next) {
    if (!next.fw) {
      step('Appliance', next.name, 'unknown', 'It is not an Azure Firewall of the snapshot, so its rules are not known here', { id: next.id });
      crossed.push({ ...next, snat: null });
      flow = { ...flow, others: [UNKNOWN] };
      doubt = true;
      return;
    }
    const r = forAnySource(flow, (f) => evalFirewall(m, next.fw, f));
    const rules = firewallRules(m, next.fw, flow).map(({ rule, hit }) => ({ ...ruleInfo(rule), hit, used: rule === r.rule }));
    if (judge('Azure Firewall', next.name, r, 'No rule matches, so it is denied', next.id, { rules }) === 'deny') return false;
    if (r.verdict === 'unknown' && !r.note && flow.dst.range && r.maybe.some((x) => x.kind === 'application')) steps.at(-1).text += ' Application rules go by name: check the name of the destination instead of its address.';
    const snat = changesSource(next.fw, r, flow.dst);
    crossed.push({ ...next, snat });
    if (snat) flow = { ...flow, src: ownAddress(next.fw), others: undefined };
    else if (snat === null) flow = { ...flow, others: [...(flow.others || []), ownAddress(next.fw)] };
  }

  // The way of the answer, from where it starts. What changed the source gets it first and sends it on
  // from there. `outside`: how it has to leave when the source is not in a VNet.
  function answer(from, outside) {
    way = 'back';
    doubt ||= crossed.some((c) => c.snat === null);
    let at = from;
    let rest = crossed;
    const replies = { range: flow.dst.range || null };
    for (;;) {
      const i = rest.findLastIndex((c) => c.snat);
      const expected = rest.slice(i + 1);
      const via = rest[i];
      const met = new Set();
      const goal = via ? { vnet: via.vnet, key: via.key } : src && !outside ? { vnet: src.subnet.vnet } : null;
      const end = via ? { range: ownAddress(via.fw).range || null } : outside && src ? NO_ADDRESS : t.src;
      if (via && !via.subnet) { step('Route', via.name, 'unknown', 'The answer goes back to the firewall, whose subnet is not in the snapshot'); return; }
      const got = walk(at, () => ({ src: replies, dst: end }), goal, (next) => {
        const same = expected.find((c) => c.key === next.key);
        if (same) {
          met.add(same.key);
          step(next.fw ? 'Azure Firewall' : 'Appliance', next.name, next.fw ? 'allow' : 'info', 'It saw the connection, so it takes this for its answer', { id: next.id });
          return;
        }
        const drops = next.fw && t.protocol === 'tcp';
        return step('Asymmetric route', next.name, drops ? 'deny' : 'unknown', `The connection did not go through ${next.name}, but the answer does. ${drops ? 'The firewall did not see it start, so it drops the answer' : 'Whether it lets the answer through is not known'}`, { id: next.id }) !== 'deny';
      });
      if (!got) return;
      if (via) hop('Azure Firewall', via.name, via.id);
      for (const c of expected) if (!met.has(c.key)) step('Asymmetric route', c.name, 'unknown', `The connection goes through ${c.name}, but the answer comes back without it. A stateful firewall that sees only one way usually drops the connection`, { id: c.id });
      if (!via) {
        if (outside && got.exit !== outside) step('Asymmetric route', '', 'unknown', `The connection comes in ${outside === 'gateway' ? 'through the gateway' : 'from the Internet'}, but the answer leaves ${got.exit === 'gateway' ? 'through the gateway' : 'to the Internet'}`);
        return;
      }
      at = via.subnet;
      rest = rest.slice(0, i);
    }
  }

  // The gateways by which something on premises can be reached. They share the GatewaySubnet, so what
  // follows is the same for all; which one is used is decided by the routes on both sides.
  function parallel(v, end) {
    if (!v || v.gateways.length < 2) return;
    const fits = (g) => end.range ? g.prefixes.filter((p) => { const r = parseRange(p); return r && contains(r, end.range); }) : [];
    ways = v.gateways.map((g) => ({ id: g.id, name: g.name, kind: g.kind, detail: [fits(g).length && `has ${fits(g).join(', ')} as a remote network`, g.learns && 'learns routes over BGP, which are not in the snapshot'].filter(Boolean).join('; ') || 'has no route to it in the snapshot' }));
    notes.add(`Parallel ways: ${v.name} has the gateways ${v.gateways.map((g) => `${g.name} (${g.kind})`).join(' and ')}. Which one is used depends on their routes; for the same prefix, ExpressRoute goes before VPN.`);
  }

  // The connections of the gateway, as a stop of their own between it and what is on premises.
  const linkHop = () => { if (links.length) hop('Connection', links.map((l) => l.name).join(' or '), links.length === 1 ? links[0].id : undefined); };
  function linkStep(lender, end, ip) {
    const names = links.map((l) => l.name).join(' or ');
    if (links.length) {
      const about = (l) => `${l.name} of ${l.gateway}${l.far ? ` to ${l.far}` : ''} ${l.detail}${l.status && !/^(connected|unknown)$/i.test(l.status) ? `, and was ${l.status} in the snapshot` : ''}`;
      step('Connection', names, 'info', `${links[0].sure ? 'It goes by' : links.length === 1 ? 'It can only go by' : 'It goes by one of these:'} ${links.map(about).join('; ')}`, { id: links.length === 1 ? links[0].id : undefined });
    } else if (end.range && lender) {
      step('Connection', '', 'unknown', tunnels(m, lender.gateways, end).complete ? `No connection of ${lender.gateways.map((g) => g.name).join(' or ')} has ${ip} in its remote networks, so the gateway has nowhere to send it`
        : `${lender.gateways.map((g) => g.name).join(' or ')} has no connections in the snapshot`);
    }
  }

  if (t.protocol === 'icmp') notes.add('Ping: some Azure services never answer it, whatever the rules say.');
  const wasPublic = !dst && t.dst.range && isPublic(t.dst.range) && m.publicIps.find((p) => p.ip === t.destination);

  // ---------- the way out of the source ----------
  let from = src?.subnet; // the subnet whose routes apply next
  let entered = null; // how it got in from outside: gateway or internet
  if (src) {
    endHop(src);
    step('Source', where(src), 'info', `${t.source} is in ${src.subnet.prefixes.join(', ')}`);
    if (nsgs('Outbound', src, flow) === 'deny') return done();
  } else if (isPublic(t.src.range)) {
    step('Source', 'Internet', 'info', `${t.source} is not in any VNet`);
    hop('Internet', t.source);
    entered = 'internet';
    if (!wasPublic) {
      step('Route', '', 'deny', dst || !isPublic(t.dst.range || t.src.range) ? 'A private address can\'t be reached from the Internet: use the public IP that leads to it' : 'The destination is not a public IP of these subscriptions, so this does not go through Azure');
      return done();
    }
  } else {
    if (!dst) {
      step('Route', '', 'unknown', 'Neither address is in a VNet of the snapshot');
      return done();
    }
    // From on-premises, through the gateway of the VNet or of its peer.
    const v = dst.subnet.vnet;
    const lender = gatewayVnet(m, v);
    const gw = lender?.gateways.find((g) => g.subnet);
    hop('On-premises', t.source);
    if (!gw) {
      step('Source', 'Outside the snapshot', 'unknown', `${t.source} is not in any VNet, and ${v.name} has no VPN or ExpressRoute gateway in the snapshot that it could come through`);
      doubt = true;
      flow = { ...flow, others: [UNKNOWN] };
    } else {
      const names = lender.gateways.map((g) => g.name).join(' or ');
      step('Source', 'On-premises', 'info', `${t.source} is not in any VNet, so it is taken to come in through the gateway ${names}`);
      links = tunnels(m, lender.gateways, t.src).list;
      linkHop();
      if (links.length) linkStep(lender, t.src, t.source);
      hop('Gateway', names, lender.gateways.length === 1 ? gw.id : undefined);
      if (!links.length) linkStep(lender, t.src, t.source);
      parallel(lender, t.src);
      from = gw.subnet;
      entered = 'gateway';
    }
  }

  // ---------- public IPs of the snapshot ----------
  let back = null; // where the answer starts
  if (wasPublic) {
    const fw = m.firewalls.find((f) => f.publicIps.includes(t.destination));
    const nic = m.nics.find((n) => n.ips.some((c) => c.pip === wasPublic));
    if (src) {
      const r = route(m, src.subnet, flow.dst);
      if (r.type === 'VirtualAppliance' && !(fw && nextHop(m, r.ip, src.subnet.vnet).key === fw.id)) {
        // The firewalls on the way out are asked, though what comes after them is not followed.
        const got = walk(src.subnet, () => flow, null, pass);
        if (got) step('Public IP', wasPublic.name, 'unknown', 'It is a public IP of these subscriptions: what happens there to a connection that comes from a firewall or appliance is not followed', { id: wasPublic.id });
        return done();
      }
      if (r.type !== 'Internet') {
        step('Route', wasPublic.name, 'unknown', `To a public IP of these subscriptions, by way of ${r.type}${r.ip ? ` ${r.ip}` : ''}: not followed`);
        return done();
      }
      notes.add('The destination sees the public address the source goes out with, not its private one.');
      flow = { ...flow, src: NO_ADDRESS };
      entered = 'internet';
    }
    if (fw) {
      const r = evalNat(m, fw, flow);
      hop('Azure Firewall', fw.name, fw.id);
      if (judge('DNAT', fw.name, r, 'No DNAT rule matches, so it is dropped', fw.id) !== 'allow') return done();
      const to = r.rule.translated;
      steps.at(-1).text += `, to ${to.address}:${to.port}`;
      const range = parseRange(to.address);
      const found = range ? placesOf(m, range, false) : [];
      // With the same addresses in several VNets, the one the firewall has a route to.
      const next = range && fw.subnet ? route(m, fw.subnet, { range }, { inAzure: found.length > 0 }) : null;
      dst = found.find((x) => next?.type === 'VnetLocal' ? x.subnet.vnet === fw.subnet.vnet : x.subnet.vnet.id === next?.remoteId) || found[0] || null;
      // The firewall puts its own address as the source.
      flow = { ...flow, port: Number(to.port) || flow.port, src: ownAddress(fw), dst: { range, fqdn: range ? undefined : to.address, asgs: dst?.config?.asgs } };
      if (!dst) {
        step('Destination', to.address, 'unknown', 'The DNAT target is not in a VNet of the snapshot');
        return done();
      }
      crossed.push({ key: fw.id, name: fw.name, id: fw.id, fw, subnet: fw.subnet, vnet: fw.subnet?.vnet, snat: true });
      from = fw.subnet;
      if (!from) { step('Route', fw.name, 'unknown', 'The subnet of the firewall is not in the snapshot, so its routes are not known'); doubt = true; }
    } else if (nic) {
      const config = nic.ips.find((c) => c.pip === wasPublic);
      if (!config.subnet) {
        step('Destination', nic.name, 'unknown', 'The subnet of the NIC is not in the snapshot');
        return done();
      }
      dst = { subnet: config.subnet, nic, config };
      flow = { ...flow, dst: { range: parseRange(config.ip), asgs: config.asgs } };
      step('Public IP', wasPublic.name, 'info', `Leads to ${config.ip} on ${nic.name}`);
      from = null;
      back = config.subnet;
    } else {
      const holder = [...m.loadBalancers, ...m.appGateways].find((x) => x.frontends.some((f) => f.pip === wasPublic));
      step('Public IP', wasPublic.name, 'unknown', holder ? `Belongs to ${holder.name} (a load balancer or application gateway); what is behind it is not followed` : 'It is not used by a firewall or a NIC');
      return done();
    }
  }

  // ---------- the routes, and the firewalls on them ----------
  let left = null; // how it leaves when the destination is outside
  if (from) {
    const got = walk(from, () => flow, dst && { vnet: dst.subnet.vnet }, pass);
    if (steps.some((s) => s.verdict === 'deny')) return done();
    if (got?.exit === 'vnet') back = dst.subnet;
    else left = got;
    if (doubt) flow = { ...flow, others: [UNKNOWN] };
    if (left?.exit === 'gateway' && left.lender) {
      links = tunnels(m, left.lender.gateways, t.dst).list;
      linkHop();
      linkStep(left.lender, t.dst, t.destination);
    }
  }

  // ---------- the way in to the destination ----------
  reached = true;
  if (dst) {
    endHop(dst);
    nsgs('Inbound', dst, flow);
    step('Destination', where(dst), 'info', dst.nic ? `${dst.config.ip} is in ${dst.subnet.prefixes.join(', ')}` : 'No NIC with this address is in the snapshot: only its subnet was checked');
  } else {
    hop(left?.exit === 'gateway' ? 'On-premises' : left ? 'Internet' : 'Outside', t.destination);
    if (t.dst.range && !isPublic(t.dst.range)) step('Destination', 'Outside the snapshot', 'info', `${t.destination} is not in any VNet: what filters it there is not known here`);
  }

  // ---------- the way back ----------
  const last = crossed.at(-1);
  if (dst && back) {
    way = 'back';
    endHop(dst);
    if (dst.nic?.privateEndpoint) {
      // The routes of its subnet are not those of its answers.
      const kept = crossed.filter((c) => !c.snat);
      if (kept.length) step('Route', dst.nic.name, 'unknown', `A private endpoint does not always answer by way of ${kept.map((c) => c.name).join(', ')}, unless that puts its own address as the source`, { id: dst.nic.id });
    } else answer(back, entered);
  } else if (left?.exit === 'gateway') {
    parallel(left.lender, t.dst);
    way = 'back';
    hop('On-premises', t.destination);
    linkHop();
    const gw = left.lender?.gateways.find((g) => g.subnet);
    if (!gw) step('Route', 'Gateway', 'unknown', 'The answer comes in through a gateway whose subnet is not in the snapshot');
    else {
      hop('Gateway', left.lender.gateways.map((g) => g.name).join(' or '), left.lender.gateways.length === 1 ? gw.id : undefined);
      answer(gw.subnet, null);
    }
  } else if (left?.exit === 'internet' && last) {
    // It comes back to whatever has the public address it went out with.
    if (last.snat === false) step('Route', last.name, 'deny', 'The firewall is set to keep the private source address, which can\'t go out to the Internet', { id: last.id });
    else {
      way = 'back';
      hop('Internet', t.destination);
      hop(last.fw ? 'Azure Firewall' : 'Appliance', last.name, last.id);
      crossed.pop();
      doubt ||= last.snat === null;
      answer(last.subnet, null);
    }
  }
  if (hops.back.length && src && !entered && steps.at(-1).verdict !== 'deny') { way = 'back'; endHop(src); }
  else if (hops.back.length && entered && steps.at(-1).verdict !== 'deny') { way = 'back'; if (hops.back.at(-1).kind === 'Gateway') linkHop(); hop(entered === 'gateway' ? 'On-premises' : 'Internet', t.source); }
  return done();
}

// One end, for the UI. `ip` is what was asked for, or the private address behind a public IP.
const endOf = (x, ip) => (x ? { ip: x.config?.ip || ip, name: x.nic?.vm || x.nic?.privateEndpoint || x.nic?.name || '', id: x.nic?.id, subnet: x.subnet.name, vnet: x.subnet.vnet.name, vnetId: x.subnet.vnet.id } : { ip });
const where = (x) => [x.nic?.vm || x.nic?.privateEndpoint || x.nic?.name, `${x.subnet.vnet.name} / ${x.subnet.name}`].filter(Boolean).join(', ');

// Every combination of the places that have the two addresses. The verdict is only certain when all
// those that the routes lead to agree.
function checkOne(m, t) {
  const sources = placesOf(m, t.src.range, true), targets = t.dst.range ? placesOf(m, t.dst.range, false) : [];
  const pairs = (sources.length ? sources : [null]).flatMap((s) => (targets.length ? targets : [null]).map((d) => [s, d]));
  const all = pairs.slice(0, MAX_TRIED).map(([s, d]) => follow(m, t, s, d));
  if (all.length === 1) return { ...all[0], paths: [], total: 1 };
  all.sort((a, b) => a.misrouted - b.misrouted);
  const real = all.filter((p) => !p.misrouted);
  const count = real.length ? real : all;
  const agree = pairs.length <= MAX_TRIED && count.every((p) => p.verdict === count[0].verdict);
  const notes = [`${[sources.length > 1 && t.source, targets.length > 1 && t.destination].filter(Boolean).join(' and ')} is in more than one place of the snapshot: ${pairs.length} combinations.${real.length && real.length < all.length ? ' Those that the routes do not lead to are left out of the result.' : ''}${agree ? '' : ' They do not have the same result, so it depends on which one you mean.'}`];
  return { ...all[0], verdict: agree ? count[0].verdict : 'unknown', notes: [...notes, ...all[0].notes], paths: all.slice(0, MAX_PATHS), total: pairs.length };
}

const WORDS = { allow: 'ALLOWED', deny: 'BLOCKED', unknown: 'NOT KNOWN' };
const title = (t) => `${t.source} -> ${t.destination}, ${t.protocol === 'icmp' ? 'ping' : `${t.protocol.toUpperCase()} ${t.port}`}`;
const lines = (r) => [...r.steps.map((s) => `  ${s.way === 'back' ? 'Answer, ' : ''}${s.stage}${s.name ? ` [${s.name}]` : ''}: ${s.text}`), ...r.notes.map((n) => `  Note: ${n}`)];
// To paste in a ticket. A name from Azure can't start a line of its own.
const summary = (t, r) => [`${title(t)}: ${WORDS[r.verdict]}`, ...(r.paths.length ? [`  Note: ${r.notes[0]}`, ...r.paths.flatMap((p, i) => [` ${i + 1} of ${r.total}. ${p.from} -> ${p.to}: ${WORDS[p.verdict]}`, ...lines(p)])] : lines(r))]
  .map((l) => l.replace(/[^\P{C}]+/gu, ' ')).join('\n');

function check(m, bodies) {
  if (!Array.isArray(bodies) || !bodies.length) throw bad('Enter at least one connection');
  if (bodies.length > MAX_CONNECTIONS) throw bad(`Enter at most ${MAX_CONNECTIONS} connections`);
  const all = bodies.map((b, i) => {
    try { return parseTraffic(m, b || {}); } catch (err) { throw bodies.length > 1 ? bad(`Row ${i + 1}: ${err.message}`) : err; }
  });
  const results = all.map((t) => ({ title: title(t), ...checkOne(m, t) }));
  return { results, summary: all.map((t, i) => summary(t, results[i])).join('\n\n') };
}

module.exports = { check };

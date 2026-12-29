// Where an address or network is used: resources, IP groups, routes and the rules that apply to it.
const { parseRange, overlaps, contains } = require('./net');
const { addressTest, isAny, label } = require('./match');
const { addressesOf, lastName } = require('./model');

function lookup(m, text) {
  const q = parseRange(text);
  if (!q) throw Object.assign(new Error('Enter an IP address, a network or a range, e.g. 10.1.2.3 or 10.1.2.0/24'), { status: 400 });
  const end = { range: q };
  const hit = (s) => { const r = parseRange(s); return !!r && overlaps(r, q); };

  const places = [];
  const put = (kind, x, detail) => places.push({ kind, name: x.name, id: x.id, sub: x.sub || '', detail });
  for (const p of m.places) if (p.range && overlaps(p.range, q)) put('NIC', p.nic, [p.config.ip, p.nic.vm && `VM ${p.nic.vm}`, p.nic.privateEndpoint && `private endpoint ${p.nic.privateEndpoint}`, p.config.subnet && `${p.config.subnet.vnet.name} / ${p.config.subnet.name}`].filter(Boolean).join(' · '));
  for (const f of m.firewalls) for (const ip of [f.privateIp, ...f.publicIps]) if (hit(ip)) put('Azure Firewall', f, ip);
  for (const p of m.publicIps) if (hit(p.ip)) put('Public IP', p, [p.ip, p.attachedTo ? `on ${p.attachedTo.split('/')[8] || ''}` : 'not in use'].join(' · '));
  for (const [kind, list] of [['Load balancer', m.loadBalancers], ['Application gateway', m.appGateways]]) {
    for (const x of list) for (const f of x.frontends) for (const ip of [f.ip, f.pip?.ip]) if (hit(ip)) put(kind, x, `${ip} · ${f.name}`);
  }
  for (const s of m.subnets) for (const p of s.prefixes) if (hit(p)) put('Subnet', { ...s, name: `${s.vnet.name} / ${s.name}` }, p);
  for (const v of m.vnets) for (const p of v.prefixes) if (hit(p)) put('VNet', v, p);
  for (const g of m.localGateways) for (const p of [g.ip, ...g.prefixes]) if (hit(p)) put('Local network gateway', g, p);
  for (const g of m.ipGroups) { const found = g.addresses.filter(hit); if (found.length) put('IP group', g, `${found.slice(0, 5).join(', ')}${found.length > 5 ? ` and ${found.length - 5} more` : ''}`); }

  const routes = m.routeTables.flatMap((t) => t.routes.filter((r) => hit(r.prefix) || hit(r.nextHopIp)).map((r) => ({
    table: t.name, id: t.id, name: r.name, prefix: r.prefix, next: [r.nextHopType, r.nextHopIp].filter(Boolean).join(' '), any: isAny(r.prefix) && !hit(r.nextHopIp), subnets: t.subnets.length })));

  // A side: 'yes' when a rule names the address, 'any' when it only matches because it allows any
  // address, 'tag' for a service tag that has it; otherwise null.
  const side = (list, subnetOf) => {
    let best = null;
    for (const a of list) {
      if (hit(a) && !isAny(a)) return 'yes';
      if (isAny(a)) best = 'any';
      else if (!parseRange(a) && !best && subnetOf && addressTest(end, a, subnetOf) === true) best = 'tag';
    }
    return best;
  };
  const fwRules = [];
  for (const r of m.ruleSets.flat()) {
    const s = side(addressesOf(m, r.src, r.srcGroups)), d = side([...addressesOf(m, r.dst, r.dstGroups), ...(r.translated ? [r.translated.address] : [])]);
    if (s || d) fwRules.push({ id: r.owner, policy: r.ownerName, rule: label(r), kind: r.kind, action: r.action, source: s, destination: d,
      src: [...r.src, ...r.srcGroups.map((g) => `IP group ${lastName(g)}`)], dst: [...r.dst, ...r.dstGroups.map((g) => `IP group ${lastName(g)}`), ...r.fqdns],
      protocols: r.protocols, ports: r.ports, translated: r.translated && `${r.translated.address}:${r.translated.port}` });
  }
  // An NSG only matters for an address when it is on its subnet or NIC, or names it.
  const mine = new Set(m.places.filter((p) => p.range && overlaps(p.range, q)).map((p) => p.nic.nsg?.id));
  for (const s of m.subnets) if (s.nsg && s.ranges.some((r) => contains(r, q) || contains(q, r))) mine.add(s.nsg.id);
  const nsgRules = [];
  for (const n of m.nsgs) {
    const subnet = n.subnets[0] || n.nics[0]?.ips[0]?.subnet;
    for (const r of n.rules) {
      const s = side(r.src, subnet), d = side(r.dst, subnet);
      if (!s && !d || (s !== 'yes' && d !== 'yes' && !mine.has(n.id))) continue;
      nsgRules.push({ id: n.id, nsg: n.name, rule: r.name, direction: r.direction, priority: r.priority, action: r.access, source: s, destination: d, applies: mine.has(n.id),
        src: [...r.src, ...r.srcAsgs.map((g) => `ASG ${lastName(g)}`)], dst: [...r.dst, ...r.dstAsgs.map((g) => `ASG ${lastName(g)}`)], protocols: [r.protocol], ports: r.ports, isDefault: r.isDefault });
    }
  }
  return { query: String(text).trim(), places, routes, fwRules, nsgRules };
}

module.exports = { lookup };

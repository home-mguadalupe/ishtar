// Traffic check: the way a connection takes through Azure, and what allows or stops it there.
// NSGs, routes and Azure Firewall rules are worked out from the snapshot; nothing is sent.
const net = require('node:net');
const { parseRange, contains, size, isPrivate, isPublic } = require('./net');
const { evalNsg, evalFirewall, evalNat, label } = require('./match');

const MAX_CONNECTIONS = 20;
const bad = (message) => Object.assign(new Error(message), { status: 400 });

function parseTraffic(b) {
  const source = String(b.source ?? '').trim(), destination = String(b.destination ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!net.isIP(source) || source.includes('%')) throw bad('Source: enter one IP address, e.g. 10.1.2.3');
  const isName = /^(?=.{3,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(destination);
  if ((!net.isIP(destination) || destination.includes('%')) && !isName) throw bad('Destination: enter one IP address or a name, e.g. 10.1.2.3 or example.com');
  if (!isName && net.isIP(source) !== net.isIP(destination)) throw bad('Source and destination must both be IPv4 or both IPv6');
  const protocol = String(b.protocol || '').toLowerCase();
  if (!['tcp', 'udp', 'icmp'].includes(protocol)) throw bad('Protocol must be TCP, UDP or ICMP');
  const text = String(b.port ?? '').trim();
  const port = protocol === 'icmp' ? null : Number(text);
  if (port !== null && (!/^\d{1,5}$/.test(text) || port < 1 || port > 65535)) throw bad('Port must be a number from 1 to 65535');
  return { source, destination, protocol, port, src: { range: parseRange(source) }, dst: isName ? { fqdn: destination } : { range: parseRange(destination) } };
}

// Where an address is: { subnet, nic, config } or null. `others` counts further VNets with the same address.
function locate(m, range) {
  if (!range) return null;
  const places = m.places.filter((p) => p.range && contains(p.range, range) && p.config.subnet);
  const subnets = m.subnets.filter((s) => s.ranges.some((r) => contains(r, range)));
  const subnet = places[0]?.config.subnet || subnets[0];
  if (!subnet) return null;
  return { subnet, nic: places[0]?.nic || null, config: places[0]?.config || null, others: new Set([...subnets.map((s) => s.vnet.id)]).size - 1 };
}

const RANK = { User: 0, Gateway: 1, System: 2 };
const UNUSED = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];

// The route a subnet uses to reach `end`: the longest prefix, and among equal ones a user route,
// then the gateway's, then Azure's own.
function route(m, subnet, end) {
  const v = subnet.vnet;
  const notes = [];
  const all = [];
  const add = (prefix, source, type, extra) => {
    const range = parseRange(prefix);
    if (range) all.push({ prefix, range, source, type, ...extra });
    return range;
  };
  for (const r of subnet.table?.routes || []) {
    if (!add(r.prefix, 'User', r.nextHopType, { name: r.name, table: subnet.table.name, ip: r.nextHopIp }) && !(end.range && isPrivate(end.range))) {
      notes.push(`Route ${r.name} is for the service tag ${r.prefix}, whose addresses are not in the snapshot.`);
    }
  }
  for (const p of v.prefixes) add(p, 'System', 'VnetLocal');
  const peers = v.peerings.filter((p) => p.state === 'Connected');
  for (const p of peers) for (const x of p.prefixes) add(x, 'System', 'VNetPeering', { peer: p.name, open: p.allowAccess });
  const remote = peers.filter((p) => p.useRemoteGateways).map((p) => m.vnetById.get(p.remoteId)?.gateway);
  const hasGateway = v.gateway || peers.some((p) => p.useRemoteGateways);
  if (!subnet.table?.noBgp) for (const g of [v.gateway, ...remote].filter(Boolean)) for (const x of g.prefixes) add(x, 'Gateway', 'VirtualNetworkGateway', { gateway: g.name });
  for (const x of UNUSED) add(x, 'System', 'None');
  add('0.0.0.0/0', 'System', 'Internet');
  add('::/0', 'System', 'Internet');
  const fits = all.filter((r) => (end.range ? contains(r.range, end.range) : r.prefix === '0.0.0.0/0'));
  fits.sort((a, b) => (size(a.range) < size(b.range) ? -1 : size(a.range) > size(b.range) ? 1 : RANK[a.source] - RANK[b.source]));
  const best = { ...fits[0], notes };
  if (subnet.hasTable && !subnet.table) return { type: 'Unknown', notes: ['The route table of the subnet is not in the snapshot.'] };
  // Routes learned over BGP, or from a virtual WAN hub, are not in the configuration.
  if (best.source === 'System' && (best.type === 'None' || best.type === 'Internet')) {
    if (v.vwan) return { type: 'Unknown', notes: [`${v.name} is connected to a virtual WAN hub, whose routes are not in the snapshot.`] };
    if (best.type === 'None' && hasGateway && !subnet.table?.noBgp) return { ...best, type: 'VirtualNetworkGateway', source: 'Gateway', prefix: '', learned: true };
  }
  return best;
}

const ruleInfo = (r) => r && (r.kind ? { name: label(r), action: r.action, kind: r.kind, policy: r.ownerName, priority: r.priority,
  src: [...r.src, ...r.srcGroups.map((g) => `IP group ${g.split('/').at(-1)}`)], dst: [...r.dst, ...r.dstGroups.map((g) => `IP group ${g.split('/').at(-1)}`), ...r.fqdns, ...r.urls, ...r.fqdnTags, ...r.webCategories],
  protocols: r.protocols, ports: r.ports }
  : { name: r.name, action: r.access, priority: r.priority, src: [...r.src, ...r.srcAsgs.map((g) => `ASG ${g.split('/').at(-1)}`)], dst: [...r.dst, ...r.dstAsgs.map((g) => `ASG ${g.split('/').at(-1)}`)],
    protocols: [r.protocol], ports: r.ports, isDefault: r.isDefault });

function checkOne(m, t) {
  const steps = [];
  const notes = new Set();
  const step = (stage, name, verdict, text, extra = {}) => { steps.push({ stage, name, verdict, text, ...extra }); return verdict; };
  const done = () => {
    const v = steps.some((s) => s.verdict === 'deny') ? 'deny' : steps.some((s) => s.verdict === 'unknown') ? 'unknown' : 'allow';
    return { verdict: v, steps, notes: [...notes] };
  };
  // A rule set's answer as a step.
  const judge = (stage, name, r, none, id) => step(stage, name, r.verdict,
    r.note || (r.verdict === 'unknown' ? `May match ${r.maybe.map((x) => (x.kind ? label(x) : x.name)).slice(0, 3).join(', ')}${r.maybe.length > 3 ? '…' : ''}: the snapshot can't tell. ${r.rule ? `Otherwise it hits ${r.rule.kind ? label(r.rule) : r.rule.name}.` : 'Otherwise it is denied.'}`
      : r.rule ? `${r.verdict === 'allow' ? 'Allowed' : 'Denied'} by ${r.rule.kind ? label(r.rule) : r.rule.name}` : none), { rule: ruleInfo(r.rule), id });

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
      if (!nsg) step(stage, '', 'unknown', 'The NSG is not in the snapshot');
      else if (judge(stage, nsg.name, evalNsg(nsg, direction, flow, subnet), '', nsg.id) === 'deny') return 'deny';
    }
  }

  // Through a firewall; the connection as it leaves it.
  function through(fw, flow) {
    const r = evalFirewall(m, fw, flow);
    if (judge('Azure Firewall', fw.name, r, 'No rule matches, so it is denied', fw.id) === 'deny') return null;
    // After an application rule the connection comes from the firewall.
    if (r.rule?.kind === 'application' && fw.privateIp) return { ...flow, src: { range: parseRange(fw.privateIp) } };
    return flow;
  }

  const src = locate(m, t.src.range);
  let dst = locate(m, t.dst.range);
  let flow = { ...t, src: { ...t.src, asgs: src?.config?.asgs }, dst: { ...t.dst, asgs: dst?.config?.asgs } };
  for (const [name, x] of [[t.source, src], [t.destination, dst]]) {
    if (x?.others) notes.add(`${name} is in ${x.others + 1} VNets with the same addresses; the one in ${x.subnet.vnet.name} was checked.`);
  }
  if (t.protocol === 'icmp') notes.add('Ping: some Azure services never answer it, whatever the rules say.');
  const where = (x) => [x.nic?.vm || x.nic?.privateEndpoint || x.nic?.name, `${x.subnet.vnet.name} / ${x.subnet.name}`].filter(Boolean).join(', ');
  const wasPublic = !dst && t.dst.range && isPublic(t.dst.range) && m.publicIps.find((p) => p.ip === t.destination);

  // ---------- the way out of the source ----------
  let from = src?.subnet; // the subnet whose routes apply next
  if (src) {
    step('Source', where(src), 'info', `${t.source} is in ${src.subnet.prefixes.join(', ')}`);
    if (nsgs('Outbound', src, flow) === 'deny') return done();
  } else if (isPublic(t.src.range)) {
    step('Source', 'Internet', 'info', `${t.source} is not in any VNet`);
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
    const gw = v.gateway || v.peerings.filter((p) => p.useRemoteGateways && p.state === 'Connected').map((p) => m.vnetById.get(p.remoteId)?.gateway).find(Boolean);
    if (!gw?.subnet) {
      step('Source', 'Outside the snapshot', 'unknown', `${t.source} is not in any VNet, and ${v.name} has no VPN or ExpressRoute gateway in the snapshot that it could come through`);
    } else {
      step('Source', 'On-premises', 'info', `${t.source} is not in any VNet, so it is taken to come in through the gateway ${gw.name}`);
      from = gw.subnet;
    }
  }

  // ---------- public IPs of the snapshot ----------
  if (wasPublic) {
    const fw = m.firewalls.find((f) => f.publicIps.includes(t.destination));
    const nic = m.nics.find((n) => n.ips.some((c) => c.pip === wasPublic));
    if (src) {
      const r = route(m, src.subnet, flow.dst);
      if (r.type !== 'Internet') {
        step('Route', wasPublic.name, 'unknown', `To a public IP of these subscriptions, by way of ${r.type}${r.ip ? ` ${r.ip}` : ''}: not followed`);
        return done();
      }
      notes.add('The destination sees the public address the source goes out with, not its private one.');
      flow = { ...flow, src: { range: null, fqdn: 'unknown.invalid' } };
    }
    if (fw) {
      const r = evalNat(m, fw, flow);
      if (judge('DNAT', fw.name, r, 'No DNAT rule matches, so it is dropped', fw.id) !== 'allow') return done();
      const to = r.rule.translated;
      steps.at(-1).text += `, to ${to.address}:${to.port}`;
      const range = parseRange(to.address);
      dst = locate(m, range);
      // The firewall puts its own address as the source.
      flow = { ...flow, port: Number(to.port) || flow.port, src: { range: parseRange(fw.privateIp) }, dst: { range, fqdn: range ? undefined : to.address, asgs: dst?.config?.asgs } };
      if (!dst) {
        step('Destination', to.address, 'unknown', 'The DNAT target is not in a VNet of the snapshot');
        return done();
      }
    } else if (nic) {
      const config = nic.ips.find((c) => c.pip === wasPublic);
      if (!config.subnet) {
        step('Destination', nic.name, 'unknown', 'The subnet of the NIC is not in the snapshot');
        return done();
      }
      dst = { subnet: config.subnet, nic, config };
      flow = { ...flow, dst: { range: parseRange(config.ip), asgs: config.asgs } };
      step('Public IP', wasPublic.name, 'info', `Leads to ${config.ip} on ${nic.name}`);
    } else {
      const holder = [...m.loadBalancers, ...m.appGateways].find((x) => x.frontends.some((f) => f.pip === wasPublic));
      step('Public IP', wasPublic.name, 'unknown', holder ? `Belongs to ${holder.name} (a load balancer or application gateway); what is behind it is not followed` : 'It is not used by a firewall or a NIC');
      return done();
    }
  } else if (from) {
    // ---------- the route, and a firewall on it ----------
    let r = route(m, from, flow.dst);
    const out = r;
    for (const n of r.notes || []) notes.add(n);
    const by = (x) => (x.source === 'User' ? `route ${x.name} of ${x.table}` : x.source === 'Gateway' ? 'the gateway' : 'a system route');
    if (r.type === 'VirtualAppliance') {
      const fw = m.firewalls.find((f) => f.privateIp && f.privateIp === r.ip);
      step('Route', from.table.name, 'info', `${r.prefix} goes to ${fw ? fw.name : 'the appliance'} at ${r.ip}, by ${by(r)}`);
      if (!fw) {
        const nic = m.places.find((p) => p.config.ip === r.ip)?.nic;
        const lb = m.loadBalancers.find((l) => l.frontends.some((f) => f.ip === r.ip));
        step('Appliance', nic?.vm || nic?.name || lb?.name || r.ip, 'unknown', 'It is not an Azure Firewall of the snapshot, so its rules are not known here');
      } else {
        flow = through(fw, flow);
        if (!flow) return done();
      }
      const at = fw?.subnet || m.places.find((p) => p.config.ip === r.ip)?.config.subnet;
      if (at) r = route(m, at, flow.dst);
      else r = { type: 'Unknown', notes: ['What the appliance does next is not known, because its subnet is not in the snapshot.'] };
      if (r.type === 'VirtualAppliance') {
        step('Route', at.name, 'unknown', `Goes on to another appliance at ${r.ip}: not followed`);
        return done();
      }
      for (const n of r.notes || []) notes.add(n);
    }
    if (r.type === 'None') { step('Route', from.table?.name || '', 'deny', `There is no route to ${t.destination}: it is dropped (${r.prefix}, by ${by(r)})`); return done(); }
    if (r.type === 'VNetPeering' && !r.open) { step('Route', r.peer, 'deny', `The peering ${r.peer} does not allow access to the other VNet`); return done(); }
    if (r.type === 'Unknown') step('Route', from.vnet.name, 'unknown', r.notes[0]);
    else if (r.type === 'VirtualNetworkGateway') step('Route', r.gateway || 'Gateway', r.learned ? 'unknown' : 'info', r.learned ? `It can only leave through the gateway. Whether the gateway has a route to ${t.destination} is learned over BGP, which is not in the snapshot` : `${r.prefix} is behind the gateway ${r.gateway || ''}`);
    else if (r.type === 'Internet') step('Route', 'Internet', 'info', out.type === 'VirtualAppliance' ? 'The firewall sends it out to the Internet' : `Goes straight out to the Internet, by ${by(r)}`);
    else if (dst) step('Route', r.type === 'VNetPeering' ? r.peer : dst.subnet.vnet.name, 'info', r.type === 'VNetPeering' ? `Over the peering ${r.peer}` : 'Inside the VNet');
    // An answer that comes back another way is dropped by a stateful firewall.
    if (src && dst && t.dst.range) {
      const back = route(m, dst.subnet, { range: t.src.range });
      const hop = (x) => (x.type === 'VirtualAppliance' ? x.ip : '');
      if (hop(back) !== hop(out)) notes.add(`Asymmetric route: it goes ${hop(out) ? `through ${hop(out)}` : 'directly'}, but the answer comes back ${hop(back) ? `through ${hop(back)}` : 'directly'}. A stateful firewall drops such connections.`);
    }
  }

  // ---------- the way in to the destination ----------
  if (dst) {
    nsgs('Inbound', dst, flow);
    step('Destination', where(dst), 'info', dst.nic ? `${dst.config.ip} is in ${dst.subnet.prefixes.join(', ')}` : 'No NIC with this address is in the snapshot: only its subnet was checked');
  } else if (t.dst.range && !isPublic(t.dst.range)) {
    step('Destination', 'Outside the snapshot', 'info', `${t.destination} is not in any VNet: what filters it there is not known here`);
  }
  return done();
}

const WORDS = { allow: 'ALLOWED', deny: 'BLOCKED', unknown: 'NOT KNOWN' };
const title = (t) => `${t.source} -> ${t.destination}, ${t.protocol === 'icmp' ? 'ping' : `${t.protocol.toUpperCase()} ${t.port}`}`;
// To paste in a ticket. A name from Azure can't start a line of its own.
const summary = (t, r) => [`${title(t)}: ${WORDS[r.verdict]}`, ...r.steps.map((s) => `  ${s.stage}${s.name ? ` [${s.name}]` : ''}: ${s.text}`), ...r.notes.map((n) => `  Note: ${n}`)]
  .map((l) => l.replace(/[^\P{C}]+/gu, ' ')).join('\n');

function check(m, bodies) {
  if (!Array.isArray(bodies) || !bodies.length) throw bad('Enter at least one connection');
  if (bodies.length > MAX_CONNECTIONS) throw bad(`Enter at most ${MAX_CONNECTIONS} connections`);
  const all = bodies.map((b, i) => {
    try { return parseTraffic(b || {}); } catch (err) { throw bodies.length > 1 ? bad(`Row ${i + 1}: ${err.message}`) : err; }
  });
  const results = all.map((t) => ({ title: title(t), ...checkOne(m, t) }));
  return { results, summary: all.map((t, i) => summary(t, results[i])).join('\n\n') };
}

module.exports = { check, route, locate };

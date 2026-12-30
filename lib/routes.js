// Where Azure sends a packet: the route a subnet uses, what is at a next hop, and whether a
// peering takes it.
const { parseRange, contains, overlaps, size, isPrivate } = require('./net');

const RANK = { User: 0, Gateway: 1, System: 2 };
const UNUSED = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
const SHOWN = 100; // routes sent with a step

const connected = (v) => v.peerings.filter((p) => p.state === 'Connected');

// The VNet whose gateways a VNet uses: itself, or the peer that lends it its own. Null when there is
// none; undefined when it is not in the snapshot.
function gatewayVnet(m, v) {
  if (v.gateways.length) return v;
  const p = connected(v).find((x) => x.useRemoteGateways);
  return p ? m.vnetById.get(p.remoteId) : null;
}

const sameHop = (a, b) => a.type === b.type && (a.ip || '') === (b.ip || '') && a.remoteId === b.remoteId;

// The route a subnet uses to reach `end`: the longest prefix, and among equal ones a user route,
// then the gateway's, then Azure's own. `inAzure`: the address is in a VNet of the snapshot.
// `learnable`: a route learned over BGP could win. `inner`: a route for only a part of the range,
// that goes elsewhere. `routes`: the table to show.
function route(m, subnet, end, { inAzure = false } = {}) {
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
  for (const p of connected(v)) for (const x of p.prefixes) add(x, 'System', 'VNetPeering', { peer: p.name, remoteId: p.remoteId, open: p.allowAccess });
  // A route of the gateway never wins over that of a VNet or a peering, even when it is more specific.
  const preferred = [...all].filter((r) => r.source === 'System');
  const gv = gatewayVnet(m, v);
  const propagates = !subnet.table?.noBgp;
  // ExpressRoute goes before VPN when both have the same prefix.
  const gateways = [...(gv?.gateways || [])].sort((a, b) => /^expressroute$/i.test(b.kind) - /^expressroute$/i.test(a.kind));
  if (propagates) for (const g of gateways) for (const x of g.prefixes) {
    const range = parseRange(x);
    if (range && !preferred.some((r) => contains(r.range, range))) add(x, 'Gateway', 'VirtualNetworkGateway', { gateway: g.name });
  }
  // With a default route of its own, Azure takes away the routes that drop the private ranges.
  if (!all.some((r) => r.source !== 'System' && r.prefix === '0.0.0.0/0')) for (const x of UNUSED) add(x, 'System', 'None');
  add('0.0.0.0/0', 'System', 'Internet');
  add('::/0', 'System', 'Internet');

  const fits = all.filter((r) => (end.range ? contains(r.range, end.range) : r.prefix === '0.0.0.0/0'));
  fits.sort((a, b) => (size(a.range) < size(b.range) ? -1 : size(a.range) > size(b.range) ? 1 : RANK[a.source] - RANK[b.source]));
  let best = { ...fits[0], notes };
  if (end.range) best.inner = all.find((r) => overlaps(r.range, end.range) && !contains(r.range, end.range) && !sameHop(r, best));
  best.routes = all.map((r) => ({ prefix: r.prefix, source: r.source, name: r.name || r.peer || r.gateway || '', next: [r.type, r.ip].filter(Boolean).join(' '), used: r === fits[0],
    match: fits.includes(r) || !!end.range && overlaps(r.range, end.range) })).sort((a, b) => b.used - a.used || b.match - a.match).slice(0, SHOWN);
  if (subnet.hasTable && !subnet.table) return { type: 'Unknown', notes: ['The route table of the subnet is not in the snapshot.'] };
  // Routes learned over BGP, or from a virtual WAN hub, are not in the configuration.
  if (best.source === 'System' && (best.type === 'None' || best.type === 'Internet')) {
    if (v.vwan) return { type: 'Unknown', routes: best.routes, notes: [`${v.name} is connected to a virtual WAN hub, whose routes are not in the snapshot.`] };
    if (best.type === 'None' && gv !== null && propagates) best = { ...best, type: 'VirtualNetworkGateway', source: 'Gateway', prefix: '', learned: true, inner: undefined };
  } else if (best.source === 'User' && propagates && end.range && isPrivate(end.range) && size(best.range) > size(end.range)) {
    // Between VNets of the snapshot it is only a doubt behind a virtual WAN hub, which routes between them.
    best.learnable = v.vwan || !inAzure && gv !== null && (!gv || gv.gateways.some((g) => g.learns));
  }
  return best;
}

// The connections of these gateways that can carry traffic to or from `end`. The longest remote network
// decides, as in any route table. `sure`: it is the only one that can be; what a connection learns over
// BGP is not in the snapshot, so with one of those it can't be told. `complete`: the list would have it.
function tunnels(m, gateways, end) {
  if (!end.range) return { list: [], complete: false };
  const all = [
    ...m.connections.filter((c) => gateways.includes(c.gateway)),
    ...gateways.filter((g) => g.clientPool.length).map((g) => ({ id: g.id, name: `Point-to-site clients of ${g.name}`, kind: 'Point-to-site', status: '', far: '', gateway: g, prefixes: g.clientPool })),
  ].map((c) => {
    const ranges = c.prefixes.map((prefix) => ({ prefix, range: parseRange(prefix) })).filter((x) => x.range && overlaps(x.range, end.range));
    const whole = ranges.filter((x) => contains(x.range, end.range)).sort((a, b) => (size(a.range) < size(b.range) ? -1 : 1))[0];
    // A remote network that is not in the snapshot could be this one.
    const blind = c.learns || !c.prefixes.length;
    return { c, whole, parts: ranges.filter((x) => !contains(x.range, end.range)), blind };
  });
  const best = all.reduce((a, x) => (x.whole && (a === null || size(x.whole.range) < a) ? size(x.whole.range) : a), null);
  const used = all.filter((x) => x.whole && size(x.whole.range) === best || x.parts.length || x.blind);
  const list = used.map(({ c, whole, parts }) => {
    const hit = whole && size(whole.range) === best;
    return { id: c.id, name: c.name, kind: c.kind, status: c.status, far: c.far, gateway: c.gateway.name, gatewayId: c.gateway.id, sure: !!hit && used.length === 1,
      detail: hit ? `has ${whole.prefix} as a remote network` : parts.length ? `has ${parts.map((x) => x.prefix).join(', ')}, only a part of it, as a remote network`
        : c.learns ? 'learns its networks over BGP, which are not in the snapshot' : 'its remote networks are not in the snapshot' };
  });
  return { list, complete: all.length > 0 };
}

// What has the address of a next hop, seen from a VNet. The same address can be in several VNets: the
// one that can be reached goes first. `reach`: false when there is no direct way to it, null when the
// snapshot can't tell.
function nextHop(m, ip, vnet) {
  const end = parseRange(ip);
  const near = [vnet, ...connected(vnet).map((p) => m.vnetById.get(p.remoteId)).filter(Boolean)];
  const list = [
    ...m.firewalls.filter((f) => f.privateIp && f.privateIp === ip).map((fw) => ({ key: fw.id, name: fw.name, id: fw.id, fw, subnet: fw.subnet, vnet: fw.subnet?.vnet })),
    ...m.places.filter((p) => p.config.ip === ip).map(({ nic, config }) => ({ key: nic.id, name: nic.vm || nic.name, id: nic.id, nic, subnet: config.subnet, vnet: config.subnet?.vnet })),
    ...m.loadBalancers.flatMap((l) => l.frontends.filter((f) => f.ip === ip).map((f) => ({ key: l.id, name: l.name, id: l.id, subnet: null, vnet: f.subnet?.vnet }))),
  ];
  const known = list.find((x) => near.includes(x.vnet)) || list.find((x) => !x.vnet);
  const ranges = [...near.flatMap((v) => v.ranges), ...connected(vnet).flatMap((p) => p.prefixes.map(parseRange).filter(Boolean))];
  const blind = !end || vnet.vwan || connected(vnet).some((p) => !p.prefixes.length && !m.vnetById.has(p.remoteId));
  const reach = end && ranges.some((r) => contains(r, end)) || known?.vnet ? true : blind || known ? null : false;
  return { ip, reach, ...(known || { key: ip, name: ip, subnet: null }) };
}

// Whether a packet from `src` gets from one VNet into the next: { verdict, text } when it does not, or
// when it is not known. A peering only takes what does not come from the VNet at its other end when
// it allows forwarded traffic.
function crossing(from, to, src) {
  if (!to || from === to) return null;
  const p = to.peerings.find((x) => x.remoteId === from.id);
  if (!p) return { verdict: 'unknown', name: to.name, text: `The peering from ${to.name} back to ${from.name} is not in the snapshot` };
  if (p.allowForwarded || src.range && from.ranges.some((r) => contains(r, src.range))) return null;
  if (!src.range) return { verdict: 'unknown', name: p.name, text: `The peering ${p.name} of ${to.name} does not allow forwarded traffic, and whether this counts as such depends on the source address it has by then` };
  return { verdict: 'deny', name: p.name, text: `The peering ${p.name} of ${to.name} does not allow forwarded traffic, and this does not start in ${from.name}: it is dropped` };
}

module.exports = { route, nextHop, crossing, gatewayVnet, tunnels };

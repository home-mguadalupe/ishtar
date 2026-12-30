// The sections of the inventory: columns, and rows as { id, cells }. Cells: see cells.js.
// A filter is a question about a row: `x` is the resource, `c` gives the text of a column.
const { lastName } = require('./model');
const { fromInternet } = require('./audit');
const { room } = require('./reach');
const { holder } = require('./details');
const { plain, to, ip, subnetName, asgCell, NO_NSG, subnetNsg, nicNsg, open, wayOut } = require('./cells');

const yes = (v) => (v ? 'Yes' : 'No');
const group = (g) => `IP group ${lastName(g)}`;
const own = (n) => n.rules.filter((r) => !r.isDefault);
const fromAnyone = (r) => r.direction === 'Inbound' && r.access === 'Allow' && !r.srcAsgs.length && r.src.some(fromInternet);
const ports = (r) => `${r.protocol === '*' ? 'any' : r.protocol} ${r.ports.join(', ')}`;

const SECTIONS = {
  nics: { title: 'NICs', group: 'Network', cols: ['NIC', 'VM', 'Private IP', 'Public IP', 'Open to the Internet', 'NSG on subnet', 'NSG on NIC', 'Subnet', 'VNet', 'IP forwarding', 'Private endpoint', 'Resource group', 'Location', 'Subscription'],
    note: 'One row for each IP address, so a NIC with several has several rows. Open to the Internet: the ports that anyone reaches on the public IP of the NIC, after both NSGs. What a load balancer, application gateway or firewall publishes is not part of it.',
    filters: { 'With a public IP': (x, c) => !!c('Public IP'), 'Open to the Internet': (x, c) => !['', 'Nothing', 'Not known'].includes(c('Open to the Internet')),
      'Without any NSG': (x, c) => !x.hasNsg && c('NSG on subnet') === 'None', 'Not attached': (x) => !x.vm && !x.privateEndpoint, 'IP forwarding': (x) => x.forwarding },
    rows: (m) => m.nics.flatMap((n) => n.ips.map((c) => [n, to(n), n.vm, ip(c.ip), ip(c.pip?.ip || c.pip?.name), open(n, c), c.subnet ? subnetNsg(c.subnet) : '', nicNsg(n), to(c.subnet) || lastName(c.subnetId), to(c.subnet?.vnet), yes(n.forwarding), n.privateEndpoint, n.rg, n.location, n.sub])) },
  subnets: { title: 'Subnets', group: 'Network', cols: ['VNet', 'Subnet', 'Addresses', 'IPs in use', 'Free IPs', 'NSG', 'Route table', 'Way out', 'NICs', 'Delegated to', 'Service endpoints', 'Subscription'],
    note: 'IPs in use counts IP configurations, and leaves out the five addresses that Azure keeps. Some services, such as application gateways, take more than they show.',
    filters: { 'Without an NSG': (s) => !s.hasNsg && !NO_NSG.test(s.name), 'Without a route table': (s) => !s.hasTable, 'Over 80% full': (s) => room(s).percent >= 80, Empty: (s) => !room(s).used && !NO_NSG.test(s.name) },
    rows: (m) => m.subnets.map((s) => { const r = room(s); return [s, to(s.vnet), to(s), s.prefixes, r.used, r.free, subnetNsg(s), s.table ? to(s.table) : s.hasTable ? 'Not in the snapshot' : '', wayOut(m, s), s.nics.length, s.delegations, s.serviceEndpoints, s.sub]; }) },
  vnets: { title: 'VNets', group: 'Network', cols: ['Name', 'Addresses', 'Subnets', 'NICs', 'Peered with', 'Gateway', 'DNS servers', 'DDoS plan', 'Resource group', 'Location', 'Subscription'],
    filters: { 'Without peerings': (v) => !v.peerings.length },
    rows: (m) => m.vnets.map((v) => [v, to(v), v.prefixes, v.subnets.length, new Set(v.subnets.flatMap((s) => s.nics)).size, v.peerings.map((p) => to(m.vnetById.get(p.remoteId)) || lastName(p.remoteId)), v.gateways.map((g) => to(g)), v.dns.length ? v.dns : 'Azure', yes(v.ddos), v.rg, v.location, v.sub]) },
  peerings: { title: 'Peerings', group: 'Network', cols: ['VNet', 'Peering', 'To', 'State', 'Remote addresses', 'Forwarded traffic', 'Gateway transit', 'Uses remote gateways', 'Subscription'],
    filters: { 'Not connected': (v, c) => c('State') !== 'Connected' },
    rows: (m) => m.vnets.flatMap((v) => v.peerings.map((p) => [v, to(v), p.name, to(m.vnetById.get(p.remoteId)) || lastName(p.remoteId), { t: p.state, tone: p.state === 'Connected' ? 'ok' : 'err' }, p.prefixes, yes(p.allowForwarded), yes(p.allowGatewayTransit), yes(p.useRemoteGateways), v.sub])) },
  routes: { title: 'Routes', group: 'Network', cols: ['Route table', 'Route', 'Prefix', 'Next hop', 'Next hop IP', 'Subnets', 'Gateway routes', 'Subscription'],
    filters: { 'On no subnet': (t) => !t.subnets.length },
    rows: (m) => m.routeTables.flatMap((t) => t.routes.map((r) => [t, to(t), r.name, r.prefix, r.nextHopType, ip(r.nextHopIp), t.subnets.map((s) => to(s, subnetName(s))), t.noBgp ? 'Not learned' : 'Learned', t.sub])) },
  nsgs: { title: 'NSGs', group: 'Security groups', cols: ['Name', 'Inbound rules', 'Outbound rules', 'Allowed from anyone', 'Subnets', 'NICs', 'Resource group', 'Location', 'Subscription'],
    note: 'Rules without the six default ones. Allowed from anyone: inbound rules that allow the whole Internet, even if a rule before them blocks part of it.',
    filters: { 'Allow from anyone': (n) => n.rules.some(fromAnyone), 'Not in use': (n) => !n.subnets.length && !n.nics.length },
    rows: (m) => m.nsgs.map((n) => [n, to(n), ...['Inbound', 'Outbound'].map((d) => own(n).filter((r) => r.direction === d).length), n.rules.filter(fromAnyone).map((r) => `${r.name} (${ports(r)})`), n.subnets.map((s) => to(s, subnetName(s))), n.nics.map((x) => to(x)), n.rg, n.location, n.sub]) },
  nsgrules: { title: 'NSG rules', group: 'Security groups', cols: ['NSG', 'Direction', 'Priority', 'Rule', 'Action', 'Source', 'Destination', 'Protocol', 'Ports', 'Description', 'Subscription'], note: 'Without the six default rules that every NSG has.',
    filters: { 'Allow from anyone': (n, c) => { const name = c('Rule'), d = c('Direction'); return n.rules.some((r) => r.name === name && r.direction === d && fromAnyone(r)); }, Inbound: (n, c) => c('Direction') === 'Inbound', Outbound: (n, c) => c('Direction') === 'Outbound', Deny: (n, c) => c('Action') === 'Deny' },
    rows: (m) => m.nsgs.flatMap((n) => ['Inbound', 'Outbound'].flatMap((d) => own(n).filter((r) => r.direction === d).map((r) => [n, to(n), d, r.priority, r.name, r.access, [...r.src, ...r.srcAsgs.map(asgCell(m))], [...r.dst, ...r.dstAsgs.map(asgCell(m))], r.protocol, r.ports, r.description, n.sub]))) },
  asgs: { title: 'Application security groups', group: 'Security groups', cols: ['Name', 'NICs', 'Used in NSGs', 'Location', 'Subscription'],
    rows: (m) => m.asgs.map((g) => [g, to(g), m.nics.filter((n) => n.ips.some((c) => c.asgs.includes(g.id))).map((n) => to(n)), m.nsgs.filter((n) => n.rules.some((r) => r.srcAsgs.includes(g.id) || r.dstAsgs.includes(g.id))).map((n) => to(n)), g.location, g.sub]) },
  publicips: { title: 'Public IPs', group: 'Addresses', cols: ['Name', 'Address', 'SKU', 'Allocation', 'DNS name', 'Used by', 'Location', 'Subscription'],
    filters: { 'Not in use': (p) => !p.attachedTo, 'Basic SKU': (p) => /^basic$/i.test(p.sku) },
    rows: (m) => m.publicIps.map((p) => [p, to(p), ip(p.ip), p.sku, p.method, p.fqdn, holder(m, p), p.location, p.sub]) },
  privateendpoints: { title: 'Private endpoints', group: 'Addresses', cols: ['Name', 'Private IP', 'Resource', 'Service', 'State', 'VNet', 'Subnet', 'Subscription'], rows: (m) => m.privateEndpoints.map((e) => [e, to(e), e.ips.map(ip), e.target, e.groups, e.state, to(e.subnet?.vnet), to(e.subnet), e.sub]) },
  natgateways: { title: 'NAT gateways', group: 'Addresses', cols: ['Name', 'Public IPs', 'Subnets', 'Location', 'Subscription'], rows: (m) => m.natGateways.map((g) => [g, to(g), g.pips.map((p) => ip(p.ip)), g.subnets.map((s) => to(s, subnetName(s))), g.location, g.sub]) },
  firewalls: { title: 'Azure Firewalls', group: 'Firewall', cols: ['Name', 'Tier', 'Policy', 'Private IP', 'Public IPs', 'VNet', 'Rules', 'Threat intelligence', 'Zones', 'Location', 'Subscription'],
    rows: (m) => m.firewalls.map((f) => [f, f.name, f.tier, f.policy?.name || (f.classic ? 'Classic rules' : `${lastName(f.policyId)} (not in the snapshot)`), f.privateIp, f.publicIps, f.subnet?.vnet.name || (f.hub ? `Hub ${lastName(f.hub)}` : ''), f.rules.length, f.threatIntel, f.zones, f.location, f.sub]) },
  fwrules: { title: 'Firewall rules', group: 'Firewall', cols: ['Policy', 'Type', 'Group', 'Collection', 'Priority', 'Rule', 'Action', 'Source', 'Destination', 'Protocol', 'Ports', 'Translated to'],
    note: 'In the order in which each policy is evaluated: DNAT, network, application; then by priority. Rules of a parent policy come before all of these.',
    rows: (m) => [...m.policies.map((p) => [p, p.rules.filter((r) => r.owner === p.id)]), ...m.firewalls.filter((f) => f.classic).map((f) => [f, f.rules])].flatMap(([p, rules]) => rules.map((r) => [p, p.name,
      { nat: 'DNAT', network: 'Network', application: 'Application' }[r.kind], r.group, r.collection, r.group ? `${r.groupPriority} / ${r.priority}` : r.priority, r.name, r.action,
      [...r.src, ...r.srcGroups.map(group)], [...r.dst, ...r.dstGroups.map(group), ...r.fqdns, ...r.urls, ...r.fqdnTags.map((t) => `Tag ${t}`), ...r.webCategories.map((c) => `Category ${c}`)], r.protocols, r.ports, r.translated ? `${r.translated.address}:${r.translated.port}` : ''])) },
  fwpolicies: { title: 'Firewall policies', group: 'Firewall', cols: ['Name', 'Tier', 'Parent policy', 'Own rules', 'Firewalls', 'Threat intelligence', 'IDPS', 'DNS proxy', 'TLS inspection', 'Location', 'Subscription'],
    rows: (m) => m.policies.map((p) => [p, p.name, p.tier, lastName(p.baseId), p.ownRules.length, p.firewalls.map((f) => f.name), p.threatIntel, p.idps, yes(p.dnsProxy), yes(p.tls), p.location, p.sub]) },
  ipgroups: { title: 'IP groups', group: 'Firewall', cols: ['Name', 'Addresses', 'Used by rules', 'Location', 'Subscription'], rows: (m) => m.ipGroups.map((g) => [g, g.name, g.addresses, g.usedBy, g.location, g.sub]) },
  loadbalancers: { title: 'Load balancers', group: 'Delivery', cols: ['Name', 'SKU', 'Frontends', 'Rules', 'Inbound NAT', 'Location', 'Subscription'],
    rows: (m) => m.loadBalancers.map((l) => [l, l.name, l.sku, l.frontends.map((f) => f.pip?.ip || f.ip || f.name), l.rules.map((r) => `${r.protocol} ${r.port} → ${r.backendPort}`), l.natRules.map((r) => `${r.protocol} ${r.port} → ${r.backendPort}`), l.location, l.sub]) },
  appgateways: { title: 'App gateways', group: 'Delivery', cols: ['Name', 'Tier', 'WAF', 'Frontends', 'Listeners', 'TLS policy', 'Location', 'Subscription'],
    rows: (m) => m.appGateways.map((g) => [g, g.name, g.tier, g.waf, g.frontends.map((f) => f.pip?.ip || f.ip || f.name), g.listeners.map((l) => `${l.name} (${l.protocol}${l.host ? ` ${l.host}` : ''})`), g.ssl.name || g.ssl.min || 'Default', g.location, g.sub]) },
  gateways: { title: 'VPN and ExpressRoute', group: 'Hybrid', cols: ['Gateway', 'Type', 'SKU', 'VNet', 'Public IPs', 'BGP', 'Active-active', 'Location', 'Subscription'], rows: (m) => m.gateways.map((g) => [g, g.name, g.kind, g.sku, g.subnet?.vnet.name || '', g.pips.map((p) => p.ip), yes(g.bgp), yes(g.activeActive), g.location, g.sub]) },
  connections: { title: 'VPN connections', group: 'Hybrid', cols: ['Connection', 'Type', 'Gateway', 'Remote gateway', 'Remote networks', 'IKE', 'Status', 'Subscription'], rows: (m) => m.connections.map((c) => [c, c.name, c.kind, c.gateway?.name || '', c.local ? `${c.local.name} (${c.local.ip})` : '', c.local?.prefixes || [], c.ike, c.status, c.sub]) },
};

const sections = (m) => Object.entries(SECTIONS).map(([id, s]) => ({ id, title: s.title, group: s.group, count: s.rows(m).length }));
function section(m, id) {
  if (!Object.hasOwn(SECTIONS, id)) throw Object.assign(new Error('There is no such section'), { status: 404 });
  const s = SECTIONS[id], filters = Object.entries(s.filters || {});
  const rows = s.rows(m).map(([x, ...cells]) => {
    const c = (col) => plain(cells[s.cols.indexOf(col)]);
    // `f`: the filters that the row passes, by their place in the list.
    return { id: x.raw?.id || m.byId.get(x.id)?.raw.id || x.id, subId: x.subId || x.vnet?.subId, cells, f: filters.flatMap(([, test], i) => (test(x, c) ? [i] : [])) };
  });
  return { id, title: s.title, note: s.note || '', cols: s.cols, filters: filters.map(([label], i) => ({ label, count: rows.filter((r) => r.f.includes(i)).length })), rows };
}

module.exports = { sections, section };

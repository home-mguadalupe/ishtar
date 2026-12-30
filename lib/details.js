// One resource in words, and the map of the network. Cells: see cells.js.
const { lastName } = require('./model');
const { room } = require('./reach');
const { to, ip, subnetName, asgCell, subnetNsg, nicNsg, open, wayOut } = require('./cells');

const yes = (v) => (v ? 'Yes' : 'No');
const RULES = ['Priority', 'Rule', 'Action', 'Source', 'Destination', 'Ports'];
const NICS = ['NIC', 'VM', 'Private IP', 'Public IP', 'Open to the Internet'];

const ruleTables = (m, nsg, where = '') => ['Inbound', 'Outbound'].map((d) => ({ title: `${d} rules${where}`, cols: RULES,
  rows: nsg.rules.filter((r) => r.direction === d).map((r) => [r.priority, r.isDefault ? `${r.name} (default)` : r.name, r.access, [...r.src, ...r.srcAsgs.map(asgCell(m))], [...r.dst, ...r.dstAsgs.map(asgCell(m))],
    [r.protocol === '*' ? 'Any protocol' : r.protocol.toUpperCase(), r.ports.includes('*') ? 'every port' : r.ports.join(', ')].join(r.protocol === '*' ? ', ' : ' ')]) }));
const nicRows = (nics, only = () => true) => nics.flatMap((n) => n.ips.filter(only).map((c) => [to(n), n.vm || (n.privateEndpoint && `Private endpoint ${n.privateEndpoint}`), ip(c.ip), ip(c.pip?.ip), open(n, c)]));
const subnetRows = (m, subnets) => subnets.map((s) => { const r = room(s); return [to(s), s.prefixes, `${r.used} of ${r.usable}`, subnetNsg(s), wayOut(m, s)]; });
const SUBNETS = ['Subnet', 'Addresses', 'IPs in use', 'NSG', 'Way out'];

const KINDS = {
  nic: (m, n) => {
    const nsgs = [...new Map([...n.ips.map((c) => c.subnet).filter((s) => s?.nsg).map((s) => [s.nsg.id, [s.nsg, `of ${s.nsg.name}, on the subnet`]]), ...(n.nsg ? [[n.nsg.id, [n.nsg, `of ${n.nsg.name}, on the NIC`]]] : [])]).values()];
    return {
      facts: [['VM', n.vm], ['Private endpoint', n.privateEndpoint], ['Private IP', n.ips.map((c) => ip(c.ip))], ['Public IP', n.ips.filter((c) => c.pip).map((c) => ip(c.pip.ip || c.pip.name))],
        ['Open to the Internet', n.ips.some((c) => c.pip) ? n.ips.filter((c) => c.pip).map((c) => open(n, c)) : 'It has no public IP of its own'],
        ['Subnet', [...new Set(n.ips.map((c) => c.subnet).filter(Boolean))].map((s) => to(s, subnetName(s)))], ['NSG on the subnet', [...new Set(n.ips.map((c) => c.subnet).filter(Boolean))].map(subnetNsg)], ['NSG on the NIC', nicNsg(n) || 'None'],
        ['Way out', [...new Set(n.ips.map((c) => c.subnet).filter(Boolean))].map((s) => wayOut(m, s))], ['Security groups (ASG)', [...new Set(n.ips.flatMap((c) => c.asgs))].map(asgCell(m))], ['IP forwarding', yes(n.forwarding)]],
      note: nsgs.length > 1 ? 'Both NSGs have to allow a connection.' : '',
      tables: nsgs.flatMap(([g, where]) => ruleTables(m, g, ` ${where}`)),
    };
  },
  subnet: (m, s) => {
    const r = room(s);
    return {
      facts: [['VNet', to(s.vnet)], ['Addresses', s.prefixes.map(ip)], ['IPs in use', `${r.used} of ${r.usable} (${r.free} free)`], ['NSG', subnetNsg(s)], ['Route table', s.table ? to(s.table) : s.hasTable ? 'Not in the snapshot' : 'None'], ['Way out', wayOut(m, s)],
        ['Delegated to', s.delegations], ['Service endpoints', s.serviceEndpoints]],
      tables: [{ title: 'NICs', cols: NICS, rows: nicRows(s.nics, (c) => c.subnet === s) }, ...(s.nsg ? ruleTables(m, s.nsg) : []),
        ...(s.table ? [{ title: 'Routes', cols: ['Route', 'Prefix', 'Next hop'], rows: s.table.routes.map((x) => [x.name, x.prefix, [x.nextHopType, x.nextHopIp].filter(Boolean).join(' ')]) }] : [])],
    };
  },
  nsg: (m, n) => ({
    facts: [['Subnets', n.subnets.map((s) => to(s, subnetName(s)))], ['NICs', n.nics.map((x) => to(x))], ...(n.subnets.length + n.nics.length ? [] : [['In use', { t: 'No: it is on no subnet and no NIC', tone: 'warn' }]])],
    note: 'The first rule that matches decides, lowest priority number first.', tables: ruleTables(m, n),
  }),
  vnet: (m, v) => ({
    facts: [['Addresses', v.prefixes.map(ip)], ['DNS servers', v.dns.length ? v.dns.map(ip) : 'Azure'], ['Gateway', v.gateways.map((g) => to(g))], ['DDoS plan', yes(v.ddos)]],
    tables: [{ title: 'Subnets', cols: SUBNETS, rows: subnetRows(m, v.subnets) },
      { title: 'Peerings', cols: ['Peering', 'To', 'State', 'Remote addresses'], rows: v.peerings.map((p) => [p.name, to(m.vnetById.get(p.remoteId)) || lastName(p.remoteId), { t: p.state, tone: p.state === 'Connected' ? 'ok' : 'err' }, p.prefixes]) }],
  }),
  table: (m, t) => ({
    facts: [['Gateway routes', t.noBgp ? 'Not learned' : 'Learned']],
    tables: [{ title: 'Routes', cols: ['Route', 'Prefix', 'Next hop'], rows: t.routes.map((x) => [x.name, x.prefix, [x.nextHopType, x.nextHopIp].filter(Boolean).join(' ')]) }, { title: 'Subnets', cols: SUBNETS, rows: subnetRows(m, t.subnets).map((r, i) => [to(t.subnets[i], subnetName(t.subnets[i])), ...r.slice(1)]) }],
  }),
  asg: (m, g) => {
    const uses = (r) => r.srcAsgs.includes(g.id) || r.dstAsgs.includes(g.id);
    return { facts: [], tables: [{ title: 'NICs', cols: NICS, rows: nicRows(m.nics, (c) => c.asgs.includes(g.id)) },
      { title: 'Rules that use it', cols: ['NSG', 'Direction', ...RULES], rows: m.nsgs.flatMap((n) => ruleTables(m, { rules: n.rules.filter(uses) }).flatMap((t) => t.rows.map((r) => [to(n), t.title.split(' ')[0], ...r]))) }] };
  },
  pip: (m, p) => {
    const nics = m.nics.filter((n) => n.ips.some((c) => c.pip === p));
    return { facts: [['Address', ip(p.ip)], ['SKU', p.sku], ['DNS name', p.fqdn], ['Used by', holder(m, p) || { t: 'Nothing', tone: 'warn' }]], tables: nics.length ? [{ title: 'NIC', cols: NICS, rows: nicRows(nics, (c) => c.pip === p) }] : [] };
  },
};

// What holds a public IP: the resource, when it is in the snapshot.
function holder(m, p) {
  if (!p.attachedTo) return '';
  const id = p.attachedTo.split('/').slice(0, 9).join('/');
  return to(m.byId.get(id)) || lastName(id);
}

// null for what has no description of its own.
function describe(m, id) {
  const lists = { nic: m.nics, subnet: m.subnets, nsg: m.nsgs, vnet: m.vnets, table: m.routeTables, asg: m.asgs, pip: m.publicIps };
  for (const [kind, list] of Object.entries(lists)) {
    const x = list.find((r) => r.id === id);
    if (x) return { sub: x.sub, note: '', ...KINDS[kind](m, x) };
  }
  return null;
}

// VNets with their subnets, and what is in each one.
function map(m) {
  return m.vnets.map((v) => ({ ...to(v), prefixes: v.prefixes, location: v.location, sub: v.sub, subId: v.subId,
    peers: v.peerings.map((p) => ({ ...(to(m.vnetById.get(p.remoteId)) || { t: lastName(p.remoteId) }), state: p.state })),
    subnets: v.subnets.map((s) => ({ ...to(s), prefixes: s.prefixes, ...room(s), nsg: subnetNsg(s), out: wayOut(m, s),
      inside: [...m.firewalls.filter((f) => f.subnet === s).map((f) => ({ ...to(f), kind: 'Azure Firewall', ip: f.privateIp, pip: f.publicIps[0] || '' })), ...m.gateways.filter((g) => g.subnet === s).map((g) => ({ ...to(g), kind: 'Gateway', ip: '', pip: g.pips[0]?.ip || '' })),
        ...s.nics.flatMap((n) => n.ips.filter((c) => c.subnet === s).map((c) => ({ id: n.id, t: n.vm || n.privateEndpoint || n.name, kind: n.vm ? 'VM' : n.privateEndpoint ? 'Private endpoint' : 'NIC', ip: c.ip, pip: c.pip?.ip || '', open: open(n, c) })))] })) }));
}

module.exports = { describe, map, holder };

// The cells of a table. One is text, a number, a list of cells, or { t, id?, ip?, tone? }: the text, the
// resource that it opens, whether it is an address to look up, and ok, warn or err.
const { lastName } = require('./model');
const { exposure } = require('./reach');

const plain = (c) => (Array.isArray(c) ? c.map(plain).join(', ') : c && typeof c === 'object' ? c.t : String(c ?? ''));
const to = (x, t = x?.name) => (x ? { t, id: x.id } : '');
const ip = (t) => (t ? { t, ip: true } : '');
const subnetName = (s) => `${s.vnet.name} / ${s.name}`;
const MISSING = { t: 'Not in the snapshot', tone: 'warn' };
const asgCell = (m) => (g) => (m.byId.has(g) ? { t: `ASG ${m.byId.get(g).name}`, id: g } : `ASG ${lastName(g)}`);

// Azure does not take an NSG on these, or the service brings its own protection.
const NO_NSG = /^(GatewaySubnet|AzureFirewallSubnet|AzureFirewallManagementSubnet|RouteServerSubnet|AzureBastionSubnet)$/i;
const subnetNsg = (s) => (s.nsg ? to(s.nsg) : s.hasNsg ? MISSING : NO_NSG.test(s.name) ? 'Not needed' : { t: 'None', tone: 'err' });
const nicNsg = (n) => (n.nsg ? to(n.nsg) : n.hasNsg ? MISSING : '');

const TONE = { closed: 'ok', open: 'warn', danger: 'err', unknown: '' };
const open = (nic, c) => { const e = exposure(nic, c); return e ? { t: e.text, tone: TONE[e.state] } : ''; };

// Where the traffic to the Internet goes, as far as the subnet itself says.
function wayOut(m, s) {
  const d = s.table?.routes.find((r) => r.prefix === '0.0.0.0/0');
  if (d && d.nextHopType !== 'Internet') {
    const fw = m.firewalls.find((f) => f.privateIp && f.privateIp === d.nextHopIp);
    return fw ? to(fw, `${fw.name} (${d.nextHopIp})`) : [d.nextHopType, d.nextHopIp].filter(Boolean).join(' ');
  }
  if (s.hasTable && !s.table) return MISSING;
  const nat = s.natGateway && m.natGateways.find((g) => g.id === s.natGateway);
  if (s.natGateway) return nat ? to(nat, `NAT gateway ${nat.name}`) : `NAT gateway ${lastName(s.natGateway)}`;
  return d ? 'Internet' : 'No route of its own';
}

module.exports = { plain, to, ip, subnetName, asgCell, NO_NSG, subnetNsg, nicNsg, open, wayOut };

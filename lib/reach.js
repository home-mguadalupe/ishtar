// What anyone on the Internet can open on a NIC, and how full a subnet is.
const { parseRange, parsePort, size } = require('./net');
const { evalNsg } = require('./match');

// Stands for "anyone": a public address that belongs to nobody (RFC 5737). Rules for the addresses of an
// office or for a service tag such as AzureFrontDoor are not for anyone, so they don't count.
const ANYONE = { range: parseRange('192.0.2.1') };
const LAST = 65535;

// The TCP and UDP ports that every one of `nsgs` allows from anyone, as { tcp: [[from, to]], udp: [...] }.
function openPorts(nsgs, dst, subnet) {
  const out = {};
  for (const protocol of ['tcp', 'udp']) {
    // Between two of these ports, the answer is always the same.
    const cuts = new Set([1]);
    for (const n of nsgs) for (const r of n.rules) for (const p of r.direction === 'Inbound' ? r.ports : []) {
      const x = parsePort(p);
      if (x) { cuts.add(Math.max(1, x[0])); if (x[1] < LAST) cuts.add(x[1] + 1); }
    }
    const from = [...cuts].sort((a, b) => a - b);
    out[protocol] = [];
    from.forEach((port, i) => {
      if (!nsgs.every((n) => evalNsg(n, 'Inbound', { src: ANYONE, dst, protocol, port }, subnet).rule?.access === 'Allow')) return;
      const to = (from[i + 1] || LAST + 1) - 1, last = out[protocol].at(-1);
      if (last && last[1] === port - 1) last[1] = to; else out[protocol].push([port, to]);
    });
  }
  return out;
}

const MGMT = [22, 3389, 5985, 5986];
// For an IP configuration of a NIC: null without a public IP, else { text, state } where the state is
// closed, open, danger (management ports, or every port) or unknown.
function exposure(nic, c) {
  if (!c.pip) return null;
  if (!c.subnet || c.subnet.hasNsg && !c.subnet.nsg || nic.hasNsg && !nic.nsg) return { text: 'Not known', state: 'unknown' };
  const nsgs = [c.subnet.nsg, nic.nsg].filter(Boolean);
  // Without any NSG, a Standard public IP lets nothing in and a Basic one lets everything in.
  const open = nsgs.length ? openPorts(nsgs, { range: parseRange(c.ip), asgs: c.asgs }, c.subnet)
    : /^basic$/i.test(c.pip.sku) ? { tcp: [[1, LAST]], udp: [[1, LAST]] } : { tcp: [], udp: [] };
  const all = (l) => l.length === 1 && l[0][0] === 1 && l[0][1] === LAST;
  if (all(open.tcp) && all(open.udp)) return { text: 'Every port', state: 'danger' };
  const text = ['tcp', 'udp'].filter((p) => open[p].length).map((p) => `${p.toUpperCase()} ${all(open[p]) ? 'every port' : open[p].map(([a, b]) => (a === b ? a : `${a}-${b}`)).join(', ')}`).join(' · ');
  if (!text) return { text: 'Nothing', state: 'closed' };
  return { text, state: open.tcp.some(([a, b]) => MGMT.some((p) => a <= p && p <= b)) ? 'danger' : 'open' };
}

// The IPv4 addresses of a subnet. Azure keeps five of each prefix for itself.
function room(s) {
  const usable = s.ranges.filter((r) => r.v === 4).reduce((a, r) => a + Math.max(0, Number(size(r)) - 5), 0);
  const seen = s.nics.reduce((a, n) => a + n.ips.filter((c) => c.subnet === s).length, 0);
  const used = Math.min(usable, Math.max(s.used, seen));
  return { usable, used, free: usable - used, percent: usable ? Math.round(used / usable * 100) : 0 };
}

module.exports = { exposure, openPorts, room };

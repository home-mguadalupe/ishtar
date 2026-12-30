// IP addresses and networks as ranges { v, lo, hi } of BigInts.
const net = require('node:net');

function ipToInt(ip) {
  if (net.isIPv4(ip)) return { v: 4, n: ip.split('.').reduce((a, x) => a * 256n + BigInt(x), 0n) };
  if (!net.isIPv6(ip) || ip.includes('%')) return null;
  let s = ip;
  const dotted = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const n = ipToInt(dotted[2]).n;
    s = `${dotted[1]}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const [a, b] = s.split('::');
  const left = a ? a.split(':') : [], right = b ? b.split(':') : [];
  const all = b === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return { v: 6, n: all.reduce((x, h) => x * 65536n + BigInt(`0x${h}`), 0n) };
}

// "10.0.0.0/8", "10.0.0.1" or "10.0.0.1-10.0.0.9" as a range; null for anything else (a name, a tag).
function parseRange(text) {
  const s = String(text ?? '').trim();
  const dash = s.match(/^([^-/]+)-([^-/]+)$/);
  if (dash) {
    const a = ipToInt(dash[1].trim()), b = ipToInt(dash[2].trim());
    return a && b && a.v === b.v && a.n <= b.n ? { v: a.v, lo: a.n, hi: b.n } : null;
  }
  const [ip, len, more] = s.split('/');
  const a = ipToInt(ip);
  if (!a || more !== undefined) return null;
  const bits = a.v === 4 ? 32 : 128;
  if (len === undefined) return { v: a.v, lo: a.n, hi: a.n };
  if (!/^\d{1,3}$/.test(len) || Number(len) > bits) return null;
  const size = 1n << BigInt(bits - Number(len));
  const lo = (a.n / size) * size;
  return { v: a.v, lo, hi: lo + size - 1n };
}

const contains = (a, b) => a.v === b.v && a.lo <= b.lo && a.hi >= b.hi;
const overlaps = (a, b) => a.v === b.v && a.lo <= b.hi && b.lo <= a.hi;
const size = (r) => r.hi - r.lo + 1n;

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'].map(parseRange);
const SPECIAL = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '168.63.129.16/32', '224.0.0.0/3', '::/127', 'fe80::/10', 'ff00::/8'].map(parseRange);
// What Azure calls IANAPrivateRanges (RFC 1918 and RFC 6598).
const IANA_PRIVATE = PRIVATE.slice(0, 4);
const isPrivate = (r) => PRIVATE.some((p) => contains(p, r));
const isPublic = (r) => ![...PRIVATE, ...SPECIAL].some((p) => overlaps(p, r));

// "*", "443" or "8000-8100" as [from, to]; null when it is none of them.
function parsePort(text) {
  const s = String(text ?? '').trim();
  if (s === '*' || /^any$/i.test(s)) return [0, 65535];
  const m = s.match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
  return m ? [Number(m[1]), Number(m[2] ?? m[1])] : null;
}
const portsInclude = (ports, port) => ports.some((p) => { const r = parsePort(p); return r && port >= r[0] && port <= r[1]; });
const allPorts = (ports) => ports.some((p) => { const r = parsePort(p); return r && r[0] <= 1 && r[1] === 65535; });

module.exports = { parseRange, contains, overlaps, size, IANA_PRIVATE, isPrivate, isPublic, parsePort, portsInclude, allPorts };

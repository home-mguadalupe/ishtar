// What changed between two snapshots, from the point of view of security.
const { label, isAny } = require('./match');
const { lastName } = require('./model');
const { CHECKS } = require('./audit');

const text = (v) => (Array.isArray(v) ? [...v].sort().join(', ') : String(v ?? ''));

// Everything that is compared: key -> { area, object, id, sub, fields, open }.
function items(m) {
  const out = new Map();
  const put = (area, key, x, object, fields, open = false) => out.set(`${area}|${key}`, { area, object, id: x.id, sub: x.sub || '', fields: Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, text(v)])), open });
  for (const [owner, rules] of [...m.policies.map((p) => [p, p.ownRules]), ...m.firewalls.filter((f) => f.classic).map((f) => [f, f.rules])]) {
    const seen = new Map(); // rules may share a name
    for (const r of rules) {
      const name = `${r.kind}|${label(r)}`;
      const n = seen.get(name) || 0;
      seen.set(name, n + 1);
      put('Firewall rule', `${owner.id}|${name}|${n}`, owner, `${owner.name} › ${label(r)}`, {
        action: r.action, priority: `${r.groupPriority} / ${r.priority}`, source: [...r.src, ...r.srcGroups.map(lastName)], destination: [...r.dst, ...r.dstGroups.map(lastName), ...r.fqdns, ...r.urls, ...r.fqdnTags, ...r.webCategories],
        protocols: r.protocols, ports: r.ports, ...(r.translated && { translated: `${r.translated.address}:${r.translated.port}` }) }, r.action !== 'Deny' && [...r.src, ...r.dst].some(isAny));
    }
  }
  for (const p of m.policies) put('Firewall policy', p.id, p, p.name, { tier: p.tier, 'threat intelligence': p.threatIntel, IDPS: p.idps, 'DNS proxy': p.dnsProxy, 'parent policy': lastName(p.baseId) });
  for (const f of m.firewalls) put('Azure Firewall', f.id, f, f.name, { policy: lastName(f.policyId), 'private IP': f.privateIp, 'public IPs': f.publicIps, 'threat intelligence': f.threatIntel, logs: f.diagnostics === null ? 'unknown' : f.diagnostics });
  for (const g of m.ipGroups) put('IP group', g.id, g, g.name, { addresses: g.addresses }, g.addresses.some(isAny));
  for (const n of m.nsgs) for (const r of n.rules) {
    if (r.isDefault) continue;
    put('NSG rule', `${n.id}|${r.name}`, n, `${n.name} › ${r.name}`, { access: r.access, direction: r.direction, priority: r.priority, source: [...r.src, ...r.srcAsgs.map(lastName)], destination: [...r.dst, ...r.dstAsgs.map(lastName)], protocol: r.protocol, ports: r.ports },
      r.access === 'Allow' && r.direction === 'Inbound' && r.src.some((s) => isAny(s) || /^internet$/i.test(s)));
  }
  for (const v of m.vnets) {
    put('VNet', v.id, v, v.name, { addresses: v.prefixes });
    for (const p of v.peerings) put('Peering', `${v.id}|${p.name}`, v, `${v.name} › ${p.name}`, { to: lastName(p.remoteId), state: p.state, 'remote gateways': p.useRemoteGateways, 'forwarded traffic': p.allowForwarded });
  }
  for (const s of m.subnets) put('Subnet', s.id, s, `${s.vnet.name} / ${s.name}`, { addresses: s.prefixes, NSG: s.nsg?.name || (s.hasNsg ? '(not in the snapshot)' : 'none'), 'route table': s.table?.name || (s.hasTable ? '(not in the snapshot)' : 'none') });
  for (const t of m.routeTables) for (const r of t.routes) put('Route', `${t.id}|${r.name}`, t, `${t.name} › ${r.name}`, { prefix: r.prefix, 'next hop': [r.nextHopType, r.nextHopIp].filter(Boolean).join(' ') });
  for (const p of m.publicIps) put('Public IP', p.id, p, p.name, { address: p.ip, 'used by': p.attachedTo ? p.attachedTo.split('/')[8] : 'nothing' });
  for (const g of m.appGateways) put('Application Gateway', g.id, g, g.name, { tier: g.tier, WAF: g.waf, TLS: g.ssl.min || g.ssl.name, listeners: g.listeners.map((l) => `${l.name} (${l.protocol})`) });
  for (const c of m.connections) put('VPN connection', c.id, c, c.name, { type: c.kind, IKE: c.ike, 'remote networks': c.local?.prefixes || [], 'remote gateway': c.local?.ip || '' });
  return out;
}

const IMPORTANT = new Set(['Firewall rule', 'Firewall policy', 'Azure Firewall', 'NSG rule', 'Route', 'VPN connection', 'Peering', 'IP group', 'Application Gateway']);
function severity(kind, a, b) {
  const x = b || a;
  if (b?.open && !(a?.open)) return 'high';
  if (kind === 'changed' && x.area === 'Subnet' && (b.fields.NSG === 'none' && a.fields.NSG !== 'none' || a.fields['route table'] !== b.fields['route table'])) return 'high';
  return IMPORTANT.has(x.area) ? 'medium' : 'low';
}

// a, b: { model, findings }, older first.
function compare(a, b) {
  const old = items(a.model), now = items(b.model);
  const out = [];
  const push = (kind, x, y) => {
    const { area, object, id, sub } = y || x;
    const fields = Object.keys((y || x).fields).filter((k) => x?.fields[k] !== y?.fields[k]).map((k) => ({ name: k, from: x?.fields[k], to: y?.fields[k] }));
    out.push({ kind, area, object, id, sub, fields, severity: severity(kind, x, y) });
  };
  for (const [k, y] of now) {
    const x = old.get(k);
    if (!x) push('added', null, y);
    else if (JSON.stringify(x.fields) !== JSON.stringify(y.fields)) push('changed', x, y);
  }
  for (const [k, x] of old) if (!now.has(k)) push('removed', x, null);

  const key = (f) => `${f.check}|${f.id}|${f.object}`;
  const before = new Set(a.findings.map(key)), after = new Set(b.findings.map(key));
  const finding = (kind) => (f) => ({ kind, area: 'Finding', object: f.object, id: f.id, sub: f.sub, fields: [{ name: CHECKS[f.check].title, to: f.detail }], severity: kind === 'fixed' ? 'info' : f.severity });
  out.push(...b.findings.filter((f) => !before.has(key(f))).map(finding('new finding')), ...a.findings.filter((f) => !after.has(key(f))).map(finding('fixed')));
  const rank = ['critical', 'high', 'medium', 'low', 'info'];
  return out.sort((x, y) => rank.indexOf(x.severity) - rank.indexOf(y.severity));
}

module.exports = { compare };

// The traffic check, IP lookup, audit, changes and Azure client, on the made-up tenant.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { demo, SUB } = require('../scripts/demo');
const { build } = require('../lib/model');
const { audit, CHECKS } = require('../lib/audit');
const { compare } = require('../lib/diff');
const { assess, FRAMEWORKS } = require('../lib/compliance');
const { check } = require('../lib/traffic');
const { lookup } = require('../lib/iplookup');
const inventory = require('../lib/inventory');
const details = require('../lib/details');
const { exposure, room } = require('../lib/reach');
const { parseRange, contains, isPublic } = require('../lib/net');
const { client } = require('../lib/azure');
const { collect } = require('../lib/collect');

const model = (change, options) => { const s = demo(options); change?.(s); return build(s); };
const m = model();
const go = (source, destination, protocol, port, on = m) => check(on, [{ source, destination, protocol, port }]).results[0];
const find = (s, name) => s.resources.find((r) => r.name === name);
const text = (r) => r.steps.map((s) => `${s.stage} ${s.name} ${s.verdict} ${s.text}`).join('\n');

test('addresses', () => {
  assert.ok(contains(parseRange('10.0.0.0/8'), parseRange('10.1.2.3')));
  assert.ok(contains(parseRange('2001:db8::/32'), parseRange('2001:db8::1')));
  assert.equal(parseRange('10.0.0.0/33'), null);
  assert.equal(parseRange('Storage'), null);
  assert.equal(parseRange('10.0.0.9-10.0.0.1'), null);
  assert.ok(isPublic(parseRange('8.8.8.8')) && !isPublic(parseRange('168.63.129.16')) && !isPublic(parseRange('0.0.0.0/0')));
});

test('traffic inside a VNet is judged by the NSGs of both sides', () => {
  assert.equal(go('10.10.1.10', '10.10.2.10', 'tcp', 1433).verdict, 'allow');
  const r = go('10.10.1.10', '10.10.2.10', 'tcp', 3306);
  assert.equal(r.verdict, 'deny');
  assert.match(text(r), /nsg-prod-data deny Denied by Deny-All/);
});

test('from on-premises through the gateway, its route table and the firewall', () => {
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443);
  assert.match(text(r), /On-premises/);
  assert.match(text(r), /Azure Firewall afw-hub allow Allowed by rcg-network › onprem › onprem-to-web/);
  assert.equal(r.verdict, 'deny'); // the firewall lets it through, the NSG of the subnet does not
  assert.match(text(r), /nsg-prod-web deny/);
  assert.match(text(go('172.16.4.4', '10.10.1.10', 'tcp', 8080)), /No rule matches, so it is denied/);
});

test('out through the firewall: names, service tags and the unknown', () => {
  assert.equal(go('10.10.1.10', 'api.example.com', 'tcp', 443).verdict, 'allow'); // by the tag or by the application rule
  assert.equal(go('10.10.2.10', 'api.example.com', 'tcp', 443).verdict, 'unknown'); // only if it is in Storage.EastUS2
  assert.equal(go('10.10.1.10', '8.8.8.8', 'udp', 53).verdict, 'deny');
  assert.equal(go('10.10.2.10', '172.16.5.10', 'tcp', 21).verdict, 'allow');
  assert.equal(go('10.10.1.10', '8.8.8.8', 'tcp', 445).verdict, 'deny'); // the Deny collection comes first
});

test('DNAT reaches the machine behind it, as the firewall', () => {
  const r = go('192.0.2.1', '198.51.100.10', 'tcp', 443);
  assert.match(text(r), /DNAT afw-hub allow Allowed by rcg-dnat › publish › portal, to 10.10.1.10:443/);
  assert.match(text(r), /nsg-prod-web deny/); // the NSG only lets in the application gateway
  assert.match(text(go('192.0.2.1', '198.51.100.10', 'tcp', 22)), /No DNAT rule matches/);
});

test('a public IP on a NIC', () => {
  assert.equal(go('192.0.2.1', '198.51.100.40', 'tcp', 443).verdict, 'allow');
  assert.equal(go('192.0.2.1', '198.51.100.40', 'tcp', 22).verdict, 'deny');
  assert.equal(go('203.0.113.7', '198.51.100.40', 'tcp', 22).verdict, 'allow');
  assert.equal(go('192.0.2.1', '10.10.1.10', 'tcp', 443).verdict, 'deny');
});

test('peering is not transitive', () => {
  const r = go('10.20.1.10', '10.10.1.10', 'tcp', 443);
  assert.notEqual(r.verdict, 'allow');
});

test('the VirtualNetwork tag includes the routes of the subnet', () => {
  // With 0.0.0.0/0 in the route table and no Deny-All, AllowVnetInBound lets in anything.
  const open = model((s) => { find(s, 'nsg-prod-web').properties.securityRules = []; });
  assert.equal(go('172.16.4.4', '10.10.1.10', 'tcp', 443, open).verdict, 'allow');
});

test('a rule that may match is never taken for an answer', () => {
  const s = (access) => model((x) => { find(x, 'nsg-dev').properties.securityRules = [{ name: 'tag', properties: { priority: 100, direction: 'Outbound', access, protocol: '*', sourceAddressPrefix: '*', destinationAddressPrefix: 'Storage', sourcePortRange: '*', destinationPortRange: '*' } }]; });
  assert.equal(go('10.20.1.10', '8.8.8.8', 'tcp', 443, s('Deny')).verdict, 'unknown');
  assert.equal(go('10.20.1.10', '8.8.8.8', 'tcp', 443, s('Allow')).verdict, 'allow'); // either way it is allowed
});

test('a firewall whose policy is missing is not known, and never open or closed', () => {
  const x = model((s) => { s.resources = s.resources.filter((r) => r.name !== 'afwp-hub'); });
  assert.equal(go('10.10.1.10', '172.16.0.53', 'udp', 53, x).verdict, 'unknown');
});

test('a parent policy goes first', () => {
  const x = model((s) => {
    const p = find(s, 'afwp-hub'), id = p.id.replace('afwp-hub', 'afwp-parent');
    s.resources.push({ ...p, id, name: 'afwp-parent', properties: { ...p.properties } });
    p.properties.basePolicy = { id };
    s.ruleCollectionGroups.push({ id: `${id}/ruleCollectionGroups/g`, name: 'g', policyId: id, properties: { priority: 60000, ruleCollections: [{ name: 'c', priority: 60000, action: { type: 'Deny' }, rules: [{ ruleType: 'NetworkRule', name: 'no-ftp', sourceAddresses: ['*'], destinationAddresses: ['*'], ipProtocols: ['TCP'], destinationPorts: ['21'] }] }] } });
  });
  assert.match(text(go('10.10.2.10', '172.16.5.10', 'tcp', 21, x)), /Denied by g › c › no-ftp/);
});

test('wrong input is refused', () => {
  for (const b of [{ source: 'x' }, { source: '10.0.0.1', destination: '::1' }, { source: '10.0.0.1', destination: '10.0.0.2', protocol: 'tcp', port: '99999' }, { source: '10.0.0.1', destination: '<b>', protocol: 'icmp' }]) assert.throws(() => check(m, [b]));
  assert.throws(() => lookup(m, 'abc'));
});

test('IP lookup', () => {
  const r = lookup(m, '10.10.1.10');
  assert.ok(r.places.some((p) => p.kind === 'NIC' && p.name === 'nic-web01'));
  assert.ok(r.places.some((p) => p.kind === 'Subnet' && p.name === 'vnet-prod / snet-web'));
  assert.ok(r.fwRules.some((x) => /onprem-to-web/.test(x.rule) && x.destination === 'yes' && !x.source));
  assert.ok(r.fwRules.some((x) => /portal/.test(x.rule))); // as the target of a DNAT rule
  assert.ok(r.nsgRules.some((x) => x.rule === 'Allow-Web1-SQL' && x.source === 'yes'));
  assert.ok(lookup(m, '172.16.9.9').fwRules.some((x) => /onprem-to-web/.test(x.rule) && x.source === 'yes')); // in an IP group
});

test('audit', () => {
  const before = audit(m), after = audit(model(null, { later: true }));
  const has = (list, c, object) => list.some((f) => f.check === c && f.object.includes(object));
  assert.ok(!before.some((f) => f.check === 'nsg-mgmt-internet'));
  assert.ok(has(after, 'nsg-mgmt-internet', 'temp-rdp'));
  assert.ok(has(after, 'fw-any-dest', 'temp-vendor'));
  assert.ok(has(before, 'nsg-shadowed', 'Allow-Web1-SQL'));
  assert.ok(has(before, 'subnet-bypass', 'snet-dev') && !has(before, 'subnet-bypass', 'snet-web'));
  for (const c of ['fw-no-logs', 'fw-idps', 'fw-dns-proxy', 'fw-insecure', 'fw-dnat-any', 'ipgroup-unused', 'agw-tls', 'agw-waf-detect', 'agw-http', 'vpn-crypto', 'udr-dead-hop', 'basic-sku', 'nic-public-ip', 'flowlog-retention', 'no-watcher', 'nsg-unused']) assert.ok(before.some((f) => f.check === c), c);
  // A Deny before it closes the port.
  const closed = model((s) => { const r = find(s, 'nsg-dev').properties.securityRules; r.push({ name: 'deny', properties: { ...r[0].properties, priority: 90, access: 'Deny' } }); }, { later: true });
  assert.ok(!has(audit(closed), 'nsg-mgmt-internet', 'temp-rdp'));
});

test('every check and control refers to something that exists', () => {
  for (const f of FRAMEWORKS) for (const c of f.controls) for (const k of c.checks || []) assert.ok(CHECKS[k], k);
  const cis = assess(audit(model(null, { later: true }))).find((f) => f.id === 'cis');
  assert.equal(cis.controls.find((c) => c.id === '6.1').status, 'fail');
});

test('changes', () => {
  const pack = (o) => { const x = model(null, o); return { model: x, findings: audit(x) }; };
  const c = compare(pack(), pack({ later: true }));
  assert.ok(c.some((x) => x.kind === 'added' && x.object === 'nsg-dev › temp-rdp' && x.severity === 'high'));
  assert.ok(c.some((x) => x.area === 'IP group' && x.kind === 'changed' && /172\.17/.test(x.fields[0].to)));
  assert.equal(compare(pack(), pack()).length, 0);
});

test('inventory: every row fits its columns', () => {
  for (const s of inventory.sections(m)) {
    const x = inventory.section(m, s.id);
    assert.ok(x.rows.length === s.count && s.count > 0, s.id);
    for (const r of x.rows) { assert.equal(r.cells.length, x.cols.length, s.id); assert.ok(r.id, s.id); }
  }
  assert.throws(() => inventory.section(m, 'constructor'));
});

test('what is open to the Internet on a NIC', () => {
  const dev = (change, options) => { const x = model(change, options), n = x.nics.find((i) => i.name === 'nic-dev01'); return exposure(n, n.ips[0]); };
  const rules = (s) => find(s, 'nsg-dev').properties.securityRules;
  const rule = (name, priority, access, src, ports) => ({ name, properties: { priority, access, direction: 'Inbound', protocol: 'Tcp', sourceAddressPrefix: src, destinationAddressPrefix: '*', sourcePortRange: '*', destinationPortRange: ports } });
  // SSH from the office is not for anyone.
  assert.deepEqual(dev(), { text: 'TCP 80, 443', state: 'open' });
  assert.deepEqual(dev(null, { later: true }), { text: 'TCP 80, 443, 3389', state: 'danger' });
  assert.equal(dev((s) => rules(s).push(rule('no-http', 100, 'Deny', '*', '80'))).text, 'TCP 443');
  assert.equal(dev((s) => rules(s).push(rule('range', 200, 'Allow', '*', '440-450'))).text, 'TCP 80, 440-450');
  assert.equal(dev((s) => rules(s).push(rule('tag', 200, 'Allow', 'AzureFrontDoor.Backend', '8443'))).text, 'TCP 80, 443');
  // Both NSGs have to allow it.
  const onNic = (s, id) => { find(s, 'nic-dev01').properties.networkSecurityGroup = { id }; };
  assert.deepEqual(dev((s) => onNic(s, find(s, 'nsg-old').id)), { text: 'Nothing', state: 'closed' });
  assert.equal(dev((s) => onNic(s, '/subscriptions/x/not-there')).state, 'unknown');
  // Without an NSG it depends on the SKU of the public IP.
  const bare = (sku) => dev((s) => { delete find(s, 'vnet-dev').properties.subnets[0].properties.networkSecurityGroup; find(s, 'pip-vm-dev01').sku.name = sku; });
  assert.equal(bare('Standard').state, 'closed');
  assert.deepEqual(bare('Basic'), { text: 'Every port', state: 'danger' });
  const web = m.nics.find((n) => n.name === 'nic-web01');
  assert.equal(exposure(web, web.ips[0]), null);
});

test('room in a subnet, filters, details and the map', () => {
  assert.deepEqual(room(m.subnets.find((s) => s.name === 'snet-web')), { usable: 251, used: 2, free: 249, percent: 1 });
  const nsgs = inventory.section(m, 'nsgs');
  assert.deepEqual(nsgs.filters, [{ label: 'Allow from anyone', count: 1 }, { label: 'Not in use', count: 1 }]);
  // The NSG of the subnet shows on the NIC.
  const nics = inventory.section(m, 'nics');
  assert.equal(nics.rows.find((r) => r.cells[0].t === 'nic-web01').cells[nics.cols.indexOf('NSG on subnet')].t, 'nsg-prod-web');
  for (const l of [m.nics, m.subnets, m.nsgs, m.vnets, m.routeTables, m.asgs, m.publicIps]) for (const x of l) {
    const d = details.describe(m, x.id);
    for (const t of d.tables) for (const r of t.rows) assert.equal(r.length, t.cols.length, `${x.name}: ${t.title}`);
  }
  assert.equal(details.describe(m, m.firewalls[0].id), null);
  const map = details.map(m);
  assert.equal(map.length, 3);
  assert.deepEqual(map.find((v) => v.t === 'vnet-prod').subnets.find((s) => s.t === 'snet-web').inside.map((x) => x.t), ['vm-web01', 'vm-web02']);
});

// ---------- the Azure client ----------
const answer = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers });
function fakeAzure(s, log = []) {
  return async (url, o = {}) => {
    const u = new URL(url);
    log.push(`${o.method} ${u.host}${u.pathname}`);
    if (u.host === 'login.microsoftonline.com') return answer(200, { access_token: 'T', expires_in: 3600 });
    assert.equal(o.headers.Authorization, 'Bearer T');
    if (u.pathname === '/subscriptions') return answer(200, { value: s.subscriptions.map((x) => ({ subscriptionId: x.id, displayName: x.name, state: 'Enabled', tenantId: s.tenantId })) });
    if (u.pathname === '/providers/Microsoft.ResourceGraph/resources') {
      const { options } = JSON.parse(o.body), from = Number(options.$skipToken || 0), to = from + 20;
      return answer(200, { data: s.resources.slice(from, to), resultTruncated: 'false', ...(to < s.resources.length && { $skipToken: String(to) }) });
    }
    if (u.pathname.endsWith('/ruleCollectionGroups')) return answer(200, { value: s.ruleCollectionGroups });
    if (u.pathname.endsWith('/diagnosticSettings')) return answer(200, { value: [] });
    return answer(404, { error: { message: 'no' } });
  };
}
const conn = { cloud: 'public', tenantId: 't', clientId: 'c', clientSecret: 's' };

test('collect reads every page, only reads, and drops secrets', async () => {
  const s = demo(), log = [];
  find(s, 'cn-hq').properties.sharedKey = 'hunter2';
  const got = await collect(conn, [], fakeAzure(s, log));
  assert.equal(got.resources.length, s.resources.length);
  assert.ok(!JSON.stringify(got).includes('hunter2'));
  assert.deepEqual(audit(build(got)), audit(m));
  for (const l of log) assert.match(l, /^GET |^POST login\.microsoftonline\.com|^POST management\.azure\.com\/providers\/Microsoft\.ResourceGraph\/resources$/);
});

test('rules that cannot be read fail the snapshot', async () => {
  const f = fakeAzure(demo());
  await assert.rejects(collect(conn, [], async (u, o) => (String(u).includes('/ruleCollectionGroups') ? answer(403, { error: { message: 'denied' } }) : f(u, o))), /rules of firewall policy afwp-hub/);
});

test('waits when told to, explains errors, and keeps the token to Azure', async () => {
  let n = 0;
  const f = fakeAzure(demo());
  const az = client(conn, async (u, o) => (String(u).includes('/subscriptions') && !n++ ? answer(429, {}, { 'retry-after': '1' }) : f(u, o)));
  assert.equal((await az.subscriptions()).length, 3);
  await assert.rejects(client(conn, async () => answer(401, { error: 'invalid_client', error_description: 'AADSTS7000215: Invalid client secret' })).subscriptions(), /Wrong client secret/);
  const sent = [];
  const evil = client(conn, async (u, o) => { sent.push(String(u)); return String(u).includes('login') ? f(u, o) : answer(200, { value: [], nextLink: 'https://evil.example/x' }); });
  await assert.rejects(evil.subscriptions(), /another host/);
  assert.ok(!sent.some((u) => u.includes('evil')));
  assert.ok(SUB.hub);
});

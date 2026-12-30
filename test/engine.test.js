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

// ---------- the way back, and what is on the way ----------
const steps = (r, way) => r.steps.filter((s) => s.way === way).map((s) => `${s.stage} ${s.name} ${s.verdict} ${s.text}`).join('\n');
const routesOf = (s, name) => find(s, name).properties.routes;
const peerOf = (s, vnet, name) => find(s, vnet).properties.virtualNetworkPeerings.find((p) => p.name === name).properties;
const allowRule = (name, src, dst, port = '443') => ({ name, properties: { priority: 100, access: 'Allow', direction: 'Inbound', protocol: '*', sourceAddressPrefix: src, destinationAddressPrefix: dst, sourcePortRange: '*', destinationPortRange: port } });
const openWeb = (s) => { find(s, 'nsg-prod-web').properties.securityRules = [allowRule('open', '*', '*', '*')]; };
const fwAllows = (s, ...rules) => { s.ruleCollectionGroups.push({ id: 'g', name: 'extra', policyId: find(s, 'afwp-hub').id, properties: { priority: 50, ruleCollections: [{ name: 'c', priority: 1, action: { type: 'Allow' }, rules }] } }); };
const netRule = (name, src, dst, port = '443') => ({ ruleType: 'NetworkRule', name, sourceAddresses: [src], destinationAddresses: [dst], ipProtocols: ['Any'], destinationPorts: [port] });
const clone = (s, name, to, change) => {
  const x = JSON.parse(JSON.stringify(find(s, name)).replaceAll(name, to));
  change?.(x.properties, x);
  s.resources.push(x);
  return x;
};

test('from on-premises, the answer has to come back through the same firewall', () => {
  const both = model(openWeb);
  assert.equal(go('172.16.4.4', '10.10.1.10', 'tcp', 443, both).verdict, 'allow');
  assert.match(steps(go('172.16.4.4', '10.10.1.10', 'tcp', 443, both), 'back'), /Azure Firewall afw-hub allow/);
  // GatewaySubnet goes straight to the VNet, but the subnet answers through the firewall.
  const answer = model((s) => { openWeb(s); find(s, 'rt-gateway').properties.routes = []; });
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443, answer);
  assert.equal(r.verdict, 'deny');
  assert.match(steps(r, 'back'), /Asymmetric route afw-hub deny/);
  assert.equal(go('172.16.4.4', '10.10.1.10', 'udp', 443, answer).verdict, 'unknown');
  // The other way round: only the connection goes through the firewall.
  const there = model((s) => { openWeb(s); routesOf(s, 'rt-prod')[1].properties = { addressPrefix: '172.16.0.0/12', nextHopType: 'VirtualNetworkGateway' }; });
  const o = go('172.16.4.4', '10.10.1.10', 'tcp', 443, there);
  assert.equal(o.verdict, 'unknown');
  assert.match(steps(o, 'back'), /Asymmetric route afw-hub unknown/);
});

test('to on-premises, the answer has to come back through the same firewall', () => {
  const r = go('10.10.2.10', '172.16.5.10', 'tcp', 21, model((s) => { find(s, 'rt-gateway').properties.routes = []; }));
  assert.equal(r.verdict, 'unknown');
  assert.match(steps(r, 'back'), /comes back without it/);
});

test('an answer without a route is blocked', () => {
  const none = (s) => { openWeb(s); routesOf(s, 'rt-prod')[1].properties = { addressPrefix: '172.16.0.0/12', nextHopType: 'None' }; };
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443, model(none));
  assert.equal(r.verdict, 'deny');
  assert.match(steps(r, 'back'), /There is no route to 172\.16\.4\.4/);
  assert.ok(!steps(r, 'there').includes('deny'));
  // The rules of the NSG are not asked about the answer: it has state.
  assert.ok(!/NSG/.test(steps(r, 'back')));
});

test('when the firewall puts its own address as the source, the answer comes back to it', () => {
  const direct = (s) => { openWeb(s); routesOf(s, 'rt-prod')[1].properties = { addressPrefix: '172.16.0.0/12', nextHopType: 'VirtualNetworkGateway' }; };
  const snat = (value) => model((s) => { direct(s); find(s, 'afwp-hub').properties.snat = value; });
  const at = (x) => go('172.16.4.4', '10.10.1.10', 'tcp', 443, x).verdict;
  assert.equal(at(snat({ privateRanges: ['255.255.255.255/32'] })), 'allow');
  assert.equal(at(snat({ privateRanges: ['IANAPrivateRanges'] })), 'unknown');
  // An application rule always does.
  const app = model((s) => { direct(s); s.ruleCollectionGroups = []; fwAllows(s, { ruleType: 'ApplicationRule', name: 'app', sourceAddresses: ['*'], targetFqdns: ['*'], protocols: [{ protocolType: 'Https', port: 443 }] }); });
  assert.equal(at(app), 'allow');
  // DNAT too, although the subnet sends everything to the firewall.
  assert.equal(go('192.0.2.1', '198.51.100.10', 'tcp', 443, model(openWeb)).verdict, 'allow');
});

test('a public IP on a NIC whose subnet answers through a firewall', () => {
  const x = model((s) => { find(s, 'vnet-dev').properties.subnets[0].properties.routeTable = { id: find(s, 'rt-prod').id }; });
  const r = go('192.0.2.1', '198.51.100.40', 'tcp', 443, x);
  assert.equal(r.verdict, 'deny');
  assert.match(steps(r, 'back'), /Asymmetric route afw-hub deny/);
});

test('VPN and ExpressRoute in one VNet are both kept', () => {
  const er = (s) => { openWeb(s); clone(s, 'vgw-hub', 'ergw-hub', (p) => { p.gatewayType = 'ExpressRoute'; }); };
  const x = model(er);
  assert.deepEqual(x.vnets.find((v) => v.name === 'vnet-hub').gateways.map((g) => g.name).sort(), ['ergw-hub', 'vgw-hub']);
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443, x);
  assert.equal(r.verdict, 'allow'); // the static route of the VPN is still there
  assert.deepEqual(r.ways.map((w) => w.kind).sort(), ['ExpressRoute', 'Vpn']);
  assert.ok(r.notes.some((n) => /Parallel ways/.test(n)));
  assert.equal(go('10.10.2.10', '172.16.5.10', 'tcp', 21, x).ways.length, 2);
  // What only ExpressRoute can know is not known.
  assert.equal(go('172.20.0.4', '10.10.1.10', 'tcp', 443, model((s) => { er(s); find(s, 'rt-gateway').properties.routes = []; find(s, 'rt-prod').properties = { routes: [], disableBgpRoutePropagation: false }; })).verdict, 'unknown');
});

test('the connection of the gateway that carries it', () => {
  const kinds = (r, way) => r.hops[way].map((h) => h.kind);
  const names = (r) => r.links.map((l) => l.name).sort();
  const site = (s, n, prefixes, change) => {
    clone(s, 'lgw-hq', `lgw-${n}`, (p) => { p.localNetworkAddressSpace.addressPrefixes = prefixes; });
    clone(s, 'cn-hq', `cn-${n}`, (p) => { p.localNetworkGateway2.id = find(s, `lgw-${n}`).id; change?.(p); });
  };
  const out = (x) => go('10.10.2.10', '172.16.5.10', 'tcp', 21, x), into = (x) => go('172.16.4.4', '10.10.1.10', 'tcp', 443, x);
  const one = out(model());
  assert.deepEqual(kinds(one, 'there').slice(-3), ['Gateway', 'Connection', 'On-premises']);
  assert.deepEqual(kinds(one, 'back').slice(0, 3), ['On-premises', 'Connection', 'Gateway']);
  assert.ok(one.links[0].sure && one.links[0].name === 'cn-hq' && /^lgw-hq/.test(one.links[0].far));
  const came = into(model(openWeb));
  assert.equal(came.verdict, 'allow');
  assert.deepEqual(kinds(came, 'there').slice(0, 3), ['On-premises', 'Connection', 'Gateway']);
  assert.deepEqual(kinds(came, 'back').slice(-3), ['Gateway', 'Connection', 'On-premises']);
  // The longest remote network decides; the same one twice is either.
  assert.deepEqual(names(out(model((s) => { site(s, 'far', ['192.168.0.0/16']); site(s, 'near', ['172.16.5.0/24']); }))), ['cn-near']);
  assert.deepEqual(names(out(model((s) => site(s, 'twin', ['172.16.0.0/16'])))), ['cn-hq', 'cn-twin']);
  // BGP could bring a longer one.
  const bgp = out(model((s) => site(s, 'bgp', ['10.99.0.1/32'], (p) => { p.enableBgp = true; })));
  assert.deepEqual(names(bgp), ['cn-bgp', 'cn-hq']);
  assert.ok(bgp.links.every((l) => !l.sure));
  // The route table sends it to the gateway, which has no connection for it.
  const none = go('172.20.0.4', '10.10.1.10', 'tcp', 443, model((s) => { openWeb(s); fwAllows(s, netRule('any', '*', '*')); }));
  assert.equal(none.verdict, 'unknown');
  assert.match(text(none), /No connection of vgw-hub has 172\.20\.0\.4/);
  const clients = go('172.20.0.4', '10.10.1.10', 'tcp', 443, model((s) => { openWeb(s); find(s, 'vgw-hub').properties.vpnClientConfiguration = { vpnClientAddressPool: { addressPrefixes: ['172.20.0.0/24'] } }; }));
  assert.equal(clients.links[0].kind, 'Point-to-site');
  assert.match(text(out(model((s) => { find(s, 'cn-hq').properties.connectionStatus = 'NotConnected'; }))), /was NotConnected in the snapshot/);
});

test('a learned route could win over a wider user route', () => {
  const x = (bgp, off) => model((s) => { openWeb(s); find(s, 'vgw-hub').properties.enableBgp = bgp; find(s, 'rt-prod').properties.disableBgpRoutePropagation = off; });
  const at = (on) => go('10.10.2.10', '172.16.5.10', 'tcp', 21, on);
  assert.equal(at(x(true, true)).verdict, 'allow');
  // The /16 of the VPN wins over the /12 of the table and goes past the firewall, but the answer does not.
  assert.match(steps(at(x(false, false)), 'back'), /Asymmetric route afw-hub deny/);
  const same = model((s) => { find(s, 'vgw-hub').properties.enableBgp = true; find(s, 'rt-prod').properties.disableBgpRoutePropagation = false; routesOf(s, 'rt-prod')[1].properties.addressPrefix = '172.16.0.0/16'; });
  assert.equal(at(same).verdict, 'unknown');
  assert.match(text(at(same)), /One more specific than 172\.16\.0\.0\/16 would win/);
  assert.equal(go('10.10.1.10', '10.10.2.10', 'tcp', 1433, x(true, false)).verdict, 'allow');
});

test('a route of the gateway never wins over a VNet or peering', () => {
  const x = model((s) => { find(s, 'lgw-hq').properties.localNetworkAddressSpace.addressPrefixes.push('10.20.1.0/24', '10.10.2.0/24'); });
  assert.equal(go('10.10.1.10', '10.10.2.10', 'tcp', 1433, x).verdict, 'allow');
});

test('from spoke to spoke, the peering has to allow forwarded traffic', () => {
  const spokes = (change) => model((s) => {
    openWeb(s);
    find(s, 'vnet-dev').properties.subnets[0].properties.routeTable = { id: find(s, 'rt-prod').id };
    fwAllows(s, netRule('spokes', '10.0.0.0/8', '10.0.0.0/8'));
    change?.(s);
  });
  const at = (x) => go('10.10.1.10', '10.20.1.10', 'tcp', 443, x);
  // The default route of the table takes away the system route that drops 10.0.0.0/8.
  assert.equal(at(spokes()).verdict, 'allow');
  assert.deepEqual(at(spokes()).hops.there.map((h) => h.name), ['vnet-prod', 'afw-hub', 'vnet-dev']);
  assert.deepEqual(at(spokes()).hops.back.map((h) => h.name), ['vnet-dev', 'afw-hub', 'vnet-prod']);
  const there = at(spokes((s) => { peerOf(s, 'vnet-dev', 'dev-to-hub').allowForwardedTraffic = false; }));
  assert.equal(there.verdict, 'deny');
  assert.match(steps(there, 'there'), /Peering dev-to-hub deny/);
  const back = at(spokes((s) => { peerOf(s, 'vnet-prod', 'prod-to-hub').allowForwardedTraffic = false; }));
  assert.equal(back.verdict, 'deny');
  assert.match(steps(back, 'back'), /Peering prod-to-hub deny/);
  // The hub only gets what starts in the spoke.
  assert.equal(at(spokes((s) => { peerOf(s, 'vnet-hub', 'hub-to-prod').allowForwardedTraffic = false; })).verdict, 'allow');
  // With the address of the firewall as the source it is not forwarded traffic.
  assert.equal(at(spokes((s) => { peerOf(s, 'vnet-dev', 'dev-to-hub').allowForwardedTraffic = false; find(s, 'afwp-hub').properties.snat = { privateRanges: ['255.255.255.255/32'] }; })).verdict, 'allow');
});

// The firewall of the hub replaced by a VM at another address.
const withNva = (forwarding, change) => model((s) => {
  openWeb(s);
  find(s, 'vnet-hub').properties.subnets.push({ id: `${find(s, 'vnet-hub').id}/subnets/snet-nva`, name: 'snet-nva', properties: { addressPrefix: '10.0.3.0/24' } });
  clone(s, 'nic-web02', 'nic-nva', (p) => { p.enableIPForwarding = forwarding; p.ipConfigurations[0].properties = { privateIPAddress: '10.0.3.4', subnet: { id: `${find(s, 'vnet-hub').id}/subnets/snet-nva` } }; });
  for (const t of ['rt-prod', 'rt-gateway']) for (const r of routesOf(s, t)) r.properties.nextHopIpAddress = '10.0.3.4';
  change?.(s);
});

test('an appliance needs IP forwarding on its NIC, and its rules are not known', () => {
  const off = go('172.16.4.4', '10.10.1.10', 'tcp', 443, withNva(false));
  assert.equal(off.verdict, 'deny');
  assert.match(text(off), /IP forwarding is off/);
  assert.equal(go('172.16.4.4', '10.10.1.10', 'tcp', 443, withNva(true)).verdict, 'unknown');
  // It may put its own address as the source, so an NSG that only refuses the original one decides nothing.
  const nsg = withNva(true, (s) => { find(s, 'nsg-prod-web').properties.securityRules = [allowRule('nva', '10.0.3.4', '*'), { ...allowRule('no', '*', '*', '*'), properties: { ...allowRule('no', '*', '*', '*').properties, priority: 200, access: 'Deny' } }]; });
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443, nsg);
  assert.equal(r.verdict, 'unknown');
  assert.match(text(r), /nsg-prod-web unknown/);
});

test('more than one appliance on the way, and circles', () => {
  // The firewall sends what is for prod on to the VM of the hub.
  const two = (more) => withNva(true, (s) => {
    for (const t of ['rt-prod', 'rt-gateway']) for (const r of routesOf(s, t)) r.properties.nextHopIpAddress = '10.0.1.4';
    clone(s, 'rt-gateway', 'rt-fw', (p) => { p.routes = [{ name: 'on', properties: { addressPrefix: '10.10.0.0/16', nextHopType: 'VirtualAppliance', nextHopIpAddress: '10.0.3.4' } }]; });
    find(s, 'vnet-hub').properties.subnets.find((x) => x.name === 'AzureFirewallSubnet').properties.routeTable = { id: find(s, 'rt-fw').id };
    more?.(s);
  });
  const r = go('172.16.4.4', '10.10.1.10', 'tcp', 443, two());
  assert.deepEqual(r.hops.there.map((h) => h.name), ['172.16.4.4', 'cn-hq', 'vgw-hub', 'afw-hub', 'vm-web02', 'vnet-prod']);
  assert.equal(r.verdict, 'unknown');
  const circle = two((s) => { find(s, 'vnet-hub').properties.subnets.find((x) => x.name === 'snet-nva').properties.routeTable = { id: find(s, 'rt-gateway').id }; });
  assert.match(text(go('172.16.4.4', '10.10.1.10', 'tcp', 443, circle)), /round in circles/);
  // Two Azure Firewalls, all of it known.
  const pair = model((s) => {
    openWeb(s);
    const hub = find(s, 'vnet-hub').properties.subnets, id = find(s, 'vnet-hub').id;
    hub.push({ id: `${id}/subnets/Second`, name: 'Second', properties: { addressPrefix: '10.0.4.0/26' } });
    clone(s, 'afw-hub', 'afw-two', (p) => { p.ipConfigurations = [{ properties: { privateIPAddress: '10.0.4.4', subnet: { id: `${id}/subnets/Second` } } }]; });
    const table = (name, prefix) => { clone(s, 'rt-gateway', name, (p) => { p.disableBgpRoutePropagation = false; p.routes = [{ name: 'on', properties: { addressPrefix: prefix, nextHopType: 'VirtualAppliance', nextHopIpAddress: '10.0.4.4' } }]; }); return { id: find(s, name).id }; };
    hub.find((x) => x.name === 'AzureFirewallSubnet').properties.routeTable = table('rt-one', '10.10.0.0/16');
    routesOf(s, 'rt-prod')[1].properties.nextHopIpAddress = '10.0.4.4';
    hub.at(-1).properties.routeTable = { id: clone(s, 'rt-gateway', 'rt-two', (p) => { p.routes = [{ name: 'on', properties: { addressPrefix: '172.16.0.0/16', nextHopType: 'VirtualAppliance', nextHopIpAddress: '10.0.1.4' } }]; }).id };
  });
  const p = go('172.16.4.4', '10.10.1.10', 'tcp', 443, pair);
  assert.equal(p.verdict, 'allow', text(p));
  assert.deepEqual(p.hops.back.map((h) => h.name), ['vnet-prod', 'afw-two', 'afw-hub', 'vgw-hub', 'cn-hq', '172.16.4.4']);
});

test('a next hop without a direct way to it', () => {
  const x = model((s) => { routesOf(s, 'rt-prod')[0].properties.nextHopIpAddress = '10.77.0.4'; });
  assert.match(text(go('10.10.1.10', '8.8.8.8', 'tcp', 443, x)), /has no direct way to that address/);
});

test('the same address in several VNets', () => {
  const twin = (s) => {
    clone(s, 'vnet-prod', 'vnet-twin', (p) => { p.virtualNetworkPeerings = []; });
    clone(s, 'nic-sql01', 'nic-twin', (p) => { p.ipConfigurations[0].properties.subnet.id = p.ipConfigurations[0].properties.subnet.id.replace('vnet-prod', 'vnet-twin'); });
  };
  // Only one of the two can be reached, and that one decides.
  const one = go('10.10.1.10', '10.10.2.10', 'tcp', 1433, model(twin));
  assert.equal(one.verdict, 'allow');
  assert.equal(one.total, 2);
  assert.deepEqual(one.paths.map((p) => p.verdict), ['allow', 'deny']);
  assert.match(text(one.paths[1]), /It goes to vnet-prod, which has the same addresses/);
  // As the source, either can be meant.
  const r = check(model(twin), [{ source: '10.10.2.10', destination: '172.16.5.10', protocol: 'tcp', port: 21 }]);
  assert.equal(r.results[0].verdict, 'unknown');
  assert.deepEqual(r.results[0].paths.map((p) => p.verdict).sort(), ['allow', 'deny']);
  assert.match(r.summary, /2 of 2\./);
});

test('a network as the end on premises', () => {
  const x = model(openWeb);
  assert.equal(go('172.16.4.0/24', '10.10.1.10', 'tcp', 443, x).verdict, 'allow');
  assert.equal(go('172.16.4.4/32', '10.10.1.10', 'tcp', 443, x).verdict, 'allow');
  // The IP group of the rule and the route of the VPN have only a part of it.
  const r = go('172.16.0.0/15', '10.10.1.10', 'tcp', 443, x);
  assert.equal(r.verdict, 'unknown');
  assert.match(text(r), /afw-hub unknown May match .*onprem-to-web/);
  assert.match(steps(r, 'back'), /Whether the gateway has a route to 172\.16\.0\.0\/15/);
  const part = model((s) => { openWeb(s); routesOf(s, 'rt-prod').push({ name: 'hole', properties: { addressPrefix: '172.16.4.128/25', nextHopType: 'None' } }); });
  assert.match(steps(go('172.16.4.0/24', '10.10.1.10', 'tcp', 443, part), 'back'), /172\.16\.4\.128\/25, a part of 172\.16\.4\.0\/24, goes to None/);
  assert.equal(go('172.16.4.0/24', '10.10.1.10', 'tcp', 443, part).verdict, 'unknown');
  assert.equal(go('10.10.2.10', '172.16.5.0/24', 'tcp', 21).verdict, 'unknown'); // the rule is for one address
  assert.equal(go('10.10.2.10', '172.16.5.0/24', 'tcp', 445).verdict, 'deny');
  for (const [a, b] of [['10.10.0.0/16', '172.16.4.4'], ['172.16.4.0/24', '172.16.5.0/24'], ['172.0.0.0/8', '10.10.1.10'], ['172.16.4.0/40', '10.10.1.10'], ['198.51.100.0/24', '10.10.1.10']]) assert.throws(() => go(a, b, 'tcp', 443, x), { status: 400 });
});

test('every rule for the port and the whole route table come with the steps', () => {
  const r = go('10.10.1.10', '10.10.2.10', 'tcp', 1433);
  const inbound = r.steps.find((s) => /^NSG inbound/.test(s.stage));
  assert.deepEqual(inbound.rules.slice(0, 3).map((x) => [x.name, x.hit, x.used]), [['Allow-Web-SQL', true, true], ['Allow-Web1-SQL', true, false], ['Deny-All', true, false]]);
  const table = r.steps.find((s) => s.stage === 'Route').routes;
  assert.ok(table[0].used && table[0].prefix === '10.10.0.0/16');
  assert.ok(table.some((x) => x.name === 'default' && x.match && !x.used) && table.some((x) => x.name === 'to-onprem' && !x.match));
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

test('to the Internet, the firewall says which rules match or may match', () => {
  const at = (r) => r.steps.find((s) => s.stage === 'Azure Firewall');
  const out = model((s) => fwAllows(s, netRule('out', '10.10.1.0/24', '*')));
  const yes = at(go('10.10.1.10', '8.8.8.8', 'tcp', 443, out));
  assert.equal(yes.verdict, 'allow');
  assert.deepEqual([yes.rules[0].name, yes.rules[0].hit, yes.rules[0].used], ['extra › c › out', true, true]);
  const no = at(go('10.10.1.10', '8.8.8.8', 'tcp', 80));
  assert.equal(no.verdict, 'deny');
  assert.deepEqual(no.rules, []);
  assert.match(no.text, /No rule matches/);
  const maybe = at(go('10.10.1.10', '8.8.8.8', 'tcp', 443));
  assert.equal(maybe.verdict, 'unknown');
  assert.ok(maybe.rules.length && maybe.rules.every((x) => x.hit === null));
  assert.match(maybe.text, /May match .*Otherwise it is denied\. .*check the name/);
});

test('to a public IP of the snapshot through a firewall, its rules are asked too', () => {
  const no = go('10.10.1.10', '198.51.100.40', 'tcp', 80);
  assert.equal(no.verdict, 'deny');
  assert.match(text(no), /Azure Firewall afw-hub deny No rule matches/);
  const yes = go('10.10.1.10', '198.51.100.40', 'tcp', 443, model((s) => fwAllows(s, netRule('out', '10.10.1.0/24', '*'))));
  assert.equal(yes.verdict, 'unknown'); // what comes after the firewall is not followed
  assert.match(text(yes), /Azure Firewall afw-hub allow Allowed by extra › c › out/);
  // The public IP of the firewall itself is not judged by its outbound rules.
  assert.equal(go('10.10.1.10', '198.51.100.10', 'tcp', 80).verdict, 'unknown');
});

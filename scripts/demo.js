// A made-up tenant to try the UI with: `npm run demo`, then `npm start`. Also used by the tests.
const SUB = { hub: '11111111-1111-4111-8111-111111111111', prod: '22222222-2222-4222-8222-222222222222', dev: '33333333-3333-4333-8333-333333333333' };
const TENANT = '99999999-9999-4999-8999-999999999999';

// `later`: the second snapshot, in which someone opened RDP and changed a few things.
function demo({ later = false, takenAt = new Date().toISOString() } = {}) {
  const resources = [];
  const rid = (sub, rg, type, name) => `/subscriptions/${SUB[sub]}/resourceGroups/${rg}/providers/Microsoft.Network/${type}/${name}`;
  const put = (sub, rg, type, name, properties, extra = {}) => {
    const id = rid(sub, rg, type, name);
    resources.push({ id, name, type: `microsoft.network/${type.toLowerCase()}`, location: 'eastus2', resourceGroup: rg, subscriptionId: SUB[sub], sku: null, zones: null, properties, ...extra });
    return id;
  };
  const ref = (id) => (id ? { id } : undefined);

  const rule = (name, priority, access, src, dst, protocol, ports, direction = 'Inbound') => ({ name, properties: { priority, access, direction, protocol,
    ...(Array.isArray(src) ? { sourceAddressPrefixes: src } : { sourceAddressPrefix: src }), destinationAddressPrefix: dst, sourcePortRange: '*', ...(Array.isArray(ports) ? { destinationPortRanges: ports } : { destinationPortRange: ports }) } });
  const nsg = (sub, rg, name, securityRules) => put(sub, rg, 'networkSecurityGroups', name, { securityRules });
  const nsgWeb = nsg('prod', 'rg-prod-net', 'nsg-prod-web', [rule('Allow-AppGw-HTTPS', 100, 'Allow', '10.10.0.0/24', '*', 'Tcp', '443'), rule('Allow-Bastion', 110, 'Allow', '10.0.2.0/26', '*', 'Tcp', ['22', '3389']), rule('Deny-All', 4000, 'Deny', '*', '*', '*', '*')]);
  const nsgDb = nsg('prod', 'rg-prod-net', 'nsg-prod-data', [rule('Allow-Web-SQL', 100, 'Allow', '10.10.1.0/24', '*', 'Tcp', '1433'), rule('Allow-Web1-SQL', 200, 'Allow', '10.10.1.10', '*', 'Tcp', '1433'), rule('Deny-All', 4000, 'Deny', '*', '*', '*', '*')]);
  const nsgDev = nsg('dev', 'rg-dev', 'nsg-dev', [...(later ? [rule('temp-rdp', 100, 'Allow', '*', '*', 'Tcp', '3389')] : []), rule('Allow-SSH-Office', 110, 'Allow', '203.0.113.0/24', '*', 'Tcp', '22'), rule('Allow-Web', 120, 'Allow', 'Internet', '*', 'Tcp', ['80', '443'])]);
  nsg('dev', 'rg-dev', 'nsg-old', []);

  const FW_IP = '10.0.1.4';
  const udr = (sub, rg, name, routes) => put(sub, rg, 'routeTables', name, { disableBgpRoutePropagation: true, routes: routes.map(([n, addressPrefix, nextHopType, nextHopIpAddress]) => ({ name: n, properties: { addressPrefix, nextHopType, nextHopIpAddress } })) });
  const rtProd = udr('prod', 'rg-prod-net', 'rt-prod', [['default', '0.0.0.0/0', 'VirtualAppliance', FW_IP], ['to-onprem', '172.16.0.0/12', 'VirtualAppliance', FW_IP]]);
  const rtGw = udr('hub', 'rg-hub', 'rt-gateway', [['prod', '10.10.0.0/16', 'VirtualAppliance', FW_IP]]);
  udr('dev', 'rg-dev', 'rt-dev-old', [['nva', '10.99.0.0/16', 'VirtualAppliance', '10.0.9.9']]);

  const vnetId = { hub: rid('hub', 'rg-hub', 'virtualNetworks', 'vnet-hub'), prod: rid('prod', 'rg-prod-net', 'virtualNetworks', 'vnet-prod'), dev: rid('dev', 'rg-dev', 'virtualNetworks', 'vnet-dev') };
  const space = { hub: '10.0.0.0/20', prod: '10.10.0.0/16', dev: '10.20.0.0/16' };
  const subnet = (v, name, addressPrefix, group, table) => ({ id: `${vnetId[v]}/subnets/${name}`, name, properties: { addressPrefix, networkSecurityGroup: ref(group), routeTable: ref(table), privateEndpointNetworkPolicies: 'Disabled' } });
  const peer = (name, to, extra = {}) => ({ name, properties: { peeringState: 'Connected', remoteVirtualNetwork: ref(vnetId[to]), remoteAddressSpace: { addressPrefixes: [space[to]] }, allowVirtualNetworkAccess: true, allowForwardedTraffic: true, ...extra } });
  const vnet = (sub, rg, v, subnets, virtualNetworkPeerings) => put(sub, rg, 'virtualNetworks', `vnet-${v}`, { addressSpace: { addressPrefixes: [space[v]] }, subnets, virtualNetworkPeerings, enableDdosProtection: false });
  vnet('hub', 'rg-hub', 'hub', [subnet('hub', 'GatewaySubnet', '10.0.0.0/27', null, rtGw), subnet('hub', 'AzureFirewallSubnet', '10.0.1.0/26'), subnet('hub', 'AzureBastionSubnet', '10.0.2.0/26')],
    [peer('hub-to-prod', 'prod', { allowGatewayTransit: true }), peer('hub-to-dev', 'dev', { allowGatewayTransit: true })]);
  vnet('prod', 'rg-prod-net', 'prod', [subnet('prod', 'snet-appgw', '10.10.0.0/24'), subnet('prod', 'snet-web', '10.10.1.0/24', nsgWeb, rtProd), subnet('prod', 'snet-data', '10.10.2.0/24', nsgDb, rtProd), subnet('prod', 'snet-endpoints', '10.10.3.0/24', nsgDb, rtProd)], [peer('prod-to-hub', 'hub', { useRemoteGateways: true })]);
  vnet('dev', 'rg-dev', 'dev', [subnet('dev', 'snet-dev', '10.20.1.0/24', nsgDev)], [peer('dev-to-hub', 'hub', { useRemoteGateways: true })]);

  const pip = (sub, rg, name, ipAddress, holder, sku = 'Standard') => put(sub, rg, 'publicIPAddresses', name, { ipAddress, publicIPAllocationMethod: 'Static', ipConfiguration: ref(holder) }, { sku: { name: sku } });
  const pipFw = pip('hub', 'rg-hub', 'pip-firewall', '198.51.100.10', `${rid('hub', 'rg-hub', 'azureFirewalls', 'afw-hub')}/azureFirewallIpConfigurations/ipconfig`);
  const pipVpn = pip('hub', 'rg-hub', 'pip-vpn', '198.51.100.20', `${rid('hub', 'rg-hub', 'virtualNetworkGateways', 'vgw-hub')}/ipConfigurations/default`);
  const pipAgw = pip('prod', 'rg-prod-net', 'pip-appgw', '198.51.100.30', `${rid('prod', 'rg-prod-net', 'applicationGateways', 'agw-prod')}/frontendIPConfigurations/public`);
  const pipDev = pip('dev', 'rg-dev', 'pip-vm-dev01', '198.51.100.40', `${rid('dev', 'rg-dev', 'networkInterfaces', 'nic-dev01')}/ipConfigurations/ipconfig1`);
  const pipNat = pip('dev', 'rg-dev', 'pip-nat', '198.51.100.42', rid('dev', 'rg-dev', 'natGateways', 'ng-dev'));
  pip('dev', 'rg-dev', 'pip-old', '198.51.100.41', null, 'Basic');

  put('dev', 'rg-dev', 'natGateways', 'ng-dev', { publicIpAddresses: [ref(pipNat)] }, { sku: { name: 'Standard' } });
  const asgWeb = put('prod', 'rg-prod', 'applicationSecurityGroups', 'asg-web', {});
  const nic = (sub, rg, name, v, sn, privateIPAddress, { vm, pub, pe, asg } = {}) => put(sub, rg, 'networkInterfaces', name, { enableIPForwarding: false,
    virtualMachine: vm && { id: `/subscriptions/${SUB[sub]}/resourceGroups/${rg}/providers/Microsoft.Compute/virtualMachines/${vm}` }, privateEndpoint: ref(pe),
    ipConfigurations: [{ name: 'ipconfig1', properties: { privateIPAddress, subnet: ref(`${vnetId[v]}/subnets/${sn}`), publicIPAddress: ref(pub), ...(asg && { applicationSecurityGroups: [ref(asg)] }) } }] });
  nic('prod', 'rg-prod', 'nic-web01', 'prod', 'snet-web', '10.10.1.10', { vm: 'vm-web01', asg: asgWeb });
  nic('prod', 'rg-prod', 'nic-web02', 'prod', 'snet-web', '10.10.1.11', { vm: 'vm-web02', asg: asgWeb });
  nic('prod', 'rg-prod', 'nic-sql01', 'prod', 'snet-data', '10.10.2.10', { vm: 'vm-sql01' });
  nic('dev', 'rg-dev', 'nic-dev01', 'dev', 'snet-dev', '10.20.1.10', { vm: 'vm-dev01', pub: pipDev });
  const pe = rid('prod', 'rg-prod', 'privateEndpoints', 'pe-storage');
  const peNic = nic('prod', 'rg-prod', 'nic-pe-storage', 'prod', 'snet-endpoints', '10.10.3.5', { pe });
  put('prod', 'rg-prod', 'privateEndpoints', 'pe-storage', { subnet: ref(`${vnetId.prod}/subnets/snet-endpoints`), networkInterfaces: [ref(peNic)], privateLinkServiceConnections: [{ properties: { privateLinkServiceId: '/subscriptions/x/resourceGroups/x/providers/Microsoft.Storage/storageAccounts/stprod', groupIds: ['blob'], privateLinkServiceConnectionState: { status: 'Approved' } } }] });

  const ipg = put('hub', 'rg-hub', 'ipGroups', 'ipg-onprem', { ipAddresses: ['172.16.0.0/16', ...(later ? ['172.17.0.0/16'] : [])] });
  put('hub', 'rg-hub', 'ipGroups', 'ipg-legacy', { ipAddresses: ['172.31.0.0/24'] });
  const policy = put('hub', 'rg-hub', 'firewallPolicies', 'afwp-hub', { sku: { tier: 'Premium' }, threatIntelMode: 'Alert', intrusionDetection: { mode: 'Alert' }, dnsSettings: { enableProxy: false } });
  put('hub', 'rg-hub', 'azureFirewalls', 'afw-hub', { sku: { name: 'AZFW_VNet', tier: 'Premium' }, firewallPolicy: ref(policy), ipConfigurations: [{ name: 'ipconfig', properties: { privateIPAddress: FW_IP, subnet: ref(`${vnetId.hub}/subnets/AzureFirewallSubnet`), publicIPAddress: ref(pipFw) } }] }, { zones: ['1', '2', '3'] });
  const net = (name, src, dst, ipProtocols, destinationPorts, extra = {}) => ({ ruleType: 'NetworkRule', name, sourceAddresses: Array.isArray(src) ? src : [], sourceIpGroups: Array.isArray(src) ? [] : [src.group], destinationAddresses: dst, destinationIpGroups: [], destinationFqdns: [], ipProtocols, destinationPorts, ...extra });
  const app = (name, src, targetFqdns) => ({ ruleType: 'ApplicationRule', name, sourceAddresses: src, sourceIpGroups: [], targetFqdns, fqdnTags: [], webCategories: [], targetUrls: [], protocols: [{ protocolType: 'Https', port: 443 }] });
  const filter = (name, priority, type, rules) => ({ ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name, priority, action: { type }, rules });
  const group = (name, priority, ruleCollections) => ({ id: `${policy}/ruleCollectionGroups/${name}`, name, policyId: policy, properties: { priority, ruleCollections } });
  const ruleCollectionGroups = [
    group('rcg-dnat', 100, [{ ruleCollectionType: 'FirewallPolicyNatRuleCollection', name: 'publish', priority: 100, action: { type: 'DNAT' }, rules: [{ ruleType: 'NatRule', name: 'portal', sourceAddresses: ['*'], sourceIpGroups: [], destinationAddresses: ['198.51.100.10'], destinationPorts: ['443'], ipProtocols: ['TCP'], translatedAddress: '10.10.1.10', translatedPort: '443' }] }]),
    group('rcg-network', 200, [
      filter('deny-risky', 100, 'Deny', [net('no-smb', ['*'], ['*'], ['TCP'], ['445'])]),
      filter('onprem', 200, 'Allow', [net('onprem-to-web', { group: ipg }, ['10.10.1.0/24'], ['TCP'], ['443', '22']), net('web-to-onprem-dns', ['10.10.0.0/16'], ['172.16.0.53'], ['UDP', 'TCP'], ['53'])]),
      filter('platform', 300, 'Allow', [net('storage', ['10.10.0.0/16'], ['Storage.EastUS2'], ['TCP'], ['443']), net('ntp', ['10.0.0.0/8'], [], ['UDP'], ['123'], { destinationFqdns: ['time.windows.com'] }), net('legacy-ftp', ['10.10.2.0/24'], ['172.16.5.10'], ['TCP'], ['21']), ...(later ? [net('temp-vendor', ['10.10.2.10'], ['*'], ['Any'], ['*'])] : [])]),
    ]),
    group('rcg-application', 300, [filter('web', 100, 'Allow', [app('windows-update', ['10.10.0.0/16'], ['*.windowsupdate.com', '*.microsoft.com']), app('partners', ['10.10.1.0/24'], ['api.example.com'])])]),
  ];

  const agw = rid('prod', 'rg-prod-net', 'applicationGateways', 'agw-prod');
  put('prod', 'rg-prod-net', 'applicationGateways', 'agw-prod', { sku: { name: 'WAF_v2', tier: 'WAF_v2' }, webApplicationFirewallConfiguration: { enabled: true, firewallMode: 'Detection' }, sslPolicy: { policyType: 'Predefined', policyName: 'AppGwSslPolicy20170401' },
    frontendIPConfigurations: [{ name: 'public', properties: { publicIPAddress: ref(pipAgw) } }], httpListeners: [{ id: `${agw}/httpListeners/https`, name: 'https', properties: { protocol: 'Https', hostName: 'shop.example.com' } }, { id: `${agw}/httpListeners/http`, name: 'http', properties: { protocol: 'Http' } }], requestRoutingRules: [] });
  put('prod', 'rg-prod', 'loadBalancers', 'lbi-web', { frontendIPConfigurations: [{ name: 'internal', properties: { privateIPAddress: '10.10.1.100' } }], loadBalancingRules: [{ name: 'https', properties: { protocol: 'Tcp', frontendPort: 443, backendPort: 443 } }] }, { sku: { name: 'Standard' } });
  put('hub', 'rg-hub', 'bastionHosts', 'bas-hub', {});
  const vgw = put('hub', 'rg-hub', 'virtualNetworkGateways', 'vgw-hub', { gatewayType: 'Vpn', sku: { name: 'VpnGw2AZ' }, enableBgp: false, ipConfigurations: [{ properties: { subnet: ref(`${vnetId.hub}/subnets/GatewaySubnet`), publicIPAddress: ref(pipVpn) } }] });
  const lgw = put('hub', 'rg-hub', 'localNetworkGateways', 'lgw-hq', { gatewayIpAddress: '203.0.113.1', localNetworkAddressSpace: { addressPrefixes: ['172.16.0.0/16'] } });
  put('hub', 'rg-hub', 'connections', 'cn-hq', { connectionType: 'IPsec', connectionProtocol: 'IKEv2', connectionStatus: 'Connected', virtualNetworkGateway1: ref(vgw), localNetworkGateway2: ref(lgw), ipsecPolicies: [{ ikeEncryption: 'AES256', ikeIntegrity: 'SHA1', dhGroup: 'DHGroup2', ipsecEncryption: 'AES256', ipsecIntegrity: 'SHA256', pfsGroup: 'None' }] });
  for (const s of ['hub', 'prod']) put(s, 'NetworkWatcherRG', 'networkWatchers', 'NetworkWatcher_eastus2', {});
  resources.push({ id: `${rid('prod', 'NetworkWatcherRG', 'networkWatchers', 'NetworkWatcher_eastus2')}/flowLogs/fl-prod`, name: 'fl-prod', type: 'microsoft.network/networkwatchers/flowlogs', location: 'eastus2', resourceGroup: 'NetworkWatcherRG', subscriptionId: SUB.prod, properties: { targetResourceId: vnetId.prod, enabled: true, retentionPolicy: { enabled: true, days: 30 } } });

  resources.sort((a, b) => a.id.localeCompare(b.id));
  return { format: 1, takenAt, cloud: 'public', tenantId: TENANT, subscriptions: [{ id: SUB.hub, name: 'Connectivity' }, { id: SUB.prod, name: 'Production' }, { id: SUB.dev, name: 'Development' }],
    resources, ruleCollectionGroups, diagnostics: { [rid('hub', 'rg-hub', 'azureFirewalls', 'afw-hub').toLowerCase()]: false }, warnings: [] };
}

module.exports = { demo, SUB, TENANT };

if (require.main === module) {
  const fs = require('node:fs');
  const path = require('node:path');
  fs.mkdirSync(path.join(__dirname, '..', 'data'), { recursive: true, mode: 0o700 });
  const connections = require('../lib/connections');
  const snapshots = require('../lib/snapshots');
  if (connections.list().some((c) => c.kind === 'import' && c.name === 'Demo')) { console.log('The demo tenant is already there.'); return; }
  const c = connections.addImported('Demo', { cloud: 'public', tenantId: TENANT });
  (async () => {
    await snapshots.save(c.id, demo({ takenAt: new Date(Date.now() - 864e5).toISOString() }));
    await snapshots.save(c.id, demo({ later: true }));
    console.log('Added the made-up tenant "Demo". Delete it under Tenants when you are done.');
  })();
}

// A snapshot turned into what the rest works with: firewalls, rules, NSGs, subnets, routes...
// Resource IDs are compared in lower case: Azure does not keep their case.
const { parseRange, IANA_PRIVATE } = require('./net');

const low = (s) => String(s ?? '').toLowerCase();
const arr = (v) => (Array.isArray(v) ? v : v === undefined || v === null || v === '' ? [] : [v]);
const both = (one, many) => [...new Set([...arr(many), ...arr(one)])];
const refs = (v) => arr(v).map((x) => low(typeof x === 'string' ? x : x?.id)).filter(Boolean);
const lastName = (id) => String(id || '').split('/').at(-1);
const parentId = (id, levels = 1) => low(id).split('/').slice(0, -2 * levels).join('/');

// NSGs always end with these; some answers leave them out.
const DEFAULT_RULES = [
  ['AllowVnetInBound', 'Inbound', 65000, 'Allow', 'VirtualNetwork', 'VirtualNetwork'],
  ['AllowAzureLoadBalancerInBound', 'Inbound', 65001, 'Allow', 'AzureLoadBalancer', '*'],
  ['DenyAllInBound', 'Inbound', 65500, 'Deny', '*', '*'],
  ['AllowVnetOutBound', 'Outbound', 65000, 'Allow', 'VirtualNetwork', 'VirtualNetwork'],
  ['AllowInternetOutBound', 'Outbound', 65001, 'Allow', '*', 'Internet'],
  ['DenyAllOutBound', 'Outbound', 65500, 'Deny', '*', '*'],
].map(([name, direction, priority, access, src, dst]) => ({ name, direction, priority, access, protocol: '*', src: [src], dst: [dst],
  srcAsgs: [], dstAsgs: [], srcPorts: ['*'], ports: ['*'], isDefault: true }));

function nsgRule(r, isDefault) {
  const p = r.properties || {};
  return {
    name: r.name, direction: p.direction, priority: p.priority, access: p.access, protocol: p.protocol || '*', description: p.description || '',
    src: both(p.sourceAddressPrefix, p.sourceAddressPrefixes), dst: both(p.destinationAddressPrefix, p.destinationAddressPrefixes),
    srcAsgs: refs(p.sourceApplicationSecurityGroups), dstAsgs: refs(p.destinationApplicationSecurityGroups),
    srcPorts: both(p.sourcePortRange, p.sourcePortRanges), ports: both(p.destinationPortRange, p.destinationPortRanges), isDefault,
  };
}

const KIND = { networkrule: 'network', applicationrule: 'application', natrule: 'nat' };

function fwRule(r, kind, where) {
  return {
    ...where, kind, name: r.name || '', description: r.description || '',
    src: arr(r.sourceAddresses), srcGroups: refs(r.sourceIpGroups), dst: arr(r.destinationAddresses), dstGroups: refs(r.destinationIpGroups),
    // Classic rules say `protocols` where policies say `ipProtocols`.
    protocols: kind === 'application' ? arr(r.protocols).map((p) => p.protocolType) : arr(r.ipProtocols || r.protocols),
    ports: kind === 'application' ? arr(r.protocols).map((p) => String(p.port)) : arr(r.destinationPorts),
    fqdns: [...arr(r.destinationFqdns), ...arr(r.targetFqdns)], urls: arr(r.targetUrls), fqdnTags: arr(r.fqdnTags), webCategories: arr(r.webCategories),
    translated: kind === 'nat' ? { address: r.translatedAddress || r.translatedFqdn || '', port: String(r.translatedPort ?? '') } : null,
    terminateTLS: !!r.terminateTLS,
  };
}

function build(snap) {
  const subName = new Map(snap.subscriptions.map((s) => [low(s.id), s.name]));
  const byId = new Map();
  const byType = new Map();
  for (const r of snap.resources) {
    const type = low(r.type).replace('microsoft.network/', '');
    const x = { id: low(r.id), name: r.name, rg: r.resourceGroup || '', subId: low(r.subscriptionId), sub: subName.get(low(r.subscriptionId)) || r.subscriptionId || '',
      location: r.location || '', type, sku: r.sku || {}, zones: arr(r.zones), p: r.properties || {}, raw: r };
    byId.set(x.id, x);
    if (!byType.has(type)) byType.set(type, []);
    byType.get(type).push(x);
  }
  const all = (t) => byType.get(t) || [];
  const head = ({ id, name, rg, sub, subId, location }) => ({ id, name, rg, sub, subId, location });

  const ipGroups = all('ipgroups').map((g) => ({ ...head(g), addresses: arr(g.p.ipAddresses), usedBy: 0 }));
  const groupById = new Map(ipGroups.map((g) => [g.id, g]));
  const asgs = all('applicationsecuritygroups').map(head);

  // ---------- NSGs, route tables ----------
  const nsgs = all('networksecuritygroups').map((n) => {
    const rules = arr(n.p.securityRules).map((r) => nsgRule(r, false));
    const defaults = arr(n.p.defaultSecurityRules).map((r) => nsgRule(r, true));
    return { ...head(n), rules: [...rules, ...(defaults.length ? defaults : DEFAULT_RULES)].sort((a, b) => a.priority - b.priority), subnets: [], nics: [] };
  });
  const nsgById = new Map(nsgs.map((n) => [n.id, n]));
  const routeTables = all('routetables').map((t) => ({
    ...head(t), noBgp: !!t.p.disableBgpRoutePropagation, subnets: [],
    routes: arr(t.p.routes).map((r) => ({ name: r.name, prefix: r.properties?.addressPrefix || '', nextHopType: r.properties?.nextHopType || '', nextHopIp: r.properties?.nextHopIpAddress || '' })),
  }));
  const tableById = new Map(routeTables.map((t) => [t.id, t]));

  // ---------- networks ----------
  const subnets = [];
  const vnets = all('virtualnetworks').map((v) => {
    const vnet = { ...head(v), prefixes: arr(v.p.addressSpace?.addressPrefixes), ddos: !!v.p.enableDdosProtection, dns: arr(v.p.dhcpOptions?.dnsServers), subnets: [], gateways: [] };
    vnet.peerings = arr(v.p.virtualNetworkPeerings).map((x) => ({
      name: x.name, vnetId: vnet.id, remoteId: low(x.properties?.remoteVirtualNetwork?.id), state: x.properties?.peeringState || '',
      prefixes: arr((x.properties?.remoteVirtualNetworkAddressSpace || x.properties?.remoteAddressSpace)?.addressPrefixes),
      useRemoteGateways: !!x.properties?.useRemoteGateways, allowGatewayTransit: !!x.properties?.allowGatewayTransit,
      allowForwarded: !!x.properties?.allowForwardedTraffic, allowAccess: x.properties?.allowVirtualNetworkAccess !== false,
    }));
    // A virtual WAN hub routes for the VNets connected to it; those routes are not in the VNet.
    vnet.vwan = vnet.peerings.some((x) => /^RemoteVnetToHubPeering/i.test(x.name));
    for (const s of arr(v.p.subnets)) {
      const p = s.properties || {};
      const sn = { id: low(s.id) || `${vnet.id}/subnets/${low(s.name)}`, name: s.name, vnet, sub: vnet.sub, rg: vnet.rg, prefixes: both(p.addressPrefix, p.addressPrefixes),
        nsg: nsgById.get(low(p.networkSecurityGroup?.id)) || null, table: tableById.get(low(p.routeTable?.id)) || null,
        hasNsg: !!p.networkSecurityGroup?.id, hasTable: !!p.routeTable?.id, natGateway: low(p.natGateway?.id),
        delegations: arr(p.delegations).map((d) => d.properties?.serviceName || d.name), serviceEndpoints: arr(p.serviceEndpoints).map((e) => e.service),
        peNsg: ['enabled', 'networksecuritygroupenabled'].includes(low(p.privateEndpointNetworkPolicies)),
        defaultOutbound: p.defaultOutboundAccess !== false, nics: [], used: arr(p.ipConfigurations).length };
      sn.nsg?.subnets.push(sn);
      sn.table?.subnets.push(sn);
      vnet.subnets.push(sn);
      subnets.push(sn);
    }
    return vnet;
  });
  const vnetById = new Map(vnets.map((v) => [v.id, v]));
  const subnetById = new Map(subnets.map((s) => [s.id, s]));

  // ---------- public IPs and what holds them ----------
  const publicIps = all('publicipaddresses').map((p) => ({ ...head(p), ip: p.p.ipAddress || '', sku: p.sku.name || 'Basic', method: p.p.publicIPAllocationMethod || '',
    fqdn: p.p.dnsSettings?.fqdn || '', attachedTo: low(p.p.ipConfiguration?.id || p.p.natGateway?.id) }));
  const pipById = new Map(publicIps.map((p) => [p.id, p]));
  const pipOf = (ref) => pipById.get(low(ref?.id)) || null;

  const nics = all('networkinterfaces').map((n) => {
    const nic = { ...head(n), nsg: nsgById.get(low(n.p.networkSecurityGroup?.id)) || null, hasNsg: !!n.p.networkSecurityGroup?.id, forwarding: !!n.p.enableIPForwarding,
      vm: n.p.virtualMachine?.id ? lastName(n.p.virtualMachine.id) : '', privateEndpoint: n.p.privateEndpoint?.id ? lastName(n.p.privateEndpoint.id) : '',
      ips: arr(n.p.ipConfigurations).map((c) => ({ ip: c.properties?.privateIPAddress || '', subnet: subnetById.get(low(c.properties?.subnet?.id)) || null,
        subnetId: low(c.properties?.subnet?.id), pip: pipOf(c.properties?.publicIPAddress), asgs: refs(c.properties?.applicationSecurityGroups) })) };
    nic.nsg?.nics.push(nic);
    for (const s of new Set(nic.ips.map((c) => c.subnet).filter(Boolean))) s.nics.push(nic);
    return nic;
  });

  const loadBalancers = all('loadbalancers').map((l) => ({ ...head(l), sku: l.sku.name || 'Basic',
    frontends: arr(l.p.frontendIPConfigurations).map((f) => ({ name: f.name, ip: f.properties?.privateIPAddress || '', subnet: subnetById.get(low(f.properties?.subnet?.id)) || null, pip: pipOf(f.properties?.publicIPAddress) })),
    rules: arr(l.p.loadBalancingRules).map((r) => ({ name: r.name, protocol: r.properties?.protocol, port: r.properties?.frontendPort, backendPort: r.properties?.backendPort })),
    natRules: arr(l.p.inboundNatRules).map((r) => ({ name: r.name, protocol: r.properties?.protocol, port: r.properties?.frontendPort, backendPort: r.properties?.backendPort })) }));

  const wafPolicies = new Map(all('applicationgatewaywebapplicationfirewallpolicies').map((w) => [w.id, w]));
  const appGateways = all('applicationgateways').map((g) => {
    const waf = wafPolicies.get(low(g.p.firewallPolicy?.id));
    const old = g.p.webApplicationFirewallConfiguration;
    const redirects = new Set(arr(g.p.requestRoutingRules).filter((r) => r.properties?.redirectConfiguration?.id).map((r) => low(r.properties.httpListener?.id)));
    const settings = waf?.p.policySettings;
    return { ...head(g), tier: g.p.sku?.tier || g.sku.tier || '',
      frontends: arr(g.p.frontendIPConfigurations).map((f) => ({ name: f.name, ip: f.properties?.privateIPAddress || '', pip: pipOf(f.properties?.publicIPAddress) })),
      waf: g.p.firewallPolicy?.id && !waf ? 'unknown' : waf ? (settings?.state === 'Disabled' ? 'off' : low(settings?.mode) || 'detection') : old?.enabled ? low(old.firewallMode) || 'detection' : 'off',
      ssl: { type: g.p.sslPolicy?.policyType || '', name: g.p.sslPolicy?.policyName || '', min: g.p.sslPolicy?.minProtocolVersion || '' },
      listeners: arr(g.p.httpListeners).map((l) => ({ name: l.name, protocol: l.properties?.protocol || '', host: l.properties?.hostName || arr(l.properties?.hostNames).join(', '), redirects: redirects.has(low(l.id)) })) };
  });

  const bastions = all('bastionhosts').map(head);
  const natGateways = all('natgateways').map((g) => ({ ...head(g), pips: arr(g.p.publicIpAddresses).map(pipOf).filter(Boolean), subnets: subnets.filter((s) => s.natGateway === g.id) }));
  const privateEndpoints = all('privateendpoints').map((e) => {
    const c = [...arr(e.p.privateLinkServiceConnections), ...arr(e.p.manualPrivateLinkServiceConnections)];
    return { ...head(e), target: lastName(c[0]?.properties?.privateLinkServiceId), groups: arr(c[0]?.properties?.groupIds),
      state: c[0]?.properties?.privateLinkServiceConnectionState?.status || '', subnet: subnetById.get(low(e.p.subnet?.id)) || null,
      ips: nics.filter((n) => refs(e.p.networkInterfaces).includes(n.id)).flatMap((n) => n.ips.map((i) => i.ip)) };
  });

  // ---------- VPN and ExpressRoute ----------
  const localGateways = all('localnetworkgateways').map((g) => ({ ...head(g), ip: g.p.gatewayIpAddress || g.p.fqdn || '', prefixes: arr(g.p.localNetworkAddressSpace?.addressPrefixes) }));
  const gateways = all('virtualnetworkgateways').map((g) => {
    const subnet = subnetById.get(low(arr(g.p.ipConfigurations)[0]?.properties?.subnet?.id)) || null;
    const gw = { ...head(g), kind: g.p.gatewayType || '', sku: g.p.sku?.name || g.sku.name || '', bgp: !!g.p.enableBgp, activeActive: !!(g.p.activeActive ?? g.p.active), subnet,
      pips: arr(g.p.ipConfigurations).map((c) => pipOf(c.properties?.publicIPAddress)).filter(Boolean), prefixes: [],
      clientPool: arr(g.p.vpnClientConfiguration?.vpnClientAddressPool?.addressPrefixes), defaultSite: low(g.p.gatewayDefaultSite?.id) };
    // VPN and ExpressRoute can share the GatewaySubnet of a VNet.
    gw.learns = gw.bgp || /^expressroute$/i.test(gw.kind);
    if (subnet) subnet.vnet.gateways.push(gw);
    return gw;
  });
  const gatewayById = new Map(gateways.map((g) => [g.id, g]));
  const connections = all('connections').map((c) => {
    const local = localGateways.find((g) => g.id === low(c.p.localNetworkGateway2?.id));
    const gw = gatewayById.get(low(c.p.virtualNetworkGateway1?.id));
    if (gw && local) gw.prefixes.push(...local.prefixes);
    if (gw && c.p.enableBgp) gw.learns = true;
    // The other end: a local network gateway, the gateway of another VNet or an ExpressRoute circuit.
    const other = gatewayById.get(low(c.p.virtualNetworkGateway2?.id));
    const far = local ? `${local.name}${local.ip ? ` (${local.ip})` : ''}` : lastName(c.p.virtualNetworkGateway2?.id || c.p.localNetworkGateway2?.id || c.p.peer?.id);
    const prefixes = local ? [...local.prefixes, ...(gw?.defaultSite === local.id ? ['0.0.0.0/0'] : [])] : other?.subnet?.vnet.prefixes || [];
    return { ...head(c), far, prefixes, learns: !!c.p.enableBgp || /^expressroute$/i.test(c.p.connectionType || ''), kind: c.p.connectionType || '', ike: c.p.connectionProtocol || '', status: c.p.connectionStatus || '', gateway: gw || null, local: local || null,
      policies: arr(c.p.ipsecPolicies), bgp: !!c.p.enableBgp };
  });

  // ---------- Azure Firewall ----------
  const groupsOf = new Map();
  for (const g of snap.ruleCollectionGroups) {
    const k = low(g.policyId);
    if (!groupsOf.has(k)) groupsOf.set(k, []);
    groupsOf.get(k).push(g);
  }
  const policies = all('firewallpolicies').map((p) => {
    const rules = [];
    for (const g of groupsOf.get(p.id) || []) {
      for (const c of arr(g.properties?.ruleCollections)) {
        for (const r of arr(c.rules)) {
          const kind = KIND[low(r.ruleType)];
          if (kind) rules.push(fwRule(r, kind, { owner: p.id, ownerName: p.name, group: g.name, groupPriority: g.properties.priority, collection: c.name, priority: c.priority,
            action: kind === 'nat' ? 'DNAT' : c.action?.type || 'Allow' }));
        }
      }
    }
    return { ...head(p), tier: p.p.sku?.tier || p.sku.tier || 'Standard', baseId: low(p.p.basePolicy?.id), threatIntel: p.p.threatIntelMode || 'Alert', idps: p.p.intrusionDetection?.mode || 'Off',
      snat: p.p.snat || null, dnsProxy: !!p.p.dnsSettings?.enableProxy, tls: !!p.p.transportSecurity?.certificateAuthority, ownRules: rules, firewalls: [] };
  });
  const policyById = new Map(policies.map((p) => [p.id, p]));
  // The order Azure evaluates them in: DNAT, network, application; in each, the parent policy first,
  // then the priority of the group and of the collection.
  const ORDER = { nat: 0, network: 1, application: 2 };
  function rulesOf(policy) {
    const chain = [];
    for (let p = policy; p && !chain.includes(p); p = policyById.get(p.baseId)) chain.unshift(p);
    return chain.flatMap((p, level) => p.ownRules.map((r) => ({ r, level })))
      .sort((a, b) => ORDER[a.r.kind] - ORDER[b.r.kind] || a.level - b.level || a.r.groupPriority - b.r.groupPriority || a.r.priority - b.r.priority)
      .map((x) => x.r);
  }
  for (const p of policies) {
    p.rules = rulesOf(p);
    p.missingBase = !!p.baseId && !policyById.has(p.baseId);
  }

  // The destinations for which a network rule keeps the source address: { ranges, learns }, or null
  // when the snapshot can't tell. Any other destination sees an address of the firewall.
  function keepsSource(f, policy, policyId) {
    if (policyId && !policy) return null;
    // Whether the setting of a parent policy is inherited is not documented.
    const base = policy && !policy.snat && policy.baseId ? policyById.get(policy.baseId) : null;
    if (policy && !policy.snat && policy.baseId && (!base || base.snat)) return null;
    const list = policyId ? policy.snat?.privateRanges : f.p.additionalProperties?.['Network.SNAT.PrivateRanges']?.split(',');
    const ranges = arr(list).map((x) => x.trim()).filter(Boolean).flatMap((x) => (/^ianaprivateranges$/i.test(x) ? IANA_PRIVATE : parseRange(x) || []));
    return { ranges: arr(list).length ? ranges : IANA_PRIVATE, learns: /^enabled$/i.test(policy?.snat?.autoLearnPrivateRanges || '') };
  }

  const firewalls = all('azurefirewalls').map((f) => {
    const policyId = low(f.p.firewallPolicy?.id);
    const policy = policyById.get(policyId) || null;
    const configs = arr(f.p.ipConfigurations);
    const subnet = subnetById.get(low(configs.find((c) => c.properties?.subnet)?.properties.subnet.id)) || null;
    const classic = [['natRuleCollections', 'nat'], ['networkRuleCollections', 'network'], ['applicationRuleCollections', 'application']].flatMap(([k, kind]) =>
      arr(f.p[k]).flatMap((c) => arr(c.properties?.rules).map((r) => fwRule(r, kind, { owner: f.id, ownerName: f.name, group: '', groupPriority: 0, collection: c.name,
        priority: c.properties.priority, action: kind === 'nat' ? 'DNAT' : c.properties.action?.type || 'Allow' }))));
    classic.sort((a, b) => ORDER[a.kind] - ORDER[b.kind] || a.priority - b.priority);
    const fw = { ...head(f), zones: f.zones, tier: f.p.sku?.tier || f.sku.tier || 'Standard', policy, policyId, subnet, hub: low(f.p.virtualHub?.id),
      privateIp: configs.map((c) => c.properties?.privateIPAddress).find(Boolean) || f.p.hubIPAddresses?.privateIPAddress || '',
      publicIps: [...configs.map((c) => pipOf(c.properties?.publicIPAddress)?.ip), ...arr(f.p.hubIPAddresses?.publicIPs?.addresses).map((a) => a.address)].filter(Boolean),
      threatIntel: policy ? policy.threatIntel : f.p.threatIntelMode || 'Alert', rules: policy ? policy.rules : classic, classic: !policyId, keepsSource: keepsSource(f, policy, policyId),
      // Its rules are in a policy that this snapshot does not have, so nothing can be said about them.
      unknownRules: (!!policyId && !policy) || !!policy?.missingBase, diagnostics: snap.diagnostics?.[f.id] ?? null };
    policy?.firewalls.push(fw);
    return fw;
  });

  const usedGroups = new Map();
  const ruleSets = [...policies.map((p) => p.ownRules), ...firewalls.filter((f) => f.classic).map((f) => f.rules)];
  for (const r of ruleSets.flat()) for (const g of new Set([...r.srcGroups, ...r.dstGroups])) usedGroups.set(g, (usedGroups.get(g) || 0) + 1);
  for (const g of ipGroups) g.usedBy = usedGroups.get(g.id) || 0;

  const m = {
    takenAt: snap.takenAt, tenantId: snap.tenantId, cloud: snap.cloud || 'public', subscriptions: snap.subscriptions, warnings: snap.warnings || [], byId,
    firewalls, policies, ruleSets, ipGroups, groupById, asgs, nsgs, routeTables, vnets, vnetById, subnets, subnetById, publicIps, pipById, nics, loadBalancers,
    appGateways, bastions, natGateways, privateEndpoints, localGateways, gateways, connections,
    flowLogs: all('networkwatchers/flowlogs').map((f) => ({ ...head(f), target: low(f.p.targetResourceId), enabled: f.p.enabled !== false, days: f.p.retentionPolicy?.enabled ? f.p.retentionPolicy.days : null })),
    watchers: all('networkwatchers').map(head),
  };

  // Ranges, parsed once: every lookup needs them.
  m.places = nics.flatMap((nic) => nic.ips.filter((c) => c.ip).map((c) => ({ range: parseRange(c.ip), nic, config: c })));
  for (const x of [...vnets, ...subnets, ...ipGroups]) x.ranges = (x.prefixes || x.addresses).map(parseRange).filter(Boolean);
  return m;
}

// The addresses of one side of a firewall rule, IP groups included. A group that is not in the
// snapshot is kept by its ID, which matches no address for certain.
const addressesOf = (m, list, groups) => [...list, ...groups.flatMap((g) => m.groupById.get(g)?.addresses || [g])];

module.exports = { build, addressesOf, lastName, parentId, low };

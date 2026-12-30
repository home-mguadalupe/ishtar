// Security audit of a snapshot. A finding: { check, object, id, sub, detail }.
const { parseRange, contains, size, isPrivate, allPorts, parsePort } = require('./net');
const { isAny, label } = require('./match');
const { addressesOf } = require('./model');
const { NO_NSG } = require('./cells');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

// Every check that runs, so the UI can also list what passed.
const CHECKS = {
  'nsg-any-internet': { severity: 'critical', category: 'NSGs', title: 'NSG opens every port to the Internet',
    why: 'Whatever listens on these machines can be attacked from anywhere, also what is installed later.',
    fix: 'Replace the rule with one for the ports and sources that are needed: az network nsg rule update --source-address-prefixes … --destination-port-ranges …' },
  'nsg-mgmt-internet': { severity: 'critical', category: 'NSGs', title: 'NSG opens SSH, RDP or WinRM to the Internet',
    why: 'Management ports open to the Internet are found within minutes and attacked with stolen and guessed passwords.',
    fix: 'Remove the rule. Use Azure Bastion, a VPN or just-in-time access, and allow only their addresses.' },
  'nsg-db-internet': { severity: 'high', category: 'NSGs', title: 'NSG opens a database, file share or directory port to the Internet',
    why: 'SQL, SMB, LDAP, Redis and similar services are not made to face the Internet.',
    fix: 'Remove the rule, and reach the service over a private endpoint, a VPN or from an application in Azure.' },
  'nsg-udp-internet': { severity: 'medium', category: 'NSGs', title: 'NSG opens UDP to the Internet',
    why: 'Open UDP services are used to amplify attacks on others.',
    fix: 'Limit the rule to the sources that need it, or remove it.' },
  'nsg-web-internet': { severity: 'low', category: 'NSGs', title: 'NSG opens HTTP or HTTPS to the Internet',
    why: 'Web servers reached directly have no web application firewall in front of them.',
    fix: 'Publish them through Application Gateway or Front Door with WAF, and allow only those as the source.' },
  'nsg-shadowed': { severity: 'low', category: 'NSGs', title: 'NSG rule that never applies',
    why: 'A rule with a higher priority already covers everything it matches, so it does not do what it seems to.',
    fix: 'Remove the rule, or move it before the one that covers it.' },
  'nsg-unused': { severity: 'info', category: 'NSGs', title: 'NSG not used by any subnet or NIC',
    why: 'It filters nothing, and may be mistaken for protection.', fix: 'Associate it, or delete it.' },
  'subnet-no-nsg': { severity: 'medium', category: 'Networks', title: 'Subnet without an NSG',
    why: 'Nothing limits the traffic between this subnet and the rest of the network, so an intruder can move freely.',
    fix: 'Associate an NSG with the subnet: az network vnet subnet update --network-security-group …' },
  'subnet-bypass': { severity: 'high', category: 'Networks', title: 'Subnet goes out to the Internet around the firewall',
    why: 'The VNet is connected to one with an Azure Firewall, but this subnet has no default route to it, so its Internet traffic is neither filtered nor logged.',
    fix: 'Associate a route table with 0.0.0.0/0 to the private IP of the firewall (next hop type Virtual appliance).' },
  'udr-dead-hop': { severity: 'medium', category: 'Networks', title: 'Route to an appliance that is not in the snapshot',
    why: 'No firewall, NIC or load balancer has the next hop address. If it does not exist, the traffic is dropped.',
    fix: 'Correct the next hop, or include the subscription of the appliance in the snapshot.' },
  'peering-down': { severity: 'medium', category: 'Networks', title: 'VNet peering not connected',
    why: 'One side was deleted or never made, so no traffic passes.', fix: 'Create it again on both sides, or delete what is left.' },
  'vnet-ddos': { severity: 'low', category: 'Networks', title: 'VNet with public IPs without DDoS Network Protection',
    why: 'Only the basic protection of the platform applies, without tuning, alerts or support during an attack.',
    fix: 'Associate a DDoS protection plan, or use DDoS IP Protection on the most important addresses.' },
  'nic-public-ip': { severity: 'medium', category: 'Networks', title: 'Machine with a public IP of its own',
    why: 'It is reachable from the Internet without passing the firewall; only its NSG protects it.',
    fix: 'Publish it through the firewall (DNAT), a load balancer or Application Gateway, and remove its public IP.' },
  'pip-unused': { severity: 'info', category: 'Networks', title: 'Public IP not in use', why: 'It costs money, and names that point to it lead nowhere.', fix: 'Delete it, after removing DNS records that point to it.' },
  'basic-sku': { severity: 'medium', category: 'Networks', title: 'Retired Basic SKU public IP or load balancer',
    why: 'Azure retired both on 30 September 2025. Basic public IPs are also open by default, and have no SLA.',
    fix: 'Upgrade to the Standard SKU, which needs an NSG that allows the traffic.' },
  'nsg-no-flowlogs': { severity: 'low', category: 'Logging', title: 'VNet without flow logs',
    why: 'After an incident there is no record of who talked to whom.', fix: 'Turn on virtual network flow logs in Network Watcher. New NSG flow logs can no longer be created.' },
  'flowlog-retention': { severity: 'low', category: 'Logging', title: 'Flow logs kept for less than 90 days',
    why: 'Intrusions are often found only after months.', fix: 'Set the retention to 90 days or more (0 keeps them forever).' },
  'no-watcher': { severity: 'low', category: 'Logging', title: 'Region with VNets but without Network Watcher',
    why: 'Flow logs, connection troubleshooting and packet capture need it.', fix: 'az network watcher configure --locations <region> --enabled true -g NetworkWatcherRG' },
  'fw-any-any': { severity: 'critical', category: 'Azure Firewall', title: 'Firewall rule allows everything',
    why: 'Any source, any destination and any port: the firewall filters nothing that reaches this rule.',
    fix: 'Replace it with rules for what is needed. The logs of the firewall show what uses it today.' },
  'fw-any-dest': { severity: 'high', category: 'Azure Firewall', title: 'Firewall network rule to any destination on every port',
    why: 'The sources can reach the whole Internet and every connected network, which is what stolen data and malware need.',
    fix: 'Limit the destination or the ports; use application rules with FQDNs for web traffic.' },
  'fw-any-source': { severity: 'medium', category: 'Azure Firewall', title: 'Firewall network rule from any source',
    why: 'Every connected network can use it, on-premises included.', fix: 'Set the source to the networks or IP groups that need it.' },
  'fw-all-ports': { severity: 'medium', category: 'Azure Firewall', title: 'Firewall network rule for every port',
    why: 'Management and file sharing ports are open too, though the application probably needs a few.', fix: 'List the ports that the application uses.' },
  'fw-app-any': { severity: 'medium', category: 'Azure Firewall', title: 'Application rule to any FQDN',
    why: 'The sources can reach any website, also those that spread malware or take stolen data.', fix: 'List the FQDNs, or use FQDN tags and web categories (Premium).' },
  'fw-dnat-mgmt': { severity: 'critical', category: 'Azure Firewall', title: 'DNAT publishes SSH, RDP or WinRM to any source',
    why: 'Management ports open to the Internet are attacked all the time.', fix: 'Limit the source addresses, or use Azure Bastion or a VPN instead.' },
  'fw-dnat-any': { severity: 'medium', category: 'Azure Firewall', title: 'DNAT rule open to any source',
    why: 'Everyone on the Internet reaches the service behind it. That may be intended.', fix: 'Limit the sources where the users are known; publish websites through a WAF.' },
  'fw-insecure': { severity: 'medium', category: 'Azure Firewall', title: 'Firewall rule allows a clear-text protocol',
    why: 'FTP and Telnet send passwords unencrypted.', fix: 'Move to SFTP / FTPS and SSH, then remove the rule.' },
  'fw-shadowed': { severity: 'low', category: 'Azure Firewall', title: 'Firewall rule that never applies',
    why: 'An earlier rule already covers everything it matches, so it does not do what it seems to.', fix: 'Remove the rule, or give its collection a higher priority (a lower number).' },
  'fw-threat-intel': { severity: 'medium', category: 'Azure Firewall', title: 'Threat intelligence does not block',
    why: 'Connections with addresses and domains known to be malicious are let through.', fix: 'Set the threat intelligence mode of the policy to "Alert and deny".' },
  'fw-idps': { severity: 'medium', category: 'Azure Firewall', title: 'IDPS does not block (Premium)',
    why: 'Premium is paid for, but attacks it recognises are not stopped.', fix: 'Set IDPS to "Alert and deny", after a time in Alert to find false positives.' },
  'fw-no-logs': { severity: 'high', category: 'Logging', title: 'Azure Firewall without logs',
    why: 'Without a diagnostic setting, nothing records what the firewall allowed or blocked.', fix: 'Add a diagnostic setting with the firewall logs to a Log Analytics workspace.' },
  'fw-dns-proxy': { severity: 'medium', category: 'Azure Firewall', title: 'FQDNs in network rules without DNS proxy',
    why: 'The firewall and the clients may resolve a name to different addresses, so the rule matches only sometimes.', fix: 'Turn on DNS proxy in the policy, and use the firewall as the DNS server of the VNets.' },
  'fw-zones': { severity: 'low', category: 'Azure Firewall', title: 'Firewall in a single availability zone',
    why: 'When that zone fails, everything routed through the firewall stops.', fix: 'Deploy it in two or more zones, where the region has them.' },
  'fw-classic': { severity: 'low', category: 'Azure Firewall', title: 'Firewall with classic rules',
    why: 'IDPS, TLS inspection and shared rules need a firewall policy.', fix: 'Migrate the rules to a firewall policy (Migrate to firewall policy, in the portal).' },
  'ipgroup-unused': { severity: 'info', category: 'Azure Firewall', title: 'IP group not used by any rule', why: 'It is only clutter, and may hold old addresses.', fix: 'Delete it.' },
  'agw-no-waf': { severity: 'high', category: 'Application Gateway', title: 'Public Application Gateway without WAF',
    why: 'Attacks on the web applications, such as SQL injection, reach them unfiltered.', fix: 'Use the WAF_v2 tier with a WAF policy.' },
  'agw-waf-detect': { severity: 'medium', category: 'Application Gateway', title: 'WAF only detects',
    why: 'Attacks are logged, but let through.', fix: 'Set the WAF policy to Prevention, after reviewing what it detected.' },
  'agw-tls': { severity: 'medium', category: 'Application Gateway', title: 'Application Gateway accepts old TLS versions',
    why: 'TLS 1.0 and 1.1 are deprecated.', fix: 'Set the SSL policy to AppGwSslPolicy20220101 or newer.' },
  'agw-http': { severity: 'low', category: 'Application Gateway', title: 'HTTP listener without a redirect to HTTPS',
    why: 'Users who open http:// send everything in clear text.', fix: 'Change its routing rule to a permanent redirect to the HTTPS listener.' },
  'vpn-ike': { severity: 'medium', category: 'VPN', title: 'VPN connection with IKEv1', why: 'IKEv1 is deprecated and has weaker protection.', fix: 'Create the connection again with IKEv2.' },
  'vpn-crypto': { severity: 'medium', category: 'VPN', title: 'VPN connection with weak encryption',
    why: 'DES, 3DES, MD5, SHA-1 and small Diffie-Hellman groups no longer resist a determined attacker.', fix: 'Use AES-256 (GCM), SHA-256 or better, and DH group 14 or higher on both sides.' },
};

const MGMT = { 22: 'SSH', 3389: 'RDP', 5985: 'WinRM', 5986: 'WinRM' };
const DATA = { 135: 'RPC', 139: 'NetBIOS', 389: 'LDAP', 445: 'SMB', 636: 'LDAPS', 1433: 'SQL Server', 1521: 'Oracle', 2049: 'NFS', 3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
const CLEAR = { 21: 'FTP', 23: 'Telnet' };

const named = (ports, names) => Object.keys(names).filter((n) => ports.some((p) => { const r = parsePort(p); return r && r[0] <= n && n <= r[1]; })).map((n) => `${names[n]} (${n})`);
const has = (protocol, list) => list.some((p) => p === '*' || /^any$/i.test(p) || p.toLowerCase() === protocol);
// Any address, or a public network too big to be someone's own.
const fromInternet = (a) => { const r = parseRange(a); return isAny(a) || /^internet$/i.test(a) || (!!r && r.v === 4 && size(r) >= 2n ** 24n && !isPrivate(r)); };

// Whether everything in list b is in list a. Names and tags only cover themselves.
function covers(a, b) {
  if (a.some(isAny)) return true;
  if (!b.length) return false;
  const ranges = a.map(parseRange).filter(Boolean), names = new Set(a.map((x) => String(x).toLowerCase()));
  return b.every((x) => names.has(String(x).toLowerCase()) || (() => { const r = parseRange(x); return !!r && ranges.some((y) => contains(y, r)); })());
}
const coversPorts = (a, b) => allPorts(a) || (b.length > 0 && b.every((x) => { const r = parsePort(x); return r && a.some((y) => { const s = parsePort(y); return s && s[0] <= r[0] && s[1] >= r[1]; }); }));
const coversProtocols = (a, b) => a.some((p) => p === '*' || /^any$/i.test(p)) || b.every((p) => a.some((q) => q.toLowerCase() === p.toLowerCase()));

function audit(m) {
  const out = [];
  const add = (check, x, detail, object) => out.push({ check, severity: CHECKS[check].severity, object: object || x.name, id: x.id, sub: x.sub || '', detail });

  // ---------- NSGs ----------
  for (const n of m.nsgs) {
    const used = n.subnets.length + n.nics.length > 0;
    if (!used) add('nsg-unused', n, '');
    const own = n.rules.filter((r) => !r.isDefault);
    const inbound = own.filter((r) => r.direction === 'Inbound');
    for (const [i, r] of inbound.entries()) {
      if (r.access !== 'Allow' || r.srcAsgs.length || !r.src.some(fromInternet)) continue;
      const object = `${n.name} › ${r.name}`;
      const by = (names, protocol) => {
        if (!has(protocol, [r.protocol])) return [];
        // Not what a rule before it already denies to everyone.
        return Object.keys(names).filter((port) => named(r.ports, { [port]: 1 }).length && !inbound.slice(0, i).some((d) =>
          d.access === 'Deny' && has(protocol, [d.protocol]) && d.src.some((s) => isAny(s) || /^internet$/i.test(s)) && !d.dstAsgs.length && d.dst.some(isAny) && d.srcPorts.includes('*') && coversPorts(d.ports, [port]))).map((p) => `${names[p]} (${p})`);
      };
      const note = `Source ${r.src.join(', ')} · ${r.protocol === '*' ? 'any protocol' : r.protocol} ${r.ports.join(', ')}${used ? '' : ' · the NSG is not in use'}`;
      if (allPorts(r.ports) && !/^icmp$/i.test(r.protocol)) { add('nsg-any-internet', n, note, object); continue; }
      const mgmt = by(MGMT, 'tcp'), data = by(DATA, 'tcp');
      if (mgmt.length) add('nsg-mgmt-internet', n, `${mgmt.join(', ')} · ${note}`, object);
      if (data.length) add('nsg-db-internet', n, `${data.join(', ')} · ${note}`, object);
      if (has('udp', [r.protocol])) add('nsg-udp-internet', n, note, object);
      const web = by({ 80: 'HTTP', 443: 'HTTPS' }, 'tcp');
      if (web.length) add('nsg-web-internet', n, `${web.join(', ')} · ${note}`, object);
    }
    for (const [i, r] of own.entries()) {
      const first = own.slice(0, i).find((a) => a.direction === r.direction && coversProtocols([a.protocol], [r.protocol]) && coversPorts(a.ports, r.ports) && coversPorts(a.srcPorts, r.srcPorts)
        && covers([...a.src, ...a.srcAsgs], [...r.src, ...r.srcAsgs]) && covers([...a.dst, ...a.dstAsgs], [...r.dst, ...r.dstAsgs]));
      if (first) add('nsg-shadowed', n, `Covered by ${first.name} (${first.access}, priority ${first.priority})`, `${n.name} › ${r.name}`);
    }
  }

  // ---------- networks ----------
  const hops = new Set([...m.firewalls.map((f) => f.privateIp), ...m.places.map((p) => p.config.ip), ...m.loadBalancers.flatMap((l) => l.frontends.map((f) => f.ip))]);
  const withFirewall = new Set(m.firewalls.map((f) => f.subnet?.vnet.id).filter(Boolean));
  for (const s of m.subnets) {
    const object = `${s.vnet.name} / ${s.name}`;
    if (NO_NSG.test(s.name)) continue;
    if (!s.hasNsg) add('subnet-no-nsg', s, `${s.prefixes.join(', ')} · ${s.nics.length} NICs`, object);
    const near = withFirewall.has(s.vnet.id) || s.vnet.peerings.some((p) => p.state === 'Connected' && withFirewall.has(p.remoteId));
    const out0 = s.table?.routes.find((r) => r.prefix === '0.0.0.0/0');
    // Without the table, or with one that learns routes from a gateway, the default route is not known.
    const learned = !s.table?.noBgp && [s.vnet, ...s.vnet.peerings.filter((p) => p.useRemoteGateways).map((p) => m.vnetById.get(p.remoteId))].some((v) => v?.gateways.some((g) => g.bgp));
    if (near && s.nics.some((n) => n.vm) && !(s.hasTable && !s.table) && !(out0 && out0.nextHopType !== 'Internet') && !(learned && !out0)) {
      add('subnet-bypass', s, out0 ? `Route ${out0.name} sends 0.0.0.0/0 to the Internet` : 'No route for 0.0.0.0/0', object);
    }
  }
  for (const t of m.routeTables) for (const r of t.routes) if (r.nextHopType === 'VirtualAppliance' && !hops.has(r.nextHopIp)) add('udr-dead-hop', t, `${r.prefix} to ${r.nextHopIp || '(no address)'}`, `${t.name} › ${r.name}`);
  for (const v of m.vnets) {
    for (const p of v.peerings) if (p.state !== 'Connected') add('peering-down', v, p.state || 'unknown state', `${v.name} › ${p.name}`);
    const pub = m.nics.some((n) => n.ips.some((c) => c.pip && c.subnet?.vnet === v)) || m.firewalls.some((f) => f.subnet?.vnet === v && f.publicIps.length);
    if (pub && !v.ddos) add('vnet-ddos', v, '');
  }
  for (const n of m.nics) for (const c of n.ips) if (c.pip) add('nic-public-ip', n, `${c.pip.ip || c.pip.name}${n.vm ? ` on VM ${n.vm}` : ''}`);
  for (const p of m.publicIps) {
    if (!p.attachedTo) add('pip-unused', p, p.ip);
    if (/^basic$/i.test(p.sku)) add('basic-sku', p, `Public IP ${p.ip}`);
  }
  for (const l of m.loadBalancers) if (/^basic$/i.test(l.sku)) add('basic-sku', l, 'Load balancer');

  // ---------- logging ----------
  const logs = m.flowLogs.filter((f) => f.enabled);
  const logged = new Set(logs.map((f) => f.target));
  for (const v of m.vnets) {
    const subnets = v.subnets.filter((s) => !NO_NSG.test(s.name));
    if (logged.has(v.id) || !subnets.length || subnets.every((s) => logged.has(s.id) || logged.has(s.nsg?.id))) continue;
    add('nsg-no-flowlogs', v, `${subnets.filter((s) => !logged.has(s.id) && !logged.has(s.nsg?.id)).length} of ${subnets.length} subnets without them`);
  }
  for (const f of logs) if (f.days && f.days < 90) add('flowlog-retention', f, `${f.days} days`);
  const watched = new Set(m.watchers.map((w) => `${w.subId}|${w.location}`));
  const missing = new Map(m.vnets.filter((v) => !watched.has(`${v.subId}|${v.location}`)).map((v) => [`${v.subId}|${v.location}`, v]));
  for (const v of missing.values()) add('no-watcher', { id: `/subscriptions/${v.subId}`, name: v.location, sub: v.sub }, '');

  // ---------- Azure Firewall ----------
  const sets = [...m.policies.map((p) => ({ x: p, own: p.ownRules, rules: p.rules })), ...m.firewalls.filter((f) => f.classic).map((f) => ({ x: f, own: f.rules, rules: f.rules }))];
  for (const { x, own, rules } of sets) {
    const flat = new Map(rules.map((r) => [r, { src: addressesOf(m, r.src, r.srcGroups), dst: [...addressesOf(m, r.dst, r.dstGroups), ...r.fqdns] }]));
    for (const r of own) {
      const { src, dst } = flat.get(r);
      const object = `${x.name} › ${label(r)}`;
      const anySrc = src.some(isAny);
      const note = `${r.src.concat(r.srcGroups.map((g) => g.split('/').at(-1))).slice(0, 5).join(', ')} → ${[...r.dst, ...r.dstGroups.map((g) => g.split('/').at(-1)), ...r.fqdns].slice(0, 5).join(', ')} · ${r.protocols.join('/')} ${r.ports.slice(0, 8).join(', ')}`;
      if (r.kind === 'nat') {
        const mgmt = [...new Set([...named(r.ports, MGMT), ...named([r.translated.port], MGMT)])];
        if (src.some(fromInternet)) add(mgmt.length && has('tcp', r.protocols) ? 'fw-dnat-mgmt' : 'fw-dnat-any', x, `${mgmt.length ? `${mgmt.join(', ')} · ` : ''}${note} → ${r.translated.address}:${r.translated.port}`, object);
        continue;
      }
      if (r.action !== 'Allow') continue;
      if (r.kind === 'application') {
        if (r.fqdns.includes('*')) add('fw-app-any', x, note, object);
        continue;
      }
      const anyDst = dst.some(isAny), every = allPorts(r.ports) && r.protocols.some((p) => /^(any|tcp|udp)$/i.test(p));
      if (anySrc && anyDst && every) add('fw-any-any', x, note, object);
      else if (anyDst && every) add('fw-any-dest', x, note, object);
      else {
        if (anySrc) add('fw-any-source', x, note, object);
        if (every) add('fw-all-ports', x, note, object);
      }
      const clear = every ? [] : named(r.ports, CLEAR);
      if (clear.length && has('tcp', r.protocols)) add('fw-insecure', x, `${clear.join(', ')} · ${note}`, object);
    }
    const network = rules.filter((r) => r.kind === 'network');
    for (const [i, r] of network.entries()) {
      if (r.owner !== x.id) continue;
      const b = flat.get(r);
      const first = network.slice(0, i).find((a) => coversProtocols(a.protocols, r.protocols) && coversPorts(a.ports, r.ports) && covers(flat.get(a).src, b.src) && covers(flat.get(a).dst, b.dst));
      if (first) add('fw-shadowed', x, `Covered by ${label(first)} (${first.action}${first.owner !== x.id ? `, in ${first.ownerName}` : ''})`, `${x.name} › ${label(r)}`);
    }
  }
  for (const p of m.policies) {
    if (/^premium$/i.test(p.tier) && p.idps !== 'Deny') add('fw-idps', p, `Mode: ${p.idps}`);
    if (!p.dnsProxy && p.ownRules.some((r) => r.kind === 'network' && r.fqdns.length)) add('fw-dns-proxy', p, '');
  }
  for (const f of m.firewalls) {
    // Basic can only alert.
    if (f.threatIntel !== 'Deny' && !/^basic$/i.test(f.tier) && !(f.policyId && !f.policy)) add('fw-threat-intel', f, `Mode: ${f.threatIntel}`);
    if (f.diagnostics === false) add('fw-no-logs', f, '');
    if (f.zones.length === 1) add('fw-zones', f, `Zone ${f.zones[0]}`);
    if (f.classic && !f.hub) add('fw-classic', f, `${f.rules.length} rules`);
  }
  for (const g of m.ipGroups) if (!g.usedBy) add('ipgroup-unused', g, `${g.addresses.length} addresses`);

  // ---------- Application Gateway, VPN ----------
  for (const g of m.appGateways) {
    if (g.waf === 'off' && g.frontends.some((f) => f.pip)) add('agw-no-waf', g, `Tier ${g.tier}`);
    if (g.waf === 'detection') add('agw-waf-detect', g, '');
    const oldPolicy = /^AppGwSslPolicy(20150501|20170401)$/i.test(g.ssl.name);
    if (oldPolicy || /^TLSv1_[01]$/i.test(g.ssl.min)) add('agw-tls', g, g.ssl.min || g.ssl.name);
    const https = g.listeners.some((l) => /^https$/i.test(l.protocol));
    for (const l of g.listeners) if (/^http$/i.test(l.protocol) && !l.redirects) add('agw-http', g, https ? '' : 'There is no HTTPS listener', `${g.name} › ${l.name}`);
  }
  const WEAK = { ikeEncryption: /^DES3?$/i, ikeIntegrity: /^(MD5|SHA1)$/i, dhGroup: /^(None|DHGroup[12])$/i, ipsecEncryption: /^(None|DES3?)$/i, ipsecIntegrity: /^(MD5|SHA1)$/i };
  for (const c of m.connections) {
    if (/^ikev1$/i.test(c.ike) && /^ipsec$/i.test(c.kind)) add('vpn-ike', c, '');
    const weak = c.policies.flatMap((p) => Object.entries(WEAK).filter(([k, re]) => re.test(p[k] || '')).map(([k]) => `${k} ${p[k]}`));
    if (weak.length) add('vpn-crypto', c, weak.join(', '));
  }

  const rank = (f) => SEVERITIES.indexOf(f.severity);
  return out.sort((a, b) => rank(a) - rank(b) || a.check.localeCompare(b.check) || a.object.localeCompare(b.object));
}

module.exports = { audit, CHECKS, SEVERITIES, fromInternet };

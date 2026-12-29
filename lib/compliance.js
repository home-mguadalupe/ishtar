// Compliance view of an audit. A control lists the checks that give evidence for it:
//   coverage 'full'    - the checks decide it: pass or fail
//   coverage 'partial' - a finding fails it, but without one a person still has to look: review
//   no checks          - it can't be judged from a snapshot: manual
// Titles are our own summaries, not the text of the frameworks.
const FRAMEWORKS = [
  { id: 'cis', name: 'CIS Azure Foundations, networking', version: '2.0',
    note: 'Only the networking section. The numbers are those of version 2.0 and differ in others: compare them with your copy of the benchmark.',
    controls: [
      { id: '6.1', title: 'RDP is not open to the Internet', checks: ['nsg-mgmt-internet', 'nsg-any-internet', 'fw-dnat-mgmt'], coverage: 'full' },
      { id: '6.2', title: 'SSH is not open to the Internet', checks: ['nsg-mgmt-internet', 'nsg-any-internet', 'fw-dnat-mgmt'], coverage: 'full' },
      { id: '6.3', title: 'UDP is not open to the Internet', checks: ['nsg-udp-internet', 'nsg-any-internet'], coverage: 'full' },
      { id: '6.4', title: 'HTTP(S) from the Internet is evaluated and limited', checks: ['nsg-web-internet', 'nsg-any-internet'], coverage: 'full' },
      { id: '6.5', title: 'Flow logs are kept for more than 90 days', checks: ['nsg-no-flowlogs', 'flowlog-retention'], coverage: 'partial', review: 'Check the lifecycle rules of the storage account, which can delete the logs sooner.' },
      { id: '6.6', title: 'Network Watcher is on in every region in use', checks: ['no-watcher'], coverage: 'full' },
      { id: '6.7', title: 'Public IPs are reviewed periodically', checks: ['pip-unused', 'nic-public-ip'], coverage: 'partial', review: 'Go through Inventory › Public IPs and confirm that each one is needed.' },
    ] },
  { id: 'pci', name: 'PCI DSS', version: '4.0.1',
    note: 'Requirements that the network configuration of Azure gives evidence for. It does not know which networks are in scope (CDE): every subscription of the snapshot counts.',
    controls: [
      { id: '1.2.1', title: 'Configuration standards for network controls are defined and applied', manual: 'Compare the firewall policies and NSGs with your standard.' },
      { id: '1.2.2', title: 'Changes to network controls are approved', manual: 'Match each entry in Changes with an approved change.' },
      { id: '1.2.5', title: 'Services, protocols and ports allowed are identified and approved', checks: ['fw-any-any', 'fw-any-dest', 'fw-all-ports', 'nsg-any-internet'], coverage: 'partial', review: 'Export the rules from Inventory and confirm the business need of each.' },
      { id: '1.2.6', title: 'Insecure services in use have extra protection', checks: ['fw-insecure', 'agw-http'], coverage: 'partial', review: 'Look for other clear-text services among the rules.' },
      { id: '1.2.7', title: 'Rules are reviewed at least every six months', checks: ['fw-shadowed', 'nsg-shadowed', 'nsg-unused', 'ipgroup-unused'], coverage: 'partial', review: 'Keep a record of the last review.' },
      { id: '1.3.1', title: 'Inbound traffic to the CDE is restricted', checks: ['nsg-any-internet', 'nsg-mgmt-internet', 'nsg-db-internet', 'subnet-no-nsg', 'fw-any-any', 'fw-any-source'], coverage: 'partial', review: 'Check the rules that lead to the CDE.' },
      { id: '1.3.2', title: 'Outbound traffic from the CDE is restricted', checks: ['subnet-bypass', 'fw-any-any', 'fw-any-dest', 'fw-app-any'], coverage: 'partial', review: 'Check the rules that start in the CDE.' },
      { id: '1.4.1', title: 'Network controls stand between trusted and untrusted networks', checks: ['nic-public-ip', 'subnet-bypass', 'subnet-no-nsg'], coverage: 'partial', review: 'Confirm the segmentation in a network diagram.' },
      { id: '1.4.2', title: 'Inbound traffic from untrusted networks is limited to public services', checks: ['nsg-any-internet', 'nsg-mgmt-internet', 'nsg-db-internet', 'fw-dnat-mgmt'], coverage: 'partial', review: 'Confirm that each DNAT rule leads to a service that has to be public.' },
      { id: '2.2.7', title: 'Administrative access is encrypted', checks: ['fw-insecure'], coverage: 'partial', review: 'Check how the machines themselves are managed.' },
      { id: '4.2.1', title: 'Strong cryptography protects card data over public networks', checks: ['agw-tls', 'agw-http', 'vpn-ike', 'vpn-crypto'], coverage: 'partial', review: 'Check the services that do not go through Application Gateway or the VPN.' },
      { id: '6.4.2', title: 'Public web applications are behind an automated solution that stops attacks', checks: ['agw-no-waf', 'agw-waf-detect', 'nsg-web-internet'], coverage: 'partial', review: 'Check Front Door and other WAFs, which are not in the snapshot.' },
      { id: '10.2.1', title: 'Audit logs are on', checks: ['fw-no-logs', 'nsg-no-flowlogs'], coverage: 'partial', review: 'Only the network is covered here.' },
      { id: '10.5.1', title: 'Logs are kept for 12 months', manual: 'Check the retention of the Log Analytics workspace and the storage accounts.' },
      { id: '11.5.1', title: 'Intrusions are detected or prevented at the perimeter and critical points', checks: ['fw-idps', 'fw-threat-intel'], coverage: 'partial', review: 'IDPS needs Azure Firewall Premium or another product.' },
    ] },
];

function assess(findings) {
  const byCheck = new Map();
  for (const f of findings) byCheck.set(f.check, (byCheck.get(f.check) || 0) + 1);
  return FRAMEWORKS.map((fw) => {
    const controls = fw.controls.map((c) => {
      const failed = (c.checks || []).filter((k) => byCheck.has(k));
      const status = !c.checks ? 'manual' : failed.length ? 'fail' : c.coverage === 'full' ? 'pass' : 'review';
      return { id: c.id, title: c.title, status, note: status === 'manual' ? c.manual : c.review || '', findings: failed.map((k) => ({ check: k, count: byCheck.get(k) })) };
    });
    const count = (s) => controls.filter((c) => c.status === s).length;
    return { id: fw.id, name: fw.name, version: fw.version, note: fw.note, controls, pass: count('pass'), fail: count('fail'), review: count('review'), manual: count('manual') };
  });
}

module.exports = { assess, FRAMEWORKS };

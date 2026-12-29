// Takes a snapshot: the network resources of the subscriptions, as Azure describes them.
const { client } = require('./azure');

const TYPES = ['azurefirewalls', 'firewallpolicies', 'ipgroups', 'virtualnetworks', 'networksecuritygroups',
  'applicationsecuritygroups', 'networkinterfaces', 'routetables', 'publicipaddresses', 'publicipprefixes', 'loadbalancers',
  'applicationgateways', 'applicationgatewaywebapplicationfirewallpolicies', 'virtualnetworkgateways',
  'localnetworkgateways', 'connections', 'privateendpoints', 'bastionhosts', 'natgateways', 'virtualhubs',
  'virtualwans', 'expressroutecircuits', 'networkwatchers', 'networkwatchers/flowlogs'].map((t) => `microsoft.network/${t}`);

const QUERY = `resources | where type in~ (${TYPES.map((t) => `'${t}'`).join(', ')})`
  + ' | project id, name, type, location, resourceGroup, subscriptionId, sku, zones, properties | order by id asc';
const PARALLEL = 4;

// Azure leaves secrets out of what a Reader gets. Should one be there anyway, it is not kept.
const SECRET = /^(sharedKey|authorizationKey|password|clientSecret|secret|radiusServerSecret|privateKey|data|publicCertData)$/i;
const NOISE = new Set(['etag', 'resourceGuid', 'provisioningState']); // these change without a change
function scrub(v) {
  if (Array.isArray(v)) return v.map(scrub);
  if (!v || typeof v !== 'object') return v;
  return Object.fromEntries(Object.entries(v).filter(([k]) => !NOISE.has(k) && !SECRET.test(k)).map(([k, x]) => [k, scrub(x)]));
}

async function each(items, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: PARALLEL }, async () => { while (queue.length) await fn(queue.shift()); }));
}

// `only`: the subscription IDs to read; empty means all that the identity can see.
async function collect(conn, only = [], fetchImpl) {
  const az = client(conn, fetchImpl);
  const visible = await az.subscriptions();
  const wanted = new Set(only.map((s) => s.toLowerCase()));
  const subscriptions = wanted.size ? visible.filter((s) => wanted.has(s.id.toLowerCase())) : visible;
  if (!subscriptions.length) {
    throw new Error(wanted.size ? 'None of the chosen subscriptions is visible: check the Reader role'
      : 'No subscription is visible: it needs the Reader role on a subscription or management group');
  }
  const warnings = [];
  if (wanted.size > subscriptions.length) warnings.push(`${wanted.size - subscriptions.length} chosen subscriptions are not visible (check the Reader role)`);

  const resources = scrub(await az.graph(QUERY, subscriptions.map((s) => s.id)));
  const ofType = (t) => resources.filter((r) => r.type.toLowerCase() === `microsoft.network/${t}`);

  // The rules are not part of the policy itself. Without all of them, answers would be wrong, so
  // a policy that can't be read fails the snapshot.
  const ruleCollectionGroups = [];
  await each(ofType('firewallpolicies'), async (p) => {
    const groups = await az.list(`${p.id}/ruleCollectionGroups`, '2024-05-01').catch((err) => {
      throw new Error(`The rules of firewall policy ${p.name} could not be read: ${err.message}`);
    });
    for (const g of groups) ruleCollectionGroups.push(scrub({ id: g.id, name: g.name, policyId: p.id, properties: g.properties }));
  });
  ruleCollectionGroups.sort((a, b) => a.id.localeCompare(b.id));

  // Whether each firewall sends its logs somewhere; null when that could not be read.
  const diagnostics = {};
  await each(ofType('azurefirewalls'), async (f) => {
    try {
      const list = await az.list(`${f.id}/providers/Microsoft.Insights/diagnosticSettings`, '2021-05-01-preview');
      diagnostics[f.id.toLowerCase()] = list.some((d) => (d.properties?.logs || []).some((l) => l.enabled));
    } catch (err) {
      diagnostics[f.id.toLowerCase()] = null;
      warnings.push(`Diagnostic settings of ${f.name} could not be read: ${err.message}`);
    }
  });

  return {
    format: 1, takenAt: new Date().toISOString(), cloud: conn.cloud || 'public',
    tenantId: conn.tenantId || subscriptions[0].tenantId, subscriptions: subscriptions.map(({ id, name }) => ({ id, name })),
    resources, ruleCollectionGroups, diagnostics, warnings,
  };
}

module.exports = { collect, QUERY };

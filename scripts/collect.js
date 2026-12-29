// Takes a snapshot without an app registration, e.g. in Azure Cloud Shell, with your own login:
//   AZURE_TOKEN=$(az account get-access-token --query accessToken -o tsv) node scripts/collect.js snapshot.json.gz
// Then import the file under Tenants. It only reads. AZURE_CLOUD: public (default), usgov or china.
// Subscription IDs after the file name limit it to those.
const fs = require('node:fs');
const zlib = require('node:zlib');
const { collect } = require('../lib/collect');

const [file, ...subscriptions] = process.argv.slice(2);
const token = process.env.AZURE_TOKEN;
if (!file || !token) {
  console.error('Usage: AZURE_TOKEN=$(az account get-access-token --query accessToken -o tsv) node scripts/collect.js snapshot.json.gz [subscription ID…]');
  process.exit(1);
}
collect({ cloud: process.env.AZURE_CLOUD || 'public', token }, subscriptions).then((s) => {
  fs.writeFileSync(file, zlib.gzipSync(JSON.stringify(s)), { mode: 0o600 });
  for (const w of s.warnings) console.warn(`Warning: ${w}`);
  console.log(`${s.resources.length} resources of ${s.subscriptions.length} subscriptions in ${file}`);
}).catch((err) => { console.error(err.message); process.exit(1); });

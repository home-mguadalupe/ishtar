// Azure tenants to read. data/connections.json, with the client secrets encrypted (see secrets.js).
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const secrets = require('./secrets');
const { CLOUDS } = require('./azure');

const FILE = path.join(__dirname, '..', 'data', 'connections.json');
const GUID = /^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

function read() {
  try {
    return JSON.parse(fs.readFileSync(FILE, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw new Error(`Cannot read ${FILE}: ${err.message}`);
  }
}
function save(list) {
  fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(list, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(`${FILE}.tmp`, FILE);
}

const publicView = ({ secret, ...c }) => c;
const guid = (v, label) => {
  const s = String(v ?? '').trim().toLowerCase();
  if (!GUID.test(s)) throw new Error(`${label} must look like 00000000-0000-0000-0000-000000000000`);
  return s;
};
const cleanName = (v) => {
  const s = String(v ?? '').trim();
  if (!s || s.length > 80 || /\p{C}/u.test(s)) throw new Error('Enter a name of 1 to 80 characters');
  return s;
};

function subscriptionIds(v) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new Error('subscriptions must be a list of IDs');
  return [...new Set(v.map((s) => guid(s, 'A subscription ID')))];
}

// b: { name, cloud, tenantId, clientId, clientSecret, subscriptions }
function validate(b) {
  const cloud = String(b.cloud || 'public');
  if (!Object.hasOwn(CLOUDS, cloud)) throw new Error('Unknown Azure cloud');
  const clientSecret = String(b.clientSecret ?? '').trim();
  if (!clientSecret) throw new Error('The client secret is required');
  return {
    name: cleanName(b.name), cloud, tenantId: guid(b.tenantId, 'The tenant ID'), clientId: guid(b.clientId, 'The client ID'),
    clientSecret, subscriptions: subscriptionIds(b.subscriptions),
  };
}

function add(b) {
  const { clientSecret, ...c } = validate(b);
  const id = crypto.randomUUID();
  const rec = { id, kind: 'azure', ...c, secret: secrets.encrypt(clientSecret, id), createdAt: new Date().toISOString() };
  save([...read(), rec]);
  return publicView(rec);
}

// A tenant whose snapshots are imported from files, so there is nothing to log in with.
function addImported(name, { cloud, tenantId }) {
  const list = read();
  const same = list.find((c) => c.kind === 'import' && c.name === name);
  if (same) {
    if (same.tenantId !== tenantId) throw new Error(`"${name}" holds snapshots of another tenant: use another name`);
    return publicView(same);
  }
  const rec = { id: crypto.randomUUID(), kind: 'import', name: cleanName(name), cloud, tenantId, subscriptions: [], createdAt: new Date().toISOString() };
  save([...list, rec]);
  return publicView(rec);
}

// A tenant read as the person who signed in. The refresh token takes the place of the client secret.
function addSignedIn({ name, cloud, tenantId, clientId, account, refreshToken }) {
  const id = crypto.randomUUID();
  const rec = { id, kind: 'signin', name: cleanName(name), cloud, tenantId, clientId, account, subscriptions: [], secret: secrets.encrypt(refreshToken, id), createdAt: new Date().toISOString() };
  save([...read(), rec]);
  return publicView(rec);
}
function signedInAgain(id, { tenantId, clientId, account, refreshToken }) {
  const list = read();
  const c = list.find((x) => x.id === id && x.kind === 'signin');
  if (!c) throw new Error('There is no such tenant');
  if (c.tenantId !== tenantId) throw new Error('This account belongs to another tenant');
  Object.assign(c, { clientId, account, secret: secrets.encrypt(refreshToken, id) });
  save(list);
  return publicView(c);
}
function keepRefreshToken(id, refreshToken) {
  const list = read();
  const c = list.find((x) => x.id === id);
  if (!c) return; // deleted meanwhile
  c.secret = secrets.encrypt(refreshToken, id);
  save(list);
}

function update(id, b) {
  const list = read();
  const c = list.find((x) => x.id === id);
  if (!c) return null;
  if (b.name !== undefined) c.name = cleanName(b.name);
  if (b.subscriptions !== undefined) c.subscriptions = subscriptionIds(b.subscriptions);
  if (c.kind === 'azure' && b.clientSecret) c.secret = secrets.encrypt(String(b.clientSecret).trim(), id);
  save(list);
  return publicView(c);
}

module.exports = {
  validate, guid, add, addImported, addSignedIn, signedInAgain, update,
  list: () => read().map(publicView),
  get: (id) => { const c = read().find((x) => x.id === id); return c ? publicView(c) : null; },
  // With the client secret: only for talking to Azure.
  withSecret: (id) => {
    const c = read().find((x) => x.id === id);
    if (!c?.secret) return null;
    const secret = secrets.decrypt(c.secret, id);
    return { ...publicView(c), ...(c.kind === 'signin' ? { refreshToken: secret, onRefreshToken: (t) => keepRefreshToken(id, t) } : { clientSecret: secret }) };
  },
  remove: (id) => { const list = read(); save(list.filter((c) => c.id !== id)); return list.some((c) => c.id === id); },
};

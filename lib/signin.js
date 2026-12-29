// Sign in with Microsoft by device code: Microsoft gives a code, a person approves it in their own
// browser, and Ishtar gets a refresh token to read Azure as that person.
const crypto = require('node:crypto');
const { client, CLOUDS, SCOPE } = require('./azure');
const connections = require('./connections');

// The public client of the Azure CLI, which every tenant knows. It has no secret.
const AZURE_CLI = '04b07795-8ddb-461a-bbee-02f9e1bf7b46';
const KEEP_MS = 10 * 60 * 1000; // how long the outcome can be asked for
const MAX_WAITING = 10;

const running = new Map(); // id -> { state: pending | done | error, error }

function tenantOf(v) {
  const s = String(v ?? '').trim().toLowerCase();
  if (!s) return 'organizations';
  if (!/^[a-z0-9][a-z0-9.-]{0,252}$/.test(s)) throw new Error('Invalid tenant: use its ID or a domain, e.g. contoso.com');
  return s;
}

// What a token says. It came from Microsoft itself over TLS, so its signature is not checked.
function claims(jwt) {
  try { return JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url').toString('utf8')) || {}; } catch { return {}; }
}

// b: { name, cloud, tenantId, clientId } or { connection }. `done(connection, again)` when it is saved.
async function start(b, done, fetchImpl) {
  if ([...running.values()].filter((s) => s.state === 'pending').length >= MAX_WAITING) throw new Error('Too many sign-ins are waiting: try again later');
  const old = b.connection ? connections.get(String(b.connection)) : null;
  if (b.connection && old?.kind !== 'signin') throw new Error('There is no such tenant');
  const cloud = old ? old.cloud : String(b.cloud || 'public');
  if (!Object.hasOwn(CLOUDS, cloud)) throw new Error('Unknown Azure cloud');
  const name = String(b.name ?? '').trim();
  if (!old && (!name || name.length > 80 || /\p{C}/u.test(name))) throw new Error('Enter a name of 1 to 80 characters');
  const conn = { cloud, tenantId: old ? old.tenantId : tenantOf(b.tenantId), clientId: old ? old.clientId : b.clientId ? connections.guid(b.clientId, 'The client ID') : AZURE_CLI };
  const { login } = client(conn, fetchImpl);

  const d = await login('devicecode', { scope: SCOPE(CLOUDS[cloud]) });
  if (!/^https:\/\//.test(d.verification_uri || '')) throw new Error('Microsoft sent an unexpected answer');
  const id = crypto.randomUUID();
  const s = { state: 'pending' };
  running.set(id, s);

  (async () => {
    const until = Date.now() + Number(d.expires_in) * 1000;
    let wait = Number(d.interval) || 5;
    for (;;) {
      await new Promise((r) => setTimeout(r, wait * 1000).unref());
      if (!running.has(id)) return; // cancelled
      if (Date.now() > until) throw new Error('The code has expired: start again');
      let r;
      try {
        r = await login('token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: d.device_code });
      } catch (err) {
        if (err.code === 'slow_down') wait += 5;
        if (err.code === 'authorization_pending' || err.code === 'slow_down') continue;
        throw err;
      }
      if (!running.has(id)) return; // cancelled while Microsoft answered: nothing is kept
      const who = { ...claims(r.access_token), ...claims(r.id_token) };
      if (!r.refresh_token || !who.tid) throw new Error('Microsoft sent no lasting sign-in for this account');
      const got = { tenantId: connections.guid(who.tid, 'The tenant ID'), clientId: conn.clientId, account: String(who.preferred_username || who.upn || who.name || '').slice(0, 200), refreshToken: r.refresh_token };
      const c = old ? connections.signedInAgain(old.id, got) : connections.addSignedIn({ name, cloud, ...got });
      s.state = 'done';
      done(c, !!old);
      return;
    }
  })().catch((err) => { Object.assign(s, { state: 'error', error: err.message }); })
    .finally(() => setTimeout(() => running.delete(id), KEEP_MS).unref());

  return { id, code: d.user_code, url: d.verification_uri };
}

function status(id) {
  const s = running.get(id);
  if (!s) throw Object.assign(new Error('This sign-in is over: start again'), { status: 404 });
  return s;
}

module.exports = { start, status, cancel: (id) => running.delete(id) };

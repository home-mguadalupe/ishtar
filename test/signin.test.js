// Sign in with Microsoft, against a made-up Microsoft. Runs on a copy: it writes data/connections.json.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishtar-signin-'));
fs.cpSync(path.join(__dirname, '..', 'lib'), path.join(dir, 'lib'), { recursive: true });
fs.mkdirSync(path.join(dir, 'data'));
for (const k of ['ISHTAR_MASTER_KEY', 'ISHTAR_MASTER_KEY_FILE']) delete process.env[k];
const signin = require(path.join(dir, 'lib/signin'));
const connections = require(path.join(dir, 'lib/connections'));
const { client } = require(path.join(dir, 'lib/azure'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const TID = '99999999-9999-4999-8999-999999999999';
const jwt = (o) => `x.${Buffer.from(JSON.stringify(o)).toString('base64url')}.x`;
const answer = (status, body) => new Response(JSON.stringify(body), { status });
function microsoft({ tokens, tid = TID }) {
  const log = [];
  let n = 0;
  const f = async (url, o) => {
    const u = new URL(url), b = Object.fromEntries(o.body || []);
    log.push({ path: u.pathname, ...b });
    if (u.pathname.endsWith('/devicecode')) return answer(200, { device_code: 'DEV', user_code: 'ABCD1234', verification_uri: 'https://microsoft.com/devicelogin', expires_in: 900, interval: 0.02 });
    if (u.pathname.endsWith('/token')) {
      if (b.grant_type === 'refresh_token') return b.refresh_token === 'DEAD' ? answer(400, { error: 'invalid_grant', error_description: 'AADSTS700082: expired' }) : answer(200, { access_token: 'A', refresh_token: `${b.refresh_token}+`, expires_in: 3600 });
      const e = tokens[n++];
      return e ? answer(400, { error: e, error_description: e }) : answer(200, { access_token: 'A', refresh_token: 'R1', expires_in: 3600, id_token: jwt({ tid, preferred_username: 'ana@contoso.com' }) });
    }
    return answer(200, { value: [{ subscriptionId: 's', displayName: 'S' }] });
  };
  return { f, log };
}
const ended = async (id) => { for (let i = 0; i < 200; i++) { const s = signin.status(id); if (s.state !== 'pending') return s; await new Promise((r) => setTimeout(r, 10)); } throw new Error('still pending'); };

let id;
test('waits for the approval, and keeps the sign-in encrypted', async () => {
  const ms = microsoft({ tokens: ['authorization_pending', 'authorization_pending'] });
  let saved;
  const s = await signin.start({ name: 'Contoso' }, (c) => { saved = c; }, ms.f);
  assert.deepEqual([s.code, s.url], ['ABCD1234', 'https://microsoft.com/devicelogin']);
  assert.equal((await ended(s.id)).state, 'done');
  assert.deepEqual([saved.kind, saved.tenantId, saved.account, saved.secret], ['signin', TID, 'ana@contoso.com', undefined]);
  assert.equal(ms.log[0].path, '/organizations/oauth2/v2.0/devicecode');
  assert.ok(!fs.readFileSync(path.join(dir, 'data/connections.json'), 'utf8').includes('R1'));
  id = saved.id;
});

test('one refresh for calls at the same time; the newer refresh token is kept', async () => {
  const ms = microsoft({ tokens: [] });
  const az = client(connections.withSecret(id), ms.f);
  await Promise.all([az.subscriptions(), az.subscriptions(), az.subscriptions()]);
  assert.equal(ms.log.filter((l) => l.grant_type).length, 1);
  assert.equal(ms.log[0].path, `/${TID}/oauth2/v2.0/token`);
  assert.equal(connections.withSecret(id).refreshToken, 'R1+');
});

test('signing in again keeps the tenant, and refuses another one', async () => {
  const again = async (tid) => ended((await signin.start({ connection: id }, () => {}, microsoft({ tokens: [], tid }).f)).id);
  assert.match((await again('88888888-8888-4888-8888-888888888888')).error, /another tenant/);
  assert.equal((await again(TID)).state, 'done');
  assert.equal(connections.list().length, 1);
});

test('declined, blocked, cancelled and ended sign-ins', async () => {
  const s = await signin.start({ name: 'X' }, assert.fail, microsoft({ tokens: ['authorization_declined'] }).f);
  assert.match((await ended(s.id)).error, /declined/);
  const c = await signin.start({ name: 'Y' }, assert.fail, microsoft({ tokens: ['authorization_pending'] }).f);
  signin.cancel(c.id);
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(connections.list().length, 1);
  await assert.rejects(client({ tenantId: TID, clientId: 'c', refreshToken: 'DEAD' }, microsoft({ tokens: [] }).f).subscriptions(), /sign in again under Tenants \(AADSTS700082\)/);
  await assert.rejects(signin.start({ name: 'Z', tenantId: '../x' }, assert.fail));
  await assert.rejects(signin.start({ name: '' }, assert.fail));
});

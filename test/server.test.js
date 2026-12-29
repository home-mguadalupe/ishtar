// The HTTP server on a copy in a temporary folder: login, roles, import and what the API answers.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawn } = require('node:child_process');
const { demo } = require('../scripts/demo');

const ROOT = path.join(__dirname, '..');
const PORT = 5616, BASE = `http://127.0.0.1:${PORT}`, PASSWORD = 'correct horse battery';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishtar-test-'));
let server, admin, viewer, id;

async function http(method, p, body, { cookie, ...headers } = {}) {
  const res = await fetch(BASE + p, { method, redirect: 'manual', body: body && (Buffer.isBuffer(body) ? body : JSON.stringify(body)), headers: { ...(cookie && { Cookie: cookie }), ...headers } });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, headers: res.headers, cookie: res.headers.get('set-cookie')?.split(';')[0] };
}
const pack = (s) => zlib.gzipSync(JSON.stringify(s));

before(async () => {
  for (const f of ['server.js', 'lib', 'public', 'package.json']) fs.cpSync(path.join(ROOT, f), path.join(dir, f), { recursive: true });
  const env = { ...process.env, PORT, BIND: '127.0.0.1', AUTO_SNAPSHOT_HOURS: '0' };
  for (const k of ['ISHTAR_MASTER_KEY', 'ISHTAR_MASTER_KEY_FILE', 'CADDY_ADMIN_SOCKET']) delete env[k];
  server = spawn(process.execPath, ['server.js'], { cwd: dir, env, stdio: 'ignore' });
  for (let i = 0; i < 100 && !(await fetch(`${BASE}/api/login/info`).then(() => true, () => false)); i++) await new Promise((r) => setTimeout(r, 50));
});
after(() => { server.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });

test('first start: only the setup is open', async () => {
  assert.equal((await http('GET', '/api/connections')).status, 401);
  const { cookie } = await http('POST', '/api/login', { user: 'admin', password: 'admin' });
  assert.equal((await http('GET', '/api/connections', null, { cookie })).status, 403);
  admin = (await http('POST', '/api/setup', { user: 'boss', password: PASSWORD }, { cookie })).cookie;
  assert.equal((await http('POST', '/api/login', { user: 'admin', password: 'admin' })).status, 401);
  assert.equal((await http('POST', '/api/users', { user: 'reader', role: 'viewer', password: PASSWORD }, { cookie: admin })).status, 201);
  viewer = (await http('POST', '/api/login', { user: 'reader', password: PASSWORD })).cookie;
});

test('import: two snapshots, and wrong files', async () => {
  const send = (s, name = 'Demo') => http('POST', `/api/import?name=${name}`, s, { cookie: admin });
  assert.equal((await send(Buffer.from('nope'))).status, 400);
  assert.equal((await send(pack({ format: 1, resources: 'x' }))).status, 400);
  assert.equal((await http('GET', '/api/connections', null, { cookie: admin })).json.tenants.length, 0);
  const r = await send(pack(demo({ takenAt: '2026-01-01T00:00:00Z' })));
  assert.equal(r.status, 201);
  id = r.json.id;
  assert.equal((await send(pack(demo({ takenAt: '2026-01-02T00:00:00Z' })))).json.unchanged, true);
  assert.equal((await send(pack(demo({ takenAt: '2025-01-02T00:00:00Z' })))).status, 400);
  assert.equal((await send(pack(demo({ later: true, takenAt: '2026-01-03T00:00:00Z' })))).json.unchanged, false);
  assert.equal((await send(pack({ ...demo(), tenantId: 'other' }))).status, 400);
});

test('a viewer reads everything and changes nothing', async () => {
  const as = { cookie: viewer };
  for (const w of ['overview', 'sections', 'inventory?section=fwrules', 'inventory?section=nics', 'map', 'ip?q=10.10.1.10', 'security', 'compliance', 'changes']) {
    const r = await http('GET', `/api/t/${id}/${w}`, null, as);
    assert.equal(r.status, 200, w);
  }
  assert.equal((await http('POST', '/api/traffic', { tenant: id, connections: [{ source: '10.10.1.10', destination: '10.10.2.10', protocol: 'tcp', port: '1433' }] }, as)).json.results[0].verdict, 'allow');
  for (const [m, p] of [['POST', '/api/connections'], ['POST', '/api/import?name=x'], ['POST', `/api/connections/${id}/snapshot`], ['PATCH', `/api/connections/${id}`], ['DELETE', `/api/connections/${id}`], ['GET', '/api/users'], ['POST', '/api/signin'], ['GET', '/api/signin/x'], ['GET', `/api/connections/${id}/subscriptions`]]) {
    assert.equal((await http(m, p, m === 'GET' ? null : {}, as)).status, 403, `${m} ${p}`);
  }
});

test('other sites, other files and bad paths are refused', async () => {
  assert.equal((await http('DELETE', `/api/connections/${id}`, null, { cookie: admin, Origin: 'https://evil.example' })).status, 403);
  assert.equal((await http('GET', `/api/t/${id}/security?file=../../data/users.json`, null, { cookie: admin })).status, 404);
  assert.equal((await http('GET', '/assets/../server.js', null, { cookie: admin })).status, 404);
  assert.equal((await http('GET', `/api/t/${id}/resource?id=nope`, null, { cookie: admin })).status, 404);
});

test('a resource and a subnet can be opened; deleting removes the files', async () => {
  const rows = (await http('GET', `/api/t/${id}/inventory?section=subnets`, null, { cookie: admin })).json.rows;
  const r = await http('GET', `/api/t/${id}/resource?id=${encodeURIComponent(rows[0].id)}`, null, { cookie: admin });
  assert.equal(r.status, 200);
  assert.ok(r.json.resource.name);
  assert.equal((await http('DELETE', `/api/connections/${id}`, null, { cookie: admin })).status, 200);
  assert.ok(!fs.existsSync(path.join(dir, 'snapshots', id)));
});

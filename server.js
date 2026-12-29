// Ishtar: network inventory, security audit and traffic check. Run with `node server.js`.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { pipeline } = require('node:stream');
const { CLOUDS, client } = require('./lib/azure');
const auth = require('./lib/auth');
const compliance = require('./lib/compliance');
const connections = require('./lib/connections');
const details = require('./lib/details');
const inventory = require('./lib/inventory');
const jobs = require('./lib/jobs');
const signin = require('./lib/signin');
const snapshots = require('./lib/snapshots');
const webaddress = require('./lib/webaddress');
const { CHECKS } = require('./lib/audit');
const { lookup } = require('./lib/iplookup');
const traffic = require('./lib/traffic');

const PORT = Number(process.env.PORT) || 5558;
const BIND = process.env.BIND || '0.0.0.0';
const MAX_BODY = 1e6;
const MAX_IMPORT = 200e6;
const MAX_UNPACKED = 1024 ** 3;

// Both hold secrets or the map of the network: owner-only access.
for (const dir of [path.join(__dirname, 'data'), snapshots.DIR]) {
  fs.mkdirSync(dir, { recursive: true });
  fs.chmodSync(dir, 0o700);
}

const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

function send(res, status, data, req) {
  const body = JSON.stringify(data);
  const headers = { 'Content-Type': 'application/json' };
  if (req && body.length > 16384 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    zlib.gzip(body, (err, gz) => {
      if (err) return res.destroy();
      res.writeHead(status, { ...headers, 'Content-Encoding': 'gzip' });
      res.end(gz);
    });
    return;
  }
  res.writeHead(status, headers);
  res.end(body);
}
const fail = (status, message) => Object.assign(new Error(message), { status });

function readBody(req, max) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size <= max) return parts.push(c);
      parts.length = 0; // the rest is read and dropped, so that the answer arrives
      reject(fail(413, 'The request is too large'));
    });
    req.on('error', reject);
    req.on('end', () => resolve(Buffer.concat(parts)));
  });
}
async function readJson(req) {
  const raw = (await readBody(req, MAX_BODY)).toString('utf8');
  let b;
  try { b = raw ? JSON.parse(raw) : {}; } catch { throw fail(400, 'Invalid JSON body'); }
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw fail(400, 'Invalid JSON body');
  return b;
}

async function sendFile(res, full, headers) {
  const st = await fs.promises.stat(full).catch(() => null);
  if (!st?.isFile()) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, { ...headers, 'Content-Length': st.size });
  pipeline(fs.createReadStream(full), res, () => {});
}
const sendPage = (res, file) => sendFile(res, path.join(__dirname, 'public', file), { 'Content-Type': 'text/html; charset=utf-8' });

// The only static files; served without a login, because the login page uses some of them.
const ASSETS = {
  '/assets/archivo.woff2': ['font/woff2', 'public, max-age=31536000, immutable'],
  '/assets/star.svg': ['image/svg+xml', 'public, max-age=3600'],
  '/assets/auth.css': ['text/css; charset=utf-8', 'no-cache'],
  '/assets/app.css': ['text/css; charset=utf-8', 'no-cache'],
  '/assets/app.js': ['text/javascript; charset=utf-8', 'no-cache'],
};

function tenant(c) {
  const list = snapshots.index(c.id);
  const newest = list.at(-1);
  return { ...c, portal: CLOUDS[c.cloud]?.portal, snapshots: list.length, newest: newest && { file: newest.file, takenAt: newest.takenAt, checkedAt: newest.checkedAt, resources: newest.resources, subscriptions: newest.subscriptions, warnings: newest.warnings }, ...jobs.status(c.id) };
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname, m = req.method, q = url.searchParams;
  let match;

  if (m === 'GET' && Object.hasOwn(ASSETS, p)) {
    const [type, cache] = ASSETS[p];
    return sendFile(res, path.join(__dirname, 'public', p), { 'Content-Type': type, 'Cache-Control': cache });
  }
  if (m !== 'GET' && m !== 'HEAD' && !auth.sameOrigin(req)) return send(res, 403, { error: 'Cross-site request refused' });

  // ---------- login ----------
  const authResult = (r, ok = { ok: true }) => {
    if (r.cookie) res.setHeader('Set-Cookie', r.cookie);
    if (r.retryAfter) res.setHeader('Retry-After', r.retryAfter);
    return r.error ? send(res, r.status, { error: r.error }) : send(res, 200, ok);
  };
  const redirect = (to) => { res.writeHead(302, { Location: to }); res.end(); };

  if (m === 'POST' && p === '/api/login') {
    const b = await readJson(req);
    return authResult(await auth.login(req, b.user, b.password));
  }
  if (m === 'POST' && p === '/api/logout') {
    res.setHeader('Set-Cookie', auth.logout(req));
    return send(res, 200, { ok: true });
  }
  if (m === 'GET' && p === '/api/login/info') return send(res, 200, { firstStart: auth.setupPending() });

  const user = auth.user(req);
  if (user?.role === 'setup') { // the temporary login can only create the first admin
    if (m === 'GET' && p === '/setup') return sendPage(res, 'setup.html');
    if (m === 'POST' && p === '/api/setup') {
      const b = await readJson(req);
      const name = webaddress.normName(b.name);
      const r = await auth.setup(req, user, b.user, b.password);
      if (r.cookie && webaddress.managed) {
        await webaddress.save({ ...webaddress.fromHost(req), ...(name && { name }) }).catch((err) => console.error(`Web address: ${err.message}`));
      }
      return authResult(r);
    }
    if (m === 'GET' && p === '/api/webaddress') return send(res, 200, await webaddress.status(req));
    if (p.startsWith('/api/')) return send(res, 403, { error: 'Create your own admin account first: open /setup' });
    return redirect('/setup');
  }
  if (m === 'GET' && (p === '/login' || p === '/setup')) {
    if (user) return redirect('/');
    return p === '/setup' ? redirect('/login') : sendPage(res, 'login.html');
  }
  if (!user) {
    if (p.startsWith('/api/')) return send(res, 401, { error: 'Not logged in' });
    return redirect(p === '/' ? '/login' : `/login?next=${encodeURIComponent(p + url.search)}`);
  }
  if (!auth.allowed(user, m, p)) return send(res, 403, { error: 'Read-only account: ask an admin' });

  // ---------- accounts ----------
  if (m === 'GET' && p === '/') return sendPage(res, 'index.html');
  if (m === 'GET' && p === '/api/me') return send(res, 200, { ...user, minPassword: auth.MIN_PASSWORD, https: webaddress.managed });
  if (m === 'POST' && p === '/api/me/password') {
    const b = await readJson(req);
    return authResult(await auth.changeOwnPassword(req, user, b.current, b.password));
  }
  if (m === 'GET' && p === '/api/users') return send(res, 200, await auth.listUsers());
  if (m === 'POST' && p === '/api/users') {
    const b = await readJson(req);
    return send(res, 201, await auth.addUser(b.user, b.role, b.password));
  }
  match = p.match(/^\/api\/users\/([^/]+)$/);
  if ((m === 'PATCH' || m === 'DELETE') && match) {
    const name = decodeURIComponent(match[1]);
    const r = m === 'PATCH' ? await auth.updateUser(user, name, await readJson(req)) : await auth.removeUser(user, name);
    return authResult(r, r.user || { ok: true });
  }

  // ---------- web address ----------
  if (m === 'GET' && p === '/api/webaddress') return send(res, 200, await webaddress.status(req));
  if (m === 'PUT' && p === '/api/webaddress') return send(res, 200, await webaddress.save(await readJson(req)));
  if (m === 'GET' && p === '/api/webaddress/ca') {
    res.writeHead(200, { 'Content-Type': 'application/x-x509-ca-cert', 'Content-Disposition': 'attachment; filename="ishtar-ca.crt"' });
    return res.end(await webaddress.caCert());
  }

  // ---------- tenants ----------
  if (m === 'GET' && p === '/api/connections') return send(res, 200, { hours: jobs.HOURS, tenants: connections.list().map(tenant) });

  // Logs in with what was typed and lists the subscriptions, without saving anything.
  if (m === 'POST' && p === '/api/connections/test') return send(res, 200, { subscriptions: await client(connections.validate({ name: 'test', ...await readJson(req) })).subscriptions() });

  if (m === 'POST' && p === '/api/connections') {
    const b = await readJson(req);
    await client(connections.validate(b)).subscriptions(); // a login that fails is not saved
    const c = connections.add(b);
    console.log(`${user.name} added the tenant ${JSON.stringify(c.name)}`);
    jobs.take(c.id).catch((err) => console.error(`First snapshot of ${JSON.stringify(c.name)} failed: ${err.message}`));
    return send(res, 201, c);
  }

  // Sign in with Microsoft: gives a code to approve in the browser. Body: { name, cloud, tenantId, clientId },
  // or { connection } to sign in again.
  if (m === 'POST' && p === '/api/signin') {
    const r = await signin.start(await readJson(req), (c, again) => {
      console.log(`${user.name} signed in to ${JSON.stringify(c.name)}${again ? ' again' : ''} as ${JSON.stringify(c.account)}`);
      jobs.take(c.id).catch((err) => console.error(`Snapshot of ${JSON.stringify(c.name)} failed: ${err.message}`));
    });
    return send(res, 201, r);
  }
  match = p.match(/^\/api\/signin\/([0-9a-f-]{36})$/);
  if (match && m === 'GET') return send(res, 200, signin.status(match[1]));
  if (match && m === 'DELETE') { signin.cancel(match[1]); return send(res, 200, { ok: true }); }

  // The body is a snapshot file, made by scripts/collect.js.
  if (m === 'POST' && p === '/api/import') {
    const name = String(q.get('name') || '').trim();
    let body = await readBody(req, MAX_IMPORT), snap;
    try {
      if (body[0] === 0x1f && body[1] === 0x8b) body = await new Promise((ok, no) => zlib.gunzip(body, { maxOutputLength: MAX_UNPACKED }, (e, b) => (e ? no(e) : ok(b))));
      snap = JSON.parse(body.toString('utf8'));
    } catch { throw fail(400, 'This is not a snapshot file'); }
    if (snap?.format !== 1 || !Object.hasOwn(CLOUDS, snap.cloud || 'public')) throw fail(400, 'This is not an Ishtar snapshot');
    const isNew = !connections.list().some((c) => c.kind === 'import' && c.name === name);
    const c = connections.addImported(name, { cloud: snap.cloud || 'public', tenantId: String(snap.tenantId || '') });
    try {
      return send(res, 201, { id: c.id, ...await snapshots.save(c.id, snap) });
    } catch (err) {
      if (isNew) connections.remove(c.id);
      throw err;
    }
  }

  match = p.match(/^\/api\/connections\/([0-9a-f-]{36})(?:\/(snapshot|subscriptions|snapshots))?$/);
  if (match) {
    const [, id, what] = match;
    const c = connections.get(id);
    if (!c) return send(res, 404, { error: 'There is no such tenant' });
    if (m === 'POST' && what === 'snapshot') return send(res, 200, await jobs.take(id));
    if (m === 'GET' && what === 'snapshots') return send(res, 200, snapshots.index(id).reverse());
    if (m === 'GET' && what === 'subscriptions') {
      if (user.role !== 'admin') return send(res, 403, { error: 'Read-only account: ask an admin' });
      if (c.kind === 'import') throw fail(400, 'This tenant is only imported from files');
      return send(res, 200, await client(connections.withSecret(id)).subscriptions());
    }
    if (m === 'PATCH' && !what) {
      const b = await readJson(req);
      if (b.clientSecret && c.kind === 'azure') await client({ ...connections.withSecret(id), clientSecret: String(b.clientSecret).trim() }).subscriptions();
      return send(res, 200, connections.update(id, b));
    }
    if (m === 'DELETE' && !what) {
      if (jobs.status(id).running) throw fail(409, 'A snapshot is being taken: try again when it is done');
      connections.remove(id);
      snapshots.remove(id);
      console.log(`${user.name} deleted the tenant ${JSON.stringify(c.name)} and its snapshots`);
      return send(res, 200, { ok: true });
    }
  }

  // ---------- what the snapshots say ----------
  match = p.match(/^\/api\/t\/([0-9a-f-]{36})\/([a-z]+)$/);
  if (match) {
    const [, id, what] = match;
    if (!connections.get(id)) return send(res, 404, { error: 'There is no such tenant' });
    if (m === 'GET' && what === 'changes') return send(res, 200, await snapshots.changes(id), req);
    const file = q.get('file') || undefined;
    const { model, findings, meta } = await snapshots.load(id, file);
    const about = { file: meta.file, takenAt: meta.takenAt, checkedAt: meta.checkedAt };
    if (m === 'GET') switch (what) {
      case 'overview': {
        const list = snapshots.index(id);
        const recent = list.length > 1 ? (await snapshots.changes(id, 1))[0] : null;
        const bySub = model.subscriptions.map((s) => {
          const mine = (x) => x.filter((r) => r.subId === s.id.toLowerCase()).length;
          const f = findings.filter((x) => x.id.toLowerCase().startsWith(`/subscriptions/${s.id.toLowerCase()}`));
          const n = (sev) => f.filter((x) => x.severity === sev).length;
          return { ...s, vnets: mine(model.vnets), subnets: model.subnets.filter((x) => x.vnet.subId === s.id.toLowerCase()).length, firewalls: mine(model.firewalls), nsgs: mine(model.nsgs), nics: mine(model.nics), publicIps: mine(model.publicIps), critical: n('critical'), high: n('high'), medium: n('medium') };
        });
        const firewalls = model.firewalls.map((f) => ({ id: f.id, name: f.name, tier: f.tier, sub: f.sub, location: f.location, policy: f.policy?.name || (f.classic ? 'Classic rules' : ''), privateIp: f.privateIp, publicIps: f.publicIps, rules: f.rules.length, vnet: f.subnet?.vnet.name || '',
          spokes: f.subnet ? f.subnet.vnet.peerings.filter((x) => x.state === 'Connected').length : 0 }));
        return send(res, 200, { ...about, warnings: meta.warnings, subscriptions: bySub, firewalls, findings: findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 8).map((f) => ({ ...f, title: CHECKS[f.check].title })),
          compliance: compliance.assess(findings).map(({ controls, ...c }) => c), recent: recent && { ...recent, total: recent.changes.length, changes: recent.changes.slice(0, 6) } });
      }
      case 'sections': return send(res, 200, { ...about, subscriptions: model.subscriptions, sections: inventory.sections(model) });
      case 'inventory': return send(res, 200, inventory.section(model, String(q.get('section'))), req);
      case 'resource': {
        const x = String(q.get('id') || '').toLowerCase();
        // A subnet is a part of its VNet.
        const r = model.byId.get(x)?.raw || model.byId.get(x.split('/subnets/')[0])?.raw.properties?.subnets?.find((s) => String(s.id).toLowerCase() === x);
        if (!r) return send(res, 404, { error: 'It is not in this snapshot' });
        return send(res, 200, { resource: r, details: details.describe(model, x), findings: findings.filter((f) => f.id === x).map((f) => ({ ...f, title: CHECKS[f.check].title })) });
      }
      case 'map': return send(res, 200, { ...about, subscriptions: model.subscriptions, vnets: details.map(model) }, req);
      case 'ip': return send(res, 200, { ...about, ...lookup(model, q.get('q')) }, req);
      case 'security': return send(res, 200, { ...about, checks: CHECKS, findings }, req);
      case 'compliance': return send(res, 200, { ...about, checks: CHECKS, frameworks: compliance.assess(findings) });
      case 'download': return sendFile(res, snapshots.pathOf(id, meta.file), { 'Content-Type': 'application/gzip', 'Content-Disposition': `attachment; filename="ishtar-${meta.file}"` });
    }
  }
  if (m === 'POST' && p === '/api/traffic') {
    const b = await readJson(req);
    if (!connections.get(String(b.tenant))) return send(res, 404, { error: 'There is no such tenant' });
    const { model, meta } = await snapshots.load(String(b.tenant));
    return send(res, 200, { takenAt: meta.takenAt, checkedAt: meta.checkedAt, ...traffic.check(model, b.connections) });
  }

  send(res, 404, { error: 'Not found' });
}

const server = http.createServer((req, res) => {
  for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
  handle(req, res).catch((err) => {
    if (res.headersSent) return res.destroy();
    if (!err.status && !auth.user(req)) { // the reason is for the log, not for who is not logged in
      console.error(`${req.method} ${req.url.split('?')[0]} failed: ${err.message}`);
      return send(res, 500, { error: 'Something went wrong: an admin can find the reason in the server log' });
    }
    if (err instanceof TypeError || err instanceof ReferenceError) console.error(err);
    send(res, err.status || 400, { error: err.message });
  });
});
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => { server.close(() => process.exit(0)); server.closeIdleConnections(); setTimeout(() => process.exit(0), 5000).unref(); });
}

auth.init().then(() => server.listen(PORT, BIND, () => {
  console.log(`Ishtar on http://${BIND}:${PORT} (snapshots ${jobs.HOURS ? `every ${jobs.HOURS} h` : 'only by hand'})`);
  jobs.start();
  webaddress.start();
})).catch((err) => { console.error(err.message); process.exit(1); });

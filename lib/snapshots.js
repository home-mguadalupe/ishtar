// Snapshots on disk: snapshots/<connection>/<time>.json.gz, and index.json with what is in there.
// A snapshot equal to the one before it is not stored again; only its `checkedAt` moves.
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { build } = require('./model');
const { audit } = require('./audit');
const { compare } = require('./diff');

const DIR = path.join(__dirname, '..', 'snapshots');
const KEEP_DAYS = Math.max(1, Number(process.env.SNAPSHOT_KEEP_DAYS) || 365);
const MAX_LOADED = 6;
const MAX_UNPACKED = 1024 ** 3;

const dirOf = (id) => {
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('Invalid connection');
  return path.join(DIR, id);
};
function index(id) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dirOf(id), 'index.json'), 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
}
function saveIndex(id, list) {
  const f = path.join(dirOf(id), 'index.json');
  fs.writeFileSync(`${f}.tmp`, JSON.stringify(list, null, 1), { mode: 0o600 });
  fs.renameSync(`${f}.tmp`, f);
}

function check(s) {
  const list = (v) => Array.isArray(v) && v.every((x) => x && typeof x === 'object');
  const ok = s && s.format === 1 && list(s.resources) && list(s.subscriptions) && list(s.ruleCollectionGroups)
    && !isNaN(new Date(s.takenAt)) && s.resources.every((r) => typeof r.id === 'string' && typeof r.type === 'string' && typeof r.name === 'string')
    && s.ruleCollectionGroups.every((g) => typeof g.id === 'string' && typeof g.policyId === 'string');
  if (!ok) throw new Error('This is not an Ishtar snapshot');
  return s;
}

async function save(id, snapshot) {
  check(snapshot);
  build(snapshot); // one that can't be read must not become the newest
  const { takenAt, warnings, ...content } = snapshot;
  const hash = crypto.createHash('sha256').update(JSON.stringify(content)).digest('hex');
  fs.mkdirSync(dirOf(id), { recursive: true, mode: 0o700 });
  const at = new Date(takenAt).toISOString();
  const packed = await promisify(zlib.gzip)(JSON.stringify(snapshot));
  // From here on nothing waits, so two of them can't mix up the index.
  const list = index(id);
  const last = list.at(-1);
  if (last && at <= last.takenAt) throw new Error('There is already a snapshot that is as new as this one');
  if (last?.hash === hash) {
    last.checkedAt = at;
    last.warnings = warnings || [];
    saveIndex(id, list);
    return { file: last.file, unchanged: true };
  }
  const file = `${at.replace(/[:.]/g, '-')}.json.gz`;
  fs.writeFileSync(path.join(dirOf(id), `${file}.tmp`), packed, { mode: 0o600 });
  fs.renameSync(path.join(dirOf(id), `${file}.tmp`), path.join(dirOf(id), file));
  list.push({ file, takenAt: at, checkedAt: at, hash, size: packed.length, resources: snapshot.resources.length,
    subscriptions: snapshot.subscriptions.length, warnings: warnings || [] });
  // Old ones go, but never the newest two: changes are found by comparing them.
  const limit = Date.now() - KEEP_DAYS * 864e5;
  const old = list.slice(0, -2).filter((s) => new Date(s.checkedAt) < limit);
  saveIndex(id, list.filter((s) => !old.includes(s)));
  for (const s of old) fs.rmSync(path.join(dirOf(id), s.file), { force: true });
  return { file, unchanged: false };
}

const loaded = new Map(); // "<id>/<file>" -> { model, findings }, the last used at the end
async function load(id, file) {
  const list = index(id);
  const meta = file ? list.find((s) => s.file === file) : list.at(-1);
  if (!meta) throw Object.assign(new Error(file ? 'There is no such snapshot' : 'There is no snapshot of this tenant yet'), { status: 404 });
  const key = `${id}/${meta.file}`;
  let entry = loaded.get(key);
  if (!entry) {
    const raw = await promisify(zlib.gunzip)(await fs.promises.readFile(path.join(dirOf(id), meta.file)), { maxOutputLength: MAX_UNPACKED });
    const model = build(check(JSON.parse(raw.toString('utf8'))));
    entry = { model, findings: audit(model) };
  }
  loaded.delete(key);
  loaded.set(key, entry);
  while (loaded.size > MAX_LOADED) loaded.delete(loaded.keys().next().value);
  return { meta, ...entry };
}

// The newest snapshots, each compared with the one before it. What was found is kept.
const changesOf = new Map();
async function changes(id, max = 20) {
  const list = index(id).slice(-(max + 1));
  const out = [];
  for (let i = list.length - 1; i > 0; i--) {
    const key = `${id}/${list[i - 1].file}/${list[i].file}`;
    if (!changesOf.has(key)) {
      const [a, b] = [await load(id, list[i - 1].file), await load(id, list[i].file)];
      changesOf.set(key, compare(a, b));
    }
    out.push({ from: list[i - 1].checkedAt, to: list[i].takenAt, file: list[i].file, changes: changesOf.get(key) });
  }
  return out;
}

function remove(id) {
  fs.rmSync(dirOf(id), { recursive: true, force: true });
  for (const m of [loaded, changesOf]) for (const k of m.keys()) if (k.startsWith(`${id}/`)) m.delete(k);
}

module.exports = { DIR, save, load, index, changes, remove, pathOf: (id, file) => path.join(dirOf(id), file) };

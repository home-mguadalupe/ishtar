// Takes snapshots, when asked and on a schedule.
const connections = require('./connections');
const snapshots = require('./snapshots');
const { collect } = require('./collect');

const h = process.env.AUTO_SNAPSHOT_HOURS;
const HOURS = h === undefined || h === '' ? 6 : Math.max(0, Number(h) || 0);
const TICK_MS = 5 * 60 * 1000;
const RETRY_MS = 30 * 60 * 1000;

const results = {}; // connection id -> { at, ok, error, unchanged }
const running = new Map(); // connection id -> promise; asking again joins the one that runs

function take(id) {
  if (!running.has(id)) {
    const at = new Date();
    running.set(id, (async () => {
      const conn = connections.withSecret(id);
      if (!conn) throw new Error('This tenant is only imported from files');
      const r = await snapshots.save(id, await collect(conn, conn.subscriptions));
      results[id] = { at, ok: true, unchanged: r.unchanged };
      return r;
    })().catch((err) => {
      results[id] = { at, ok: false, error: err.message };
      throw err;
    }).finally(() => running.delete(id)));
  }
  return running.get(id);
}

async function tick() {
  for (const c of connections.list()) {
    if (c.kind === 'import') continue;
    const last = results[c.id];
    if (last && !last.ok && Date.now() - last.at < RETRY_MS) continue;
    const newest = snapshots.index(c.id).at(-1);
    if (newest && Date.now() - new Date(newest.checkedAt) < HOURS * 36e5) continue;
    await take(c.id).catch((err) => console.error(`Automatic snapshot of ${JSON.stringify(c.name)} failed: ${err.message}`));
  }
}

function start() {
  if (!HOURS) return;
  const run = () => tick().catch((err) => console.error(`Automatic run failed: ${err.message}`));
  setTimeout(run, 15 * 1000).unref();
  setInterval(run, TICK_MS).unref();
}

module.exports = { take, start, HOURS, status: (id) => ({ running: running.has(id), last: results[id] || null }) };

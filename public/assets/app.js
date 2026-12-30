// The pages of Ishtar. Everything that comes from the server goes through esc().
const $ = (s, el = document) => el.querySelector(s);
const main = $('#main');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const MAX_ROWS = 1000;
let me, tenants = [], hours = 0, turn = 0, poll;

async function api(method, url, body) {
  const raw = body instanceof Blob;
  let res;
  try {
    res = await fetch(url, { method, ...(body && { body: raw ? body : JSON.stringify(body), headers: { 'Content-Type': raw ? 'application/octet-stream' : 'application/json' } }) });
  } catch { throw new Error('Cannot reach the server'); }
  if (res.status === 401) { location.replace(`/login${location.hash}`); return new Promise(() => {}); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}
const get = (url) => api('GET', url);

// ---------- small pieces ----------
const ago = (t) => {
  const min = Math.round((Date.now() - new Date(t)) / 6e4);
  return min < 1 ? 'just now' : min < 60 ? `${min} min ago` : min < 2880 ? `${Math.round(min / 60)} h ago` : `${Math.round(min / 1440)} days ago`;
};
const when = (t) => new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const time = (t) => `<time datetime="${esc(t)}" title="${esc(when(t))}">${ago(t)}</time>`;
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const sev = (s) => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
const num = (n, cls = '') => `<td class="num ${n ? cls : 'zero'}">${n.toLocaleString()}</td>`;
const head = (title, sub = '', btns = '') => `<div class="page-head"><div><h2>${title}</h2><div class="sub">${sub}</div></div><div class="btns">${btns}</div></div>`;
const table = (label, cols, rows, empty = 'Nothing here') => `<div class="wrap" role="region" tabindex="0" aria-label="${esc(label)}"><table><thead><tr>${cols.map((c) => `<th scope="col"${c.startsWith('#') ? ' class="num"' : ''}>${esc(c.replace(/^#/, ''))}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td class="empty" colspan="${cols.length}">${empty}</td></tr>`}</tbody></table></div>`;
const resource = (id, text) => (id ? `<button type="button" class="linkbtn" data-res="${esc(id)}">${esc(text)}</button>` : esc(text));
// The first ones of a long list (of HTML), and a button for the others.
const folded = (items, max = 6, between = ', ') => (items.length <= max ? items.join(between)
  : `${items.slice(0, max).join(between)}<span hidden>${between}${items.slice(max).join(between)}</span> <button type="button" class="linkbtn more" data-more="+${items.length - max} more" aria-expanded="false">+${items.length - max} more</button>`);
const list = (v) => folded((Array.isArray(v) ? v : [v]).map((x) => esc(x)));
// A cell as the server sends it: text, a number, { t, id, ip, tone } or a list of them (lib/cells.js).
const plain = (c) => (Array.isArray(c) ? c.map(plain).join(', ') : c && typeof c === 'object' ? c.t : c);
const cellHtml = (c) => {
  if (Array.isArray(c)) return folded(c.map(cellHtml));
  if (c === 'Allow' || c === 'Deny') return `<span class="pill ${c === 'Allow' ? 'ok' : 'err'}">${c}</span>`;
  if (!c || typeof c !== 'object') return esc(c);
  if (c.id) return resource(c.id, c.t);
  if (c.ip) return `<a class="ip" href="${esc(link('iplookup', { q: c.t }))}" title="Look up this address">${esc(c.t)}</a>`;
  return 'tone' in c ? `<span class="pill wrapping ${esc(c.tone)}">${esc(c.t)}</span>` : esc(c.t);
};
const cellTable = (t) => table(t.title, t.cols, t.rows.map((r) => `<tr>${r.map((c) => `<td>${cellHtml(c)}</td>`).join('')}</tr>`), 'None');
const say = (text) => { $('#live').textContent = text; };

async function busy(btn, fn) {
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');
  try { return await fn(); } finally { btn.disabled = false; btn.removeAttribute('aria-busy'); }
}

// Browsers without closedby: a click on the backdrop closes the drawer.
const drawer = $('#drawer'), dlg = $('#dlg'), menuDlg = $('#sidemenu');
if (!('closedBy' in HTMLDialogElement.prototype)) {
  for (const d of [drawer, menuDlg]) d.addEventListener('click', (e) => {
    if (e.target !== d) return;
    const r = d.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) d.close();
  });
}

// A dialog with a form. `run` gets the form; an error stays in the dialog, anything else closes it.
function ask({ title, text = '', body = '', ok, danger, wide, setup, run }) {
  dlg.classList.toggle('wide', !!wide);
  dlg.innerHTML = `<h2 id="dlgT">${esc(title)}</h2>${text ? `<p>${esc(text)}</p>` : ''}<form class="stack">${body}<div class="msg err" role="alert"></div>
    <div class="formbtns"><button type="button" data-close>Cancel</button><button type="submit" class="${danger ? 'danger-solid' : 'primary'}">${esc(ok)}</button></div></form>`;
  const form = $('form', dlg), msg = $('.msg', dlg);
  form.onsubmit = async (e) => {
    e.preventDefault();
    msg.textContent = '';
    try { await busy($('[type=submit]', form), () => run(form)); dlg.close(); } catch (err) { msg.textContent = err.message; }
  };
  dlg.showModal();
  setup?.(form, msg);
}

// ---------- tenant and address ----------
// The address is #view?key=value, so that a page can be bookmarked and Back works.
function address() {
  const [view, q] = location.hash.slice(1).split('?');
  return { view: Object.hasOwn(VIEWS, view) ? view : 'overview', q: new URLSearchParams(q) };
}
const link = (view, q = {}) => `#${view}?${new URLSearchParams(Object.entries({ t: tenant()?.id || '', ...q }).filter(([, v]) => v))}`;
const tenant = () => { const id = address().q.get('t'); return tenants.find((t) => t.id === id) || tenants.find((t) => t.id === localStorage.getItem('tenant')) || tenants.find((t) => t.newest) || tenants[0]; };
const base = () => `/api/t/${tenant().id}`;
const portal = (id) => { const t = tenant(); return `${t.portal}/#@${encodeURIComponent(t.tenantId)}/resource${encodeURI(id)}`; };
// Keeps what was typed in the address, without a new page in the history.
const keep = (q) => history.replaceState(null, '', link(address().view, q));

async function loadTenants() {
  ({ tenants, hours } = await get('/api/connections'));
  const t = tenant();
  $('#tenant').hidden = tenants.length < 2;
  $('#tenant').innerHTML = tenants.map((x) => `<option value="${esc(x.id)}"${x === t ? ' selected' : ''}>${esc(x.name)}</option>`).join('');
  $('#age').innerHTML = t?.newest ? `Snapshot ${time(t.newest.checkedAt)}` : '';
  clearTimeout(poll);
  if (tenants.some((x) => x.running)) {
    poll = setTimeout(async () => {
      const had = tenants.filter((x) => x.running).map((x) => x.id);
      await loadTenants().catch(() => {});
      const { view } = address();
      if (tenants.some((x) => had.includes(x.id) && !x.running) && (view === 'tenants' || view === 'overview') && !dlg.open) show();
    }, 3000);
  }
}
$('#tenant').onchange = (e) => {
  localStorage.setItem('tenant', e.target.value);
  const { view, q } = address();
  location.hash = `${view}?${new URLSearchParams({ ...(q.get('s') && { s: q.get('s') }), t: e.target.value })}`;
};

// ---------- a resource ----------
let trail = []; // the resources opened one from another, for Back
async function openResource(id, back) {
  if (!drawer.open) trail = [];
  if (!back) trail.push(id);
  drawer.innerHTML = '<h2 id="drawerT">Loading…</h2>';
  if (!drawer.open) drawer.showModal();
  const close = `${trail.length > 1 ? '<button type="button" data-back>Back</button>' : ''}<button type="button" data-close>Close</button>`;
  try {
    const { resource: r, details: d, findings } = await get(`${base()}/resource?id=${encodeURIComponent(id)}`);
    if (trail.at(-1) !== id) return; // another one was opened meanwhile
    drawer.innerHTML = `<div class="page-head"><div><h2 id="drawerT">${esc(r.name)}</h2><div class="sub">${esc([r.type || 'Subnet', r.resourceGroup, r.location].filter(Boolean).join(' · '))}</div></div><div class="btns">${close}</div></div>
      <p><a href="${esc(portal(r.id))}" target="_blank" rel="noopener noreferrer">Open in the Azure portal</a></p>
      ${d ? `<dl class="facts-list">${d.facts.filter(([, c]) => plain(c)).map(([k, c]) => `<dt>${esc(k)}</dt><dd>${cellHtml(c)}</dd>`).join('')}</dl>` : ''}
      ${findings.length ? `<h3>Findings</h3>${table('Findings', ['Severity', 'Finding', 'Details'], findings.map((f) => `<tr><td>${sev(f.severity)}</td><td>${esc(f.title)}<br><small class="muted">${esc(f.object)}</small></td><td>${esc(f.detail)}</td></tr>`))}` : ''}
      ${d ? `${d.note ? `<p class="muted">${esc(d.note)}</p>` : ''}${d.tables.map((t) => `<h3>${esc(t.title)}</h3>${cellTable(t)}`).join('')}` : ''}
      <details class="help"${d ? '' : ' open'}><summary>As Azure describes it</summary><pre>${esc(JSON.stringify(r.properties, null, 2))}</pre></details>`;
    drawer.scrollTop = 0;
  } catch (err) {
    drawer.innerHTML = `<div class="page-head"><h2 id="drawerT">Not available</h2><div class="btns">${close}</div></div><p>${esc(err.message)}</p>`;
  }
}

// ---------- overview ----------
async function overview() {
  const o = await get(`${base()}/overview`);
  const total = (k) => o.subscriptions.reduce((a, s) => a + s[k], 0);
  return () => {
    main.innerHTML = `<div class="view"><section>${head('Overview', `${esc(tenant().name)} · snapshot ${time(o.checkedAt)}`, me.role === 'admin' && tenant().kind !== 'import' ? `<button type="button" id="snap"${tenant().running ? ' disabled' : ''}>${tenant().running ? 'Taking a snapshot…' : 'Take a snapshot'}</button>` : '')}
      ${o.warnings.map((w) => `<p class="note warn">${esc(w)}</p>`).join('')}
      <ul class="facts">${[['subscriptions', o.subscriptions.length], ['Azure Firewalls', total('firewalls'), 'firewalls'], ['VNets', total('vnets'), 'vnets'], ['subnets', total('subnets'), 'subnets'], ['NICs', total('nics'), 'nics'], ['NSGs', total('nsgs'), 'nsgs'], ['public IPs', total('publicIps'), 'publicips']].map(([k, n, s]) => `<li>${s ? `<a href="${esc(link('inventory', { s }))}"><b>${n.toLocaleString()}</b>${k}</a>` : `<b>${n}</b>${k}`}</li>`).join('')}</ul>
      ${table('Subscriptions', ['Subscription', '#Firewalls', '#VNets', '#Subnets', '#NICs', '#NSGs', '#Public IPs', '#Critical', '#High', '#Medium'], o.subscriptions.map((s) => `<tr><td class="fwname"><a href="${esc(link('security', { q: s.name }))}"><b>${esc(s.name)}</b></a><br><small class="mono muted">${esc(s.id)}</small></td>${num(s.firewalls)}${num(s.vnets)}${num(s.subnets)}${num(s.nics)}${num(s.nsgs)}${num(s.publicIps)}${num(s.critical, 'err')}${num(s.high, 'err')}${num(s.medium)}</tr>`))}</section>
      <section><h2>Azure Firewalls</h2>${table('Azure Firewalls', ['Firewall', 'Policy', 'Private IP', 'Public IPs', 'VNet', '#Peered VNets', '#Rules'], o.firewalls.map((f) => `<tr><td class="fwname">${resource(f.id, f.name)}<br><small class="muted">${esc(f.tier)} · ${esc(f.location)} · ${esc(f.sub)}</small></td><td>${esc(f.policy)}</td><td class="mono">${esc(f.privateIp)}</td><td class="mono">${list(f.publicIps)}</td><td>${esc(f.vnet)}</td>${num(f.spokes)}${num(f.rules)}</tr>`), 'There is no Azure Firewall in this snapshot')}</section>
      <section><div class="head"><h2>Most serious findings</h2><a href="${esc(link('security'))}">All findings</a></div>${table('Findings', ['Severity', 'Finding', 'Where', 'Subscription'], o.findings.map((f) => `<tr><td>${sev(f.severity)}</td><td><a href="${esc(link('security', { c: f.check }))}">${esc(f.title)}</a></td><td>${resource(f.id, f.object)}</td><td>${esc(f.sub)}</td></tr>`), 'Nothing critical or high')}</section>
      <section><div class="head"><h2>Last changes</h2><a href="${esc(link('changes'))}">All changes</a></div>${o.recent ? `<p class="muted">${plural(o.recent.total, 'change')} found ${time(o.recent.to)}</p>${changeTable(o.recent.changes)}` : '<p class="empty">Changes show up after the second snapshot.</p>'}</section>
      <section><div class="head"><h2>Compliance</h2><a href="${esc(link('compliance'))}">Every control</a></div>${table('Compliance', ['Framework', 'Passed of those that can be decided', '#Failed', '#To review'], o.compliance.map((c) => `<tr><td>${esc(c.name)} ${esc(c.version)}</td><td>${score(c)}</td>${num(c.fail, 'err')}${num(c.review + c.manual)}</tr>`))}</section></div>`;
    if ($('#snap')) $('#snap').onclick = () => snapshot(tenant().id);
  };
}
const score = (c) => { const n = c.pass + c.fail; return n ? `<span class="bar"><i style="width:${Math.round(c.pass / n * 100)}%"></i></span>${c.pass} of ${n}` : 'None'; };
async function snapshot(id) {
  api('POST', `/api/connections/${id}/snapshot`).catch(() => {}); // how it went is in the list of tenants
  await new Promise((r) => setTimeout(r, 300));
  await loadTenants();
  show();
}

// ---------- inventory ----------
async function inventory(q) {
  const about = await get(`${base()}/sections`);
  const id = q.get('s') || 'nics';
  const s = await get(`${base()}/inventory?section=${encodeURIComponent(id)}`);
  return () => {
    let sort = null, rows = [], filter = s.filters.findIndex((f) => f.label === q.get('f'));
    const groups = Object.groupBy ? Object.groupBy(about.sections, (x) => x.group) : about.sections.reduce((a, x) => ({ ...a, [x.group]: [...(a[x.group] || []), x] }), {});
    main.innerHTML = `<div class="view"><section>${head('Inventory', `Snapshot ${time(about.checkedAt)}`)}
      <nav class="secs" aria-label="Sections">${Object.entries(groups).map(([g, l]) => `<div><h3>${esc(g)}</h3>${l.map((x) => `<a href="${esc(link('inventory', { s: x.id, sub: q.get('sub') }))}"${x.id === id ? ' aria-current="page"' : ''}>${esc(x.title)} <span>${x.count}</span></a>`).join('')}</div>`).join('')}</nav>
      <div class="toolbar"><label class="grow">Search<input type="search" id="find" value="${esc(q.get('q'))}" placeholder="Name, address, port… commas for any of them" spellcheck="false"></label>
        <label>Subscription<select id="sub"><option value="">All</option>${about.subscriptions.map((x) => `<option value="${esc(x.id.toLowerCase())}"${x.id.toLowerCase() === q.get('sub') ? ' selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>
        <button type="button" id="csv">Export CSV</button></div>
      ${s.filters.length ? `<div class="chips" role="group" aria-label="Filters">${s.filters.map((f, i) => `<button type="button" class="chip" data-f="${i}" aria-pressed="${i === filter}"${f.count || i === filter ? '' : ' disabled'}>${esc(f.label)} <span>${f.count.toLocaleString()}</span></button>`).join('')}</div>` : ''}
      ${s.note ? `<p class="muted">${esc(s.note)}</p>` : ''}<p class="muted" id="count"></p>
      <div class="grid" role="region" tabindex="0" aria-label="${esc(s.title)}"><table><thead><tr>${s.cols.map((c, i) => `<th scope="col"><button type="button" data-sort="${i}" aria-description="Sortable">${esc(c)}</button></th>`).join('')}</tr></thead><tbody id="rows"></tbody></table></div></section></div>`;
    main.classList.add('wide');
    const text = s.rows.map((r) => r.cells.map(plain).join('\n').toLowerCase());
    const nice = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
    const draw = () => {
      const terms = $('#find').value.toLowerCase().split(',').map((x) => x.trim()).filter(Boolean), sub = $('#sub').value;
      keep({ s: id, q: $('#find').value, sub, f: s.filters[filter]?.label });
      rows = s.rows.filter((r, i) => (!terms.length || terms.some((x) => text[i].includes(x))) && (!sub || r.subId === sub) && (filter < 0 || r.f.includes(filter)));
      if (sort) rows.sort((a, b) => sort.dir * nice.compare(String(plain(a.cells[sort.col])), String(plain(b.cells[sort.col]))));
      const ids = new Set(rows.map((r) => r.id)).size;
      $('#count').textContent = `${rows.length === s.rows.length ? plural(rows.length, 'row') : `${rows.length.toLocaleString()} of ${plural(s.rows.length, 'row')}`}${id === 'nics' && ids !== rows.length ? `, ${plural(ids, 'NIC')}` : ''}${rows.length > MAX_ROWS ? `. The first ${MAX_ROWS} are shown: search to narrow down, or export them all` : ''}`;
      const first = s.cols.indexOf('Rule') > 0 ? s.cols.indexOf('Rule') : s.cols.indexOf('Subnet') === 1 ? 1 : 0;
      const cell = (c, i, r) => `<td${typeof c === 'string' && c.length < 40 ? ' class="line"' : ''}>${i === first ? resource(c?.id || r.id, plain(c) || '(no name)') : cellHtml(c)}</td>`;
      $('#rows').innerHTML = rows.slice(0, MAX_ROWS).map((r) => `<tr>${r.cells.map((c, i) => cell(c, i, r)).join('')}</tr>`).join('') || `<tr><td class="empty" colspan="${s.cols.length}">Nothing found</td></tr>`;
    };
    let wait;
    $('#find').oninput = () => { clearTimeout(wait); wait = setTimeout(draw, 150); };
    $('#sub').onchange = draw;
    if ($('.chips')) $('.chips').onclick = (e) => {
      const b = e.target.closest('[data-f]');
      if (!b) return;
      filter = filter === Number(b.dataset.f) ? -1 : Number(b.dataset.f);
      for (const x of $('.chips').children) x.setAttribute('aria-pressed', Number(x.dataset.f) === filter);
      draw();
      say($('#count').textContent);
    };
    $('thead').onclick = (e) => {
      const b = e.target.closest('[data-sort]');
      if (!b) return;
      const th = b.parentElement, dir = th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
      for (const x of th.parentElement.cells) x.removeAttribute('aria-sort');
      th.setAttribute('aria-sort', dir);
      sort = { col: Number(b.dataset.sort), dir: dir === 'ascending' ? 1 : -1 };
      draw();
      say(`Sorted by ${b.textContent}, ${dir}`);
    };
    $('#csv').onclick = () => {
      // A cell that starts like a formula would run in a spreadsheet.
      const cell = (c) => { const v = String(plain(c) ?? ''); return `"${(/^[=+\-@\t\r]/.test(v) ? `'${v}` : v).replaceAll('"', '""')}"`; };
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob(['\ufeff', [s.cols, ...rows.map((r) => r.cells)].map((r) => r.map(cell).join(',')).join('\r\n')], { type: 'text/csv' }));
      a.download = `${id}.csv`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    draw();
  };
}

// ---------- network map ----------
const MAX_INSIDE = 12;
async function networkMap(q) {
  const r = await get(`${base()}/map`);
  return () => {
    main.innerHTML = `<div class="view"><section>${head('Network map', `Every VNet with its subnets, and what is in each one. Snapshot ${time(r.checkedAt)}`)}
      <div class="toolbar"><label class="grow">Search<input type="search" id="find" value="${esc(q.get('q'))}" placeholder="VNet, subnet, NSG, machine, address…" spellcheck="false"></label>
        <label>Subscription<select id="sub"><option value="">All</option>${r.subscriptions.map((x) => `<option value="${esc(x.id.toLowerCase())}"${x.id.toLowerCase() === q.get('sub') ? ' selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label></div>
      <p class="muted" id="count"></p><div id="vnets"></div></section></div>`;
    main.classList.add('wide');
    const inside = (x) => `<li><button type="button" data-res="${esc(x.id)}" title="${esc(x.kind)}"><b>${esc(x.t)}</b>${x.ip ? `<span>${esc(x.ip)}</span>` : ''}${x.pip ? `<span class="pub">Public ${esc(x.pip)}</span>` : ''}${x.open && x.open.tone !== 'ok' ? `<span class="pill ${esc(x.open.tone)}">${esc(x.open.t)}</span>` : ''}</button></li>`;
    const subnet = (v, s) => `<tr><td>${resource(s.id, s.t)}<br><small class="muted">${esc(s.prefixes.join(', '))}</small></td>
      <td><span class="bar use${s.percent >= 80 ? ' full' : ''}"><i style="width:${s.used ? Math.max(3, s.percent) : 0}%"></i></span><br><small class="muted">${s.used} of ${s.usable} IPs</small></td><td>${cellHtml(s.nsg)}</td><td>${cellHtml(s.out)}</td>
      <td>${s.inside.length ? `<ul class="inside">${s.inside.slice(0, MAX_INSIDE).map(inside).join('')}${s.inside.length > MAX_INSIDE ? `<li><button type="button" data-res="${esc(s.id)}">${s.inside.length - MAX_INSIDE} more</button></li>` : ''}</ul>` : '<span class="muted">Nothing seen</span>'}</td></tr>`;
    const own = (v) => [v.t, ...v.prefixes].join('\n').toLowerCase();
    const words = (s) => [s.t, ...s.prefixes, plain(s.nsg), plain(s.out), ...s.inside.flatMap((x) => [x.t, x.ip, x.pip])].join('\n').toLowerCase();
    const draw = () => {
      const text = $('#find').value.trim().toLowerCase(), sub = $('#sub').value;
      keep({ q: $('#find').value, sub });
      // The name of a VNet finds all of it; anything else, only the subnets that have it.
      const vnets = r.vnets.filter((v) => !sub || v.subId === sub).map((v) => (!text || own(v).includes(text) ? v : { ...v, subnets: v.subnets.filter((s) => words(s).includes(text)) })).filter((v) => !text || own(v).includes(text) || v.subnets.length);
      $('#count').textContent = `${plural(vnets.length, 'VNet')}, ${plural(vnets.reduce((a, v) => a + v.subnets.length, 0), 'subnet')}`;
      $('#vnets').innerHTML = vnets.map((v) => `<article class="vnet"><header><h3>${resource(v.id, v.t)}</h3><span>${esc(v.prefixes.join(', '))}</span><span>${esc(v.sub)}, ${esc(v.location)}</span>
        <span class="peers">${v.peers.length ? `Peered with ${v.peers.map((p) => `${resource(p.id, p.t)}${p.state === 'Connected' ? '' : ` (${esc(p.state || 'unknown state')})`}`).join(', ')}` : 'No peerings'}</span></header>
        ${table(v.t, ['Subnet', 'IPs in use', 'NSG', 'Way out', 'Inside'], v.subnets.map((s) => subnet(v, s)), 'It has no subnets')}</article>`).join('') || '<p class="empty">Nothing found</p>';
    };
    let wait;
    $('#find').oninput = () => { clearTimeout(wait); wait = setTimeout(draw, 150); };
    $('#sub').onchange = draw;
    draw();
  };
}

// ---------- IP lookup ----------
async function iplookup(q) {
  const text = q.get('q') || '';
  let r = null, error = '';
  if (text) try { r = await get(`${base()}/ip?q=${encodeURIComponent(text)}`); } catch (err) { error = err.message; }
  return () => {
    const HOW = { yes: 'names it', any: 'any', tag: 'service tag' };
    const flow = (x) => [x.source && `Source (${HOW[x.source]})`, x.destination && `Destination (${HOW[x.destination]})`].filter(Boolean).join(', ');
    const results = () => {
      const all = $('#any').checked;
      const on = (x) => all || x.source === 'yes' || x.destination === 'yes';
      const fw = r.fwRules.filter(on), nsg = r.nsgRules.filter((x) => on(x) && (all || !x.isDefault)), routes = r.routes.filter((x) => all || !x.any);
      const act = (a) => `<span class="pill ${a === 'Deny' ? 'err' : 'ok'}">${esc(a)}</span>`;
      const hidden = r.fwRules.length - fw.length + r.nsgRules.length - nsg.length + r.routes.length - routes.length;
      $('#out').innerHTML = `<section><h2>Where it is</h2>${table('Where it is', ['Kind', 'Name', 'Details', 'Subscription'], r.places.map((p) => `<tr><td>${esc(p.kind)}</td><td>${resource(p.id, p.name)}</td><td>${list(p.detail)}</td><td>${esc(p.sub)}</td></tr>`), 'It is not configured anywhere in this snapshot')}</section>
        <section><h2>Firewall rules</h2>${table('Firewall rules', ['Policy', 'Rule', 'Action', 'Matches as', 'Source', 'Destination', 'Ports'], fw.map((x) => `<tr><td>${resource(x.id, x.policy)}</td><td>${esc(x.rule)}</td><td>${act(x.action)}</td><td>${flow(x)}</td><td>${list(x.src)}</td><td>${list(x.dst)}${x.translated ? `<br><small>to ${esc(x.translated)}</small>` : ''}</td><td>${esc(x.protocols.join('/'))} ${list(x.ports)}</td></tr>`), 'No rule')}</section>
        <section><h2>NSG rules</h2>${table('NSG rules', ['NSG', 'Rule', 'Direction', '#Priority', 'Action', 'Matches as', 'Source', 'Destination', 'Ports'], nsg.map((x) => `<tr><td>${resource(x.id, x.nsg)}${x.applies ? '<br><small class="muted">on its subnet or NIC</small>' : ''}</td><td>${esc(x.rule)}</td><td>${esc(x.direction)}</td><td class="num">${x.priority}</td><td>${act(x.action)}</td><td>${flow(x)}</td><td>${list(x.src)}</td><td>${list(x.dst)}</td><td>${esc(x.protocols.join('/'))} ${list(x.ports)}</td></tr>`), 'No rule')}</section>
        <section><h2>Routes</h2>${table('Routes', ['Route table', 'Route', 'Prefix', 'Next hop', '#Subnets'], routes.map((x) => `<tr><td>${resource(x.id, x.table)}</td><td>${esc(x.name)}</td><td class="mono">${esc(x.prefix)}</td><td>${esc(x.next)}</td>${num(x.subnets)}</tr>`), 'No route')}</section>`;
      $('#hid').textContent = hidden ? `${plural(hidden, 'rule or route', 'rules and routes')} for any address not shown` : '';
    };
    main.innerHTML = `<div class="view"><section>${head('IP lookup', 'Where an address is, and the rules and routes that apply to it.')}
      <form class="toolbar" id="f"><label class="grow">IP address, network or range<input id="ip" required value="${esc(text)}" placeholder="10.1.2.3, 10.1.2.0/24 or 10.1.2.10-10.1.2.20" spellcheck="false" autocomplete="off"></label><button type="submit" class="primary">Look up</button></form>
      ${r ? '<label class="check"><input type="checkbox" id="any"> Also show default rules and those for any address</label><p class="muted" id="hid"></p>' : ''}<div class="msg err" role="alert">${esc(error)}</div></section></div><div class="view" id="out" style="margin-top:36px"></div>`;
    $('#f').onsubmit = (e) => { e.preventDefault(); const to = link('iplookup', { q: $('#ip').value.trim() }); if (to === location.hash) show(); else location.hash = to; };
    if (r) { $('#any').onchange = results; results(); } else $('#ip').focus();
  };
}

// ---------- traffic check ----------
const ruleLine = (x) => (x ? `<small>${[x.kind && esc(`${x.kind} rule of ${x.policy}`), esc(`priority ${x.priority}`), `${list(x.src)} → ${list(x.dst)}`, `${esc(x.protocols.join('/').replace('*', 'any protocol'))}, ${x.ports.includes('*') ? 'any port' : `port ${list(x.ports)}`}`].filter(Boolean).join(' · ')}</small>` : '');
const mark = (used, match) => cellHtml(used ? { t: 'Used', tone: 'ok' } : match === null ? { t: 'May match', tone: 'warn' } : match ? 'Also matches' : 'No');
// The rules and the route table behind a step, folded.
const behind = (s) => `${s.rules?.length ? `<details class="behind"><summary>${plural(s.rules.length, 'rule')} ${s.stage === 'Azure Firewall' ? (s.rules.length === 1 ? 'that matches or may match' : 'that match or may match') : 'for this port'}</summary>${table(`Rules of ${s.name}`, ['Matches', 'Priority', 'Rule', 'Action', 'Source', 'Destination', 'Port'],
    s.rules.map((x) => `<tr${x.used ? ' class="used"' : ''}><td>${mark(x.used, x.hit)}</td><td>${esc(x.priority)}</td><td>${esc(x.name)}</td><td>${cellHtml(x.action)}</td><td>${list(x.src)}</td><td>${list(x.dst)}</td><td>${list(x.ports)}</td></tr>`))}</details>` : ''}${
  s.routes?.length ? `<details class="behind"><summary>Routes of ${esc(s.at)}</summary>${table(`Routes of ${s.at}`, ['Matches', 'Prefix', 'Next hop', 'From', 'Name'],
    s.routes.map((x) => `<tr${x.used ? ' class="used"' : ''}><td>${mark(x.used, x.match)}</td><td>${esc(x.prefix)}</td><td>${esc(x.next)}</td><td>${esc({ User: 'Route table', Gateway: 'Gateway', System: 'Azure' }[x.source])}</td><td>${esc(x.name)}</td></tr>`))}</details>` : ''}`;
const WORD = { allow: 'Allowed', deny: 'Blocked', unknown: 'Not known' };
const ICON = { allow: '✓', deny: '✕', unknown: '?', info: '' };
const icon = (v) => `<span class="vi vi-${v}"${v === 'info' ? ' aria-hidden="true"' : ` role="img" aria-label="${WORD[v]}"`}>${ICON[v]}</span>`;
const worstOf = (l) => ['deny', 'unknown', 'allow'].find((v) => l.some((s) => s.verdict === v)) || 'info';

// What the rules of a firewall say, in a few words.
const ruling = (s) => (s.verdict === 'unknown' ? (s.rules?.length ? 'A rule may match' : 'Rules not known') : s.rule ? `${s.verdict === 'allow' ? 'Allowed' : 'Denied'} by ${s.rule.name}` : 'No rule matches');

// One direction as a line of stations. What decides at a station is written under it.
function track(x, way) {
  const back = way === 'back', hops = x.hops[way], steps = x.steps.filter((s) => s.way === way);
  const end = (e, h) => `${e.vnet ? `<strong>${e.name ? resource(e.id, e.name) : esc(e.ip)}</strong>${e.name ? `<span class="ip">${esc(e.ip)}</span>` : ''}<span class="sub">${resource(e.vnetId, e.vnet)} / ${esc(e.subnet)}</span>` : `<strong>${esc(e.ip)}</strong><span class="sub">${esc(h?.kind === 'VNet' ? '' : h?.kind || '')}</span>`}`;
  const [first, last] = back ? [x.ends.dst, x.ends.src] : [x.ends.src, x.ends.dst];
  const arrived = back ? !steps.some((s) => s.verdict === 'deny') && hops.length > 1 : x.reached;
  const stations = hops.map((h, i) => {
    const here = steps.filter((s) => s.hop === i && s.verdict !== 'info');
    const body = i === 0 ? end(first, h) : arrived && i === hops.length - 1 ? end(last, h)
      : h.kind === 'Gateway' && x.ways.length ? `<strong>${x.ways.map((w) => resource(w.id, w.name)).join('<br>')}</strong><span class="sub">${esc(x.ways.length)} gateways, either one</span>`
        : h.kind === 'Connection' ? `<strong>${x.links.map((l) => resource(l.id, l.name)).join('<br>')}</strong><span class="sub">${x.links.length > 1 ? `${x.links.length} connections, one of them` : 'Connection'}</span>`
          : `<strong>${resource(h.id, h.name)}</strong><span class="sub">${esc(h.kind)}</span>${back ? '' : here.filter((s) => s.stage === 'Azure Firewall' || s.stage === 'DNAT').map((s) => `<span class="sub">${esc(ruling(s))}</span>`).join('')}`;
    return { state: worstOf(here), body };
  });
  if (!arrived) stations.push({ state: 'off', body: `${end(last)}<span class="sub">Not reached</span>` });
  return `<ol class="track${back ? ' back' : ''}" aria-label="${back ? 'The answer' : 'The connection'}">${stations.map((s) => `<li class="st st-${s.state}">${s.state === 'off' ? '<span class="vi vi-off" aria-hidden="true"></span>' : icon(s.state)}<div>${s.body}</div></li>`).join('')}</ol>`;
}

// The verdict in a sentence or, when it is not allowed, every reason for it.
function because(x, sameWay) {
  if (x.verdict !== 'allow') return `<ul class="why">${x.steps.filter((s) => s.verdict === x.verdict).map((s) => `<li>${icon(s.verdict)}<div><b>${s.way === 'back' ? 'On the way back, ' : ''}${s.way === 'back' ? esc(s.stage.replace(/^[A-Z](?=[a-z])/, (c) => c.toLowerCase())) : esc(s.stage)}</b> ${s.id ? resource(s.id, s.name) : esc(s.name)}<br>${esc(s.text)}${ruleLine(s.rule)}${behind({ ...s, routes: null })}</div></li>`).join('')}</ul>`;
  const by = x.steps.filter((s) => s.way === 'there' && s.verdict === 'allow' && s.rule).map((s) => `${resource(s.id, s.name)} by rule <b>${esc(s.rule.name)}</b>`);
  return `<p class="because">${by.length ? `Let through by ${by.join(', then ')}.` : 'Nothing on the way filters it.'}${x.hops.back.length ? ` The answer comes back ${sameWay ? 'the same way' : 'another way'}.` : ''}</p>`;
}

function trafficPath(x) {
  const key = (h) => (h.kind === 'Gateway' ? 'Gateway' : `${h.kind} ${h.name}`);
  const sameWay = x.hops.back.length > 0 && x.hops.there.map(key).join('|') === x.hops.back.map(key).reverse().join('|');
  // Both ends are on the line already, unless there is something to say about them.
  const shown = (s) => s.verdict !== 'info' || !/^(Source|Destination)$/.test(s.stage) || (s.stage === 'Destination' && !(x.ends.dst.vnet && x.ends.dst.name));
  const part = (title, way) => {
    const l = x.steps.filter((s) => s.way === way && shown(s));
    return l.length ? `<section class="checks"><h4>${title}</h4><ol>${l.map((s) => `<li>${icon(s.verdict)}<div><b>${esc(s.stage)}</b> ${s.id ? resource(s.id, s.name) : esc(s.name)}<div class="what">${esc(s.text)}</div>${ruleLine(s.rule)}${behind(s)}</div></li>`).join('')}</ol></section>` : '';
  };
  const notes = x.notes.filter((n) => !(x.ways.length && /^Parallel ways:/.test(n)));
  return `<div class="result">${because(x, sameWay)}
    <div class="tracks">${x.hops.back.length && !sameWay ? `<p class="turn">The connection</p>${track(x, 'there')}<p class="turn">The answer</p>${track(x, 'back')}` : track(x, 'there')}</div>
    ${x.ways.length ? `<div class="vways"><b>Either gateway can carry it</b><ul>${x.ways.map((w) => `<li>${resource(w.id, w.name)} (${esc(w.kind === 'Vpn' ? 'VPN' : w.kind)}) ${esc(w.detail)}</li>`).join('')}</ul><p>The routes on both sides decide. For the same prefix, ExpressRoute goes before VPN.</p></div>` : ''}
    ${x.links.length ? `<div class="vways"><b>${x.links[0].sure ? 'The connection that carries it' : x.links.length > 1 ? 'One of these connections carries it' : 'The only connection that can carry it'}</b><ul>${x.links.map((l) => `<li>${resource(l.id, l.name)} (${esc(l.kind)}) ${l.status && !/^unknown$/i.test(l.status) ? `${cellHtml({ t: l.status, tone: /^connected$/i.test(l.status) ? 'ok' : 'err' })} ` : ''}of ${resource(l.gatewayId, l.gateway)}${l.far ? ` to ${esc(l.far)}` : ''}: ${esc(l.detail)}</li>`).join('')}</ul></div>` : ''}
    <details class="all"><summary>Every check, there and back</summary><div class="sides">${part('The connection', 'there')}${part('The answer', 'back')}</div></details>
    ${notes.length ? `<ul class="vnotes">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}</div>`;
}
async function trafficView(q) {
  return () => {
    const row = (c = {}) => `<div class="trow"><input name="source" aria-label="Source IP, or a network outside Azure" placeholder="Source IP or outside network" required value="${esc(c.source)}" spellcheck="false"><input name="destination" aria-label="Destination IP or name, or a network outside Azure" placeholder="Destination IP, name or outside network" required value="${esc(c.destination)}" spellcheck="false">
      <select name="protocol" aria-label="Protocol">${['tcp', 'udp', 'icmp'].map((p) => `<option value="${p}"${c.protocol === p ? ' selected' : ''}>${p === 'icmp' ? 'Ping' : p.toUpperCase()}</option>`).join('')}</select>
      <input name="port" aria-label="Port" placeholder="Port" inputmode="numeric" value="${esc(c.port)}"${c.protocol === 'icmp' ? ' disabled' : ' required'}><button type="button" class="ghost icon-btn" data-del aria-label="Remove this connection">×</button></div>`;
    const start = (q.get('c') || '').split(';').filter(Boolean).map((x) => { const [source, destination, protocol, port] = x.split(','); return { source, destination, protocol, port }; });
    main.innerHTML = `<div class="view"><section>${head('Traffic check', 'Follows a connection there and back through NSGs, routes, peerings and Azure Firewall, from the newest snapshot. Nothing is sent to Azure.')}
      <form id="f" style="display:block"><div id="conns">${(start.length ? start : [{}]).map(row).join('')}</div><div class="formbtns"><button type="submit" class="primary">Check</button><button type="button" id="add">Add a connection</button></div></form>
      <div class="msg err" role="alert" id="terr"></div></section><section id="res" hidden></section></div>`;
    const f = $('#f'), conns = $('#conns');
    $('#add').onclick = () => { conns.insertAdjacentHTML('beforeend', row()); $('input', conns.lastElementChild).focus(); };
    conns.onclick = (e) => { if (e.target.closest('[data-del]') && conns.children.length > 1) e.target.closest('.trow').remove(); };
    conns.onchange = (e) => { if (e.target.name === 'protocol') { const p = $('[name=port]', e.target.closest('.trow')); p.disabled = e.target.value === 'icmp'; p.required = !p.disabled; if (p.disabled) p.value = ''; } };
    f.onsubmit = async (e) => {
      e.preventDefault();
      const connections = [...conns.children].map((r) => Object.fromEntries([...r.querySelectorAll('input, select')].map((i) => [i.name, i.value.trim()])));
      keep({ c: connections.map((c) => [c.source, c.destination, c.protocol, c.port].join(',')).join(';') });
      $('#terr').textContent = '';
      try {
        const r = await busy($('[type=submit]', f), () => api('POST', '/api/traffic', { tenant: tenant().id, connections }));
        const many = r.results.length > 1;
        const title = (x) => { const [ends, port] = x.title.split(/, (?=[^,]*$)/); return `<span class="vends">${esc(ends).replace(' -&#62; ', ' <span class="to">to</span> ')}</span><span class="vport">${esc(port)}</span>`; };
        $('#res').hidden = false;
        $('#res').innerHTML = `<div class="head"><h2>Result</h2><button type="button" id="copy">Copy as text</button></div>${r.results.map((x) => `<details class="verdict is-${x.verdict}"${many && x.verdict === 'allow' ? '' : ' open'}><summary>${icon(x.verdict)}<strong class="v-${x.verdict}">${WORD[x.verdict]}</strong>${title(x)}</summary>
          ${x.paths.length ? `<p class="vlead">${esc(x.notes[0])}${x.total > x.paths.length ? ` The first ${x.paths.length} are shown.` : ''}</p>${x.paths.map((p, i) => `<details class="vpath"${i ? '' : ' open'}><summary><strong class="v-${p.verdict}">${WORD[p.verdict]}</strong> ${esc(p.from)} <span class="to">to</span> ${esc(p.to)}</summary>${trafficPath(p)}</details>`).join('')}` : trafficPath(x)}</details>`).join('')}
          <p class="muted">From the snapshot of ${time(r.checkedAt)}. NSGs and Azure Firewall let the answer through when they saw the connection, so only its routes are checked. Security admin rules of Virtual Network Manager, the firewall of the machine itself and routes learned over BGP are not part of it.</p>`;
        say(r.results.map((x) => `${x.title}: ${WORD[x.verdict]}`).join('. '));
        $('#copy').onclick = async (ev) => {
          const done = await copyText(r.summary);
          ev.target.textContent = done ? 'Copied' : 'Could not copy';
          setTimeout(() => { ev.target.textContent = 'Copy as text'; }, 1500);
        };
      } catch (err) { $('#res').hidden = true; $('#terr').textContent = err.message; }
    };
    if (start.length) f.requestSubmit(); else $('input', f).focus();
  };
}
// The clipboard API only exists over HTTPS and on localhost.
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch {}
  const t = Object.assign(document.createElement('textarea'), { value: text });
  document.body.append(t);
  t.select();
  const ok = document.execCommand('copy');
  t.remove();
  return ok;
}

// ---------- security ----------
async function security(q) {
  const r = await get(`${base()}/security`);
  return () => {
    const only = q.get('c');
    main.innerHTML = `<div class="view"><section>${head('Security audit', `${plural(r.findings.length, 'finding')} from ${Object.keys(r.checks).length} checks · snapshot ${time(r.checkedAt)}`)}
      <div class="toolbar"><label class="grow">Search<input type="search" id="find" value="${esc(q.get('q'))}" placeholder="Resource, rule, subscription…" spellcheck="false"></label><label>Severity<select id="sev"><option value="">All</option>${SEV.map((s) => `<option value="${s}"${q.get('sev') === s ? ' selected' : ''}>${s[0].toUpperCase()}${s.slice(1)}</option>`).join('')}</select></label></div><div id="finds"></div></section>
      <section><details class="help"><summary>Checks without findings</summary><ul id="passed"></ul></details></section></div>`;
    const draw = () => {
      const text = $('#find').value.trim().toLowerCase(), level = $('#sev').value;
      const by = new Map();
      for (const f of r.findings) {
        if (level && f.severity !== level || text && !`${f.object}\n${f.sub}\n${f.detail}\n${r.checks[f.check].title}`.toLowerCase().includes(text)) continue;
        by.set(f.check, [...(by.get(f.check) || []), f]);
      }
      $('#finds').innerHTML = [...by].map(([k, l]) => { const c = r.checks[k]; return `<details class="finding"${k === only ? ' open' : ''}><summary>${sev(c.severity)}<b>${esc(c.title)}</b><span class="muted">${esc(c.category)} · ${l.length}</span></summary><div class="body"><dl><dt>Why</dt><dd>${esc(c.why)}</dd><dt>Fix</dt><dd>${esc(c.fix)}</dd></dl>
        ${table(c.title, ['Where', 'Details', 'Subscription'], l.slice(0, 300).map((f) => `<tr><td>${resource(f.id, f.object)}</td><td>${esc(f.detail)}</td><td>${esc(f.sub)}</td></tr>`))}${l.length > 300 ? `<p class="muted">And ${l.length - 300} more: search to narrow down.</p>` : ''}</div></details>`; }).join('') || '<p class="empty">Nothing found</p>';
    };
    const found = new Set(r.findings.map((f) => f.check));
    $('#passed').innerHTML = Object.entries(r.checks).filter(([k]) => !found.has(k)).map(([, c]) => `<li>${esc(c.title)}</li>`).join('');
    $('#find').oninput = $('#sev').onchange = () => { keep({ q: $('#find').value, sev: $('#sev').value, c: only }); draw(); };
    draw();
    $('.finding[open]')?.scrollIntoView({ block: 'center' });
  };
}

// ---------- changes ----------
const changeTable = (l) => table('Changes', ['Severity', 'Change', 'What', 'Where', 'Details'], l.map((c) => `<tr><td>${sev(c.severity)}</td><td>${esc(c.kind[0].toUpperCase() + c.kind.slice(1))}</td><td>${esc(c.area)}</td><td>${c.kind === 'removed' ? esc(c.object) : resource(c.id, c.object)}</td><td>${folded(c.fields.filter((f) => f.from || f.to).map((f) => `<span class="muted">${esc(f.name)}:</span> ${c.kind === 'changed' ? `<del>${esc(f.from || 'none')}</del> → <ins>${esc(f.to || 'none')}</ins>` : esc(f.to ?? f.from)}`), 8, '<br>')}</td></tr>`), 'Nothing that matters for security');
async function changes() {
  const l = await get(`${base()}/changes`);
  return () => {
    main.innerHTML = `<div class="view"><section>${head('Changes', 'Each snapshot compared with the one before it: rules, routes, peerings, subnets, public IPs and firewall settings, and the findings that appeared or were fixed.')}
      ${l.map((x, i) => `<details class="finding"${i ? '' : ' open'}><summary>${sev(x.changes[0]?.severity || 'info')}<b>${esc(when(x.from))} → ${esc(when(x.to))}</b><span class="muted">${plural(x.changes.length, 'change')}</span></summary>${changeTable(x.changes.slice(0, 500))}${x.changes.length > 500 ? `<p class="muted">The first 500 of ${x.changes.length} are shown.</p>` : ''}</details>`).join('') || '<p class="empty">Changes show up here once a snapshot differs from the one before it.</p>'}</section></div>`;
  };
}

// ---------- compliance ----------
async function compliance() {
  const r = await get(`${base()}/compliance`);
  return () => {
    const WORD = { pass: 'Pass', fail: 'Fail', review: 'Review', manual: 'Manual' };
    main.innerHTML = `<div class="view">${r.frameworks.map((f) => `<section>${head(`${esc(f.name)} ${esc(f.version)}`, esc(f.note))}<p>${score(f)} controls that can be decided pass · ${f.review} to review · ${f.manual} manual</p>
      ${table(f.name, ['Control', 'Status', 'Title', 'Evidence'], f.controls.map((c) => `<tr><td class="mono">${esc(c.id)}</td><td><span class="cst cst-${c.status}">${WORD[c.status]}</span></td><td>${esc(c.title)}</td><td>${c.findings.map((x) => `<a href="${esc(link('security', { c: x.check }))}">${esc(r.checks[x.check].title)}</a> (${x.count})`).join('<br>')}${c.note ? `<div class="muted">${esc(c.note)}</div>` : ''}</td></tr>`))}</section>`).join('')}</div>`;
  };
}

// ---------- tenants ----------
const SETUP = `<details class="help"><summary>How to make the app registration</summary><p>In the Azure portal, open Cloud Shell and run this with your subscription ID. It makes an app that can only read:</p>
  <pre>az ad sp create-for-rbac --name ishtar-reader --role Reader \\
  --scopes /subscriptions/&lt;subscription ID&gt;</pre><p>It prints <code>tenant</code>, <code>appId</code> (the client ID) and <code>password</code> (the client secret). To cover many subscriptions, use a management group as the scope: <code>/providers/Microsoft.Management/managementGroups/&lt;ID&gt;</code>.</p></details>`;
const subList = (subs, on) => `<fieldset class="subs"><legend>Subscriptions (none ticked: all, also later ones)</legend>${subs.map((s) => `<label class="check"><input type="checkbox" name="sub" value="${esc(s.id)}"${on.includes(s.id.toLowerCase()) ? ' checked' : ''}> ${esc(s.name)}</label>`).join('') || 'None is visible yet'}</fieldset>`;
const ticked = (f) => [...f.querySelectorAll('[name=sub]:checked')].map((x) => x.value);

function addTenant() {
  ask({ title: 'Add an Azure tenant', ok: 'Add', wide: true,
    body: `${SETUP}<label>Name<input name="name" required maxlength="80"></label><label>Cloud<select name="cloud"><option value="public">Azure</option><option value="usgov">Azure US Government</option><option value="china">Azure China</option></select></label>
      <label>Tenant ID<input name="tenantId" required spellcheck="false" autocomplete="off"></label><label>Client ID<input name="clientId" required spellcheck="false" autocomplete="off"></label><label>Client secret (its value)<input name="clientSecret" type="password" required autocomplete="off"></label><div><button type="button" id="test">Test and choose subscriptions</button></div><div id="subs"></div>`,
    setup(f, msg) {
      $('#test', f).onclick = async (e) => {
        msg.textContent = '';
        try { $('#subs', f).innerHTML = subList((await busy(e.target, () => api('POST', '/api/connections/test', fields(f)))).subscriptions, ticked(f)); } catch (err) { msg.textContent = err.message; }
      };
    },
    run: async (f) => { await api('POST', '/api/connections', { ...fields(f), subscriptions: ticked(f) }); await loadTenants(); show(); } });
}
const fields = (f) => Object.fromEntries(['name', 'cloud', 'tenantId', 'clientId', 'clientSecret'].map((k) => [k, f.elements[k].value.trim()]));

// Sign in with Microsoft: a new tenant, or `t` again.
function signIn(t) {
  ask({ title: t ? `Sign in to ${t.name} again` : 'Sign in with Microsoft', ok: 'Get a code', wide: true,
    body: `<div id="step">${t ? '' : `<label>Name<input name="name" required maxlength="80"></label>`}<p>Ishtar will read Azure with the permissions of the account you sign in with. It only reads, but the sign-in it stores (encrypted) can do whatever your account can.</p>
      ${t ? '' : `<details class="help"><summary>More options</summary><label>Tenant ID or domain (empty: the tenant of your account)<input name="tenantId" spellcheck="false" autocomplete="off"></label><label>Client ID (empty: that of the Azure CLI)<input name="clientId" spellcheck="false" autocomplete="off"></label><label>Cloud<select name="cloud"><option value="public">Azure</option><option value="usgov">Azure US Government</option><option value="china">Azure China</option></select></label></details>`}</div>`,
    run: async (f) => {
      const v = (k) => f.elements[k].value.trim();
      const s = await api('POST', '/api/signin', t ? { connection: t.id } : { name: v('name'), tenantId: v('tenantId'), clientId: v('clientId'), cloud: v('cloud') });
      let closed = false;
      dlg.addEventListener('close', () => { closed = true; }, { once: true });
      const before = $('#step', f), step = before.cloneNode();
      step.innerHTML = `<p>Open <a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.url)}</a>, enter this code and sign in with your work account:</p><p class="code" role="status">${esc(s.code)}</p><p>This window closes by itself when you are done.</p>`;
      before.replaceWith(step);
      for (;;) {
        await new Promise((r) => setTimeout(r, 2000));
        if (closed) { api('DELETE', `/api/signin/${s.id}`).catch(() => {}); return new Promise(() => {}); }
        const r = await get(`/api/signin/${s.id}`).catch((err) => ({ state: 'error', error: err.message }));
        if (closed) continue;
        if (r.state === 'error') { step.replaceWith(before); throw new Error(r.error); }
        if (r.state === 'done') break;
      }
      await loadTenants();
      show();
    } });
}

function importFile() {
  ask({ title: 'Import a snapshot', ok: 'Import', wide: true,
    body: `<details class="help"><summary>How to make the file, without an app registration</summary><p>Copy this program to Azure Cloud Shell (or any computer where you use <code>az login</code>) and run it with your own login:</p><pre>AZURE_TOKEN=$(az account get-access-token --query accessToken -o tsv) \\
  node scripts/collect.js snapshot.json.gz</pre></details><label>Tenant name<input name="name" required maxlength="80" list="imported"></label><datalist id="imported">${tenants.filter((t) => t.kind === 'import').map((t) => `<option value="${esc(t.name)}">`).join('')}</datalist><label>Snapshot file<input name="file" type="file" accept=".gz,.json" required></label><p>Importing again under the same name adds a newer snapshot, so changes can be found.</p>`,
    run: async (f) => { await api('POST', `/api/import?name=${encodeURIComponent(f.elements.name.value.trim())}`, f.elements.file.files[0]); await loadTenants(); show(); } });
}

async function tenantsView() {
  await loadTenants();
  return () => {
    const state = (t) => (t.running ? '<span class="pill info">Taking a snapshot…</span>' : t.last && !t.last.ok ? `<span class="pill err">Failed ${time(t.last.at)}</span><br><small class="err">${esc(t.last.error)}</small>` : t.newest ? `<span class="pill ok">${time(t.newest.checkedAt)}</span>` : '<span class="pill">None yet</span>');
    main.innerHTML = `<div class="view"><section>${head('Tenants', hours ? `A snapshot is taken every ${hours} h. Ishtar only reads from Azure.` : 'Automatic snapshots are off.', '<button type="button" id="imp">Import a snapshot</button><button type="button" id="add">Use an app registration</button><button type="button" class="primary" id="ms">Sign in with Microsoft</button>')}
      ${table('Tenants', ['Tenant', 'Snapshot', 'Contents', '#Stored', ''], tenants.map((t) => `<tr><td class="fwname"><b>${esc(t.name)}</b><br><small class="mono muted">${esc(t.tenantId)}</small>${t.account ? `<br><small class="muted">Signed in as ${esc(t.account)}</small>` : ''}</td><td>${state(t)}</td><td>${t.newest ? `${plural(t.newest.resources, 'resource')}, ${plural(t.newest.subscriptions, 'subscription')}` : ''}</td>${num(t.snapshots)}
        <td class="actions">${t.kind === 'signin' ? `<button type="button" class="small" data-do="again" data-id="${esc(t.id)}">Sign in again</button>` : ''}${t.kind !== 'import' ? `<button type="button" class="small" data-do="snap" data-id="${esc(t.id)}"${t.running ? ' disabled' : ''}>Take a snapshot</button><button type="button" class="small" data-do="edit" data-id="${esc(t.id)}">Edit</button>` : ''}${t.newest ? `<button type="button" class="small" data-do="save" data-id="${esc(t.id)}">Download</button>` : ''}<button type="button" class="small danger" data-do="del" data-id="${esc(t.id)}">Delete</button></td></tr>`), 'Sign in with Microsoft, use an app registration, or import a snapshot')}</section></div>`;
    $('#add').onclick = addTenant;
    $('#ms').onclick = () => signIn();
    $('#imp').onclick = importFile;
    main.querySelector('tbody').onclick = async (e) => {
      const b = e.target.closest('[data-do]'), t = b && tenants.find((x) => x.id === b.dataset.id);
      if (!t) return;
      const url = `/api/connections/${t.id}`;
      if (b.dataset.do === 'snap') snapshot(t.id);
      if (b.dataset.do === 'again') signIn(t);
      if (b.dataset.do === 'save') location.href = `/api/t/${t.id}/download`;
      if (b.dataset.do === 'del') ask({ title: `Delete ${t.name}?`, text: `Its ${plural(t.snapshots, 'snapshot')} and their history are deleted too. This can't be undone. Nothing changes in Azure.`, ok: 'Delete', danger: true, run: async () => { await api('DELETE', url); await loadTenants(); show(); } });
      if (b.dataset.do === 'edit') {
        let known = false;
        ask({ title: `Edit ${t.name}`, ok: 'Save', wide: true, body: `<label>Name<input name="name" required maxlength="80" value="${esc(t.name)}"></label>${t.kind === 'azure' ? '<label>New client secret (empty: keep the current one)<input name="clientSecret" type="password" autocomplete="off"></label>' : ''}<div id="subs" class="muted">Reading the subscriptions…</div>`,
          setup: (f) => get(`${url}/subscriptions`).then((s) => { $('#subs', f).innerHTML = subList(s, t.subscriptions); known = true; }).catch((err) => { $('#subs', f).textContent = `The subscriptions can't be listed: ${err.message}`; }),
          run: async (f) => { await api('PATCH', url, { name: f.elements.name.value, clientSecret: f.elements.clientSecret?.value.trim(), ...(known && { subscriptions: ticked(f) }) }); await loadTenants(); show(); } });
      }
    };
  };
}

// ---------- users, web address ----------
const pwField = (label = 'Password') => `<label>${label} (at least ${me.minPassword} characters)<input name="password" type="password" required minlength="${me.minPassword}" autocomplete="new-password"></label>`;
const roleField = (r) => `<label>Role<select name="role"><option value="viewer"${r === 'viewer' ? ' selected' : ''}>Read-only</option><option value="admin"${r === 'admin' ? ' selected' : ''}>Admin</option></select></label>`;
async function users() {
  const l = await get('/api/users');
  return () => {
    main.innerHTML = `<div class="view"><section>${head('Users', 'Read-only accounts see everything except this page, and can change nothing.', '<button type="button" class="primary" id="add">Add a user</button>')}
      ${table('Users', ['User', 'Role', 'Last login', ''], l.map((u) => `<tr><td><b>${esc(u.name)}</b>${u.disabled ? ' <span class="tag">disabled</span>' : ''}</td><td>${u.role === 'admin' ? 'Admin' : 'Read-only'}</td><td>${u.lastLoginAt ? time(u.lastLoginAt) : 'Never'}</td><td class="actions"><button type="button" class="small" data-do="edit" data-u="${esc(u.name)}">Edit</button><button type="button" class="small danger" data-do="del" data-u="${esc(u.name)}"${u.name === me.name ? ' disabled' : ''}>Delete</button></td></tr>`))}</section></div>`;
    $('#add').onclick = () => ask({ title: 'Add a user', ok: 'Add', body: `<label>User<input name="user" required maxlength="64" autocomplete="off"></label>${roleField('viewer')}${pwField()}`, run: async (f) => { await api('POST', '/api/users', { user: f.elements.user.value, role: f.elements.role.value, password: f.elements.password.value }); show(); } });
    $('tbody').onclick = (e) => {
      const b = e.target.closest('[data-do]'), u = b && l.find((x) => x.name === b.dataset.u);
      if (!u) return;
      const url = `/api/users/${encodeURIComponent(u.name)}`;
      if (b.dataset.do === 'del') return ask({ title: `Delete ${u.name}?`, ok: 'Delete', danger: true, run: async () => { await api('DELETE', url); show(); } });
      ask({ title: `Edit ${u.name}`, ok: 'Save', body: `${roleField(u.role)}<label class="check"><input type="checkbox" name="disabled"${u.disabled ? ' checked' : ''}> Disabled</label><label>New password (empty: keep it)<input name="password" type="password" minlength="${me.minPassword}" autocomplete="new-password"></label>`,
        run: async (f) => { await api('PATCH', url, { role: f.elements.role.value, disabled: f.elements.disabled.checked, password: f.elements.password.value }); show(); } });
    };
  };
}
async function webaddress() {
  const w = await get('/api/webaddress');
  return () => {
    main.innerHTML = `<div class="view"><section>${head('Web address', 'The addresses that the HTTPS certificate is for.')}${w.error ? `<p class="note warn">${esc(w.error)}</p>` : ''}${w.managed ? `<form id="f" class="toolbar"><label>IP address<input name="ip" value="${esc(w.ip)}"></label><label>DNS name<input name="name" value="${esc(w.name)}"></label><button class="primary">Save</button></form><div class="msg" role="status" id="wmsg"></div>
      ${w.ca ? `<p>To stop the browser warning, install this CA on the computers that use Ishtar: <a href="/api/webaddress/ca">download the certificate</a>.</p><p class="mono muted">SHA-256 ${esc(w.ca.fingerprint)}</p>` : ''}` : '<p class="empty">HTTPS is only managed here when Ishtar runs with Docker.</p>'}</section></div>`;
    if (w.managed) $('#f').onsubmit = async (e) => {
      e.preventDefault();
      const msg = $('#wmsg');
      try { await busy($('button', e.target), () => api('PUT', '/api/webaddress', { ip: e.target.elements.ip.value, name: e.target.elements.name.value })); msg.className = 'msg ok'; msg.textContent = 'Saved'; } catch (err) { msg.className = 'msg err'; msg.textContent = err.message; }
    };
  };
}

// ---------- pages ----------
const VIEWS = { overview: ['Overview', overview, 1], inventory: ['Inventory', inventory, 1], map: ['Network map', networkMap, 1], iplookup: ['IP lookup', iplookup, 1], traffic: ['Traffic check', trafficView, 1], security: ['Security', security, 1], changes: ['Changes', changes, 1], compliance: ['Compliance', compliance, 1],
  tenants: ['Tenants', tenantsView], users: ['Users', users], webaddress: ['Web address', webaddress] };

async function show() {
  const mine = ++turn; // a slower answer for a page that was left is dropped
  const { view, q } = address(), [title, load, needsSnapshot] = VIEWS[view];
  document.title = `${title} · Ishtar`;
  $('#viewTitle').textContent = title;
  for (const a of document.querySelectorAll('#nav a')) { a.toggleAttribute('aria-current', false); if (a.dataset.view === view) a.setAttribute('aria-current', 'page'); a.hash = link(a.dataset.view); }
  main.classList.add('loading');
  let draw;
  if (needsSnapshot && !tenant()?.newest) {
    const t = tenant();
    draw = () => {
      main.innerHTML = `<div class="view"><section>${head(t ? esc(t.name) : 'Connect to Azure', t ? '' : 'Ishtar reads the network configuration of a tenant and works from that snapshot.')}
        ${t?.running ? '<p>The first snapshot is being taken. This page updates by itself.</p>' : t?.last?.error ? `<p class="note warn">The snapshot failed: ${esc(t.last.error)}</p>` : ''}${me.role === 'admin' ? `<a class="btnlink" href="#tenants">${t ? 'Open Tenants' : 'Add a tenant'}</a>` : '<p>An admin has to add a tenant first.</p>'}</section></div>`;
    };
  } else {
    try { draw = await load(q); } catch (err) { draw = () => { main.innerHTML = `<div class="view"><section>${head(title)}<p class="msg err" role="alert">${esc(err.message)}</p></section></div>`; }; }
  }
  if (mine !== turn) return;
  main.classList.remove('loading', 'wide');
  draw();
}

document.addEventListener('click', (e) => {
  const r = e.target.closest('[data-res]');
  if (r) openResource(r.dataset.res);
  const more = e.target.closest('[data-more]');
  if (more) {
    const rest = more.previousElementSibling;
    rest.hidden = !rest.hidden;
    more.setAttribute('aria-expanded', !rest.hidden);
    more.textContent = rest.hidden ? more.dataset.more : 'Show less';
  }
  if (e.target.closest('[data-back]')) { trail.pop(); openResource(trail.at(-1), true); }
  if (e.target.closest('[data-close]')) e.target.closest('dialog').close();
});
addEventListener('hashchange', () => { if (menuDlg.open) menuDlg.close(); drawer.close(); show().then(() => scrollTo(0, 0)); });

// The menu: docked on a wide window, in a modal dialog on a narrow one.
const wide = matchMedia('(min-width:1100px)'), rail = $('#rail');
const placeMenu = () => { const [from, to] = wide.matches ? [menuDlg, rail] : [rail, menuDlg]; if (menuDlg.open) menuDlg.close(); to.append(...from.childNodes); };
wide.onchange = placeMenu;
placeMenu();
$('#menuBtn').onclick = () => {
  if (!wide.matches) return menuDlg.showModal();
  const d = document.documentElement.dataset;
  d.menu = d.menu === 'folded' ? '' : 'folded';
  localStorage.setItem('menu', d.menu);
};
document.querySelector('#menuClose').onclick = () => menuDlg.close();
$('#themeBtn').onclick = () => { const d = document.documentElement.dataset; d.theme = d.theme === 'dark' ? 'light' : 'dark'; localStorage.setItem('theme', d.theme); };
document.querySelector('#logoutBtn').onclick = async () => { await api('POST', '/api/logout'); location.replace('/login'); };
document.querySelector('#accountBtn').onclick = () => { if (menuDlg.open) menuDlg.close(); ask({ title: 'Change password', ok: 'Change', body: `<label>Current password<input name="current" type="password" required autocomplete="current-password"></label>${pwField('New password')}`, run: (f) => api('POST', '/api/me/password', { current: f.elements.current.value, password: f.elements.password.value }) }); };

(async () => {
  try {
    me = await get('/api/me');
    document.body.dataset.role = me.role;
    $('#meName').textContent = me.name;
    $('#meRole').textContent = me.role === 'admin' ? 'Admin' : 'Read-only';
    $('#navWeb').hidden = !me.https;
    await loadTenants();
    await show();
  } catch (err) { main.innerHTML = `<p class="msg err" role="alert">${esc(err.message)}</p>`; }
})();

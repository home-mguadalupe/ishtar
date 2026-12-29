// Read-only client of Azure Resource Manager (ARM) and Azure Resource Graph.
//
// The only POST it can send to ARM is the Resource Graph query, which reads. There is no function
// here that changes anything, and the Reader role is all it needs.
const CLOUDS = {
  public: { name: 'Azure', login: 'https://login.microsoftonline.com', arm: 'https://management.azure.com', portal: 'https://portal.azure.com' },
  usgov: { name: 'Azure US Government', login: 'https://login.microsoftonline.us', arm: 'https://management.usgovcloudapi.net', portal: 'https://portal.azure.us' },
  china: { name: 'Azure China (21Vianet)', login: 'https://login.chinacloudapi.cn', arm: 'https://management.chinacloudapi.cn', portal: 'https://portal.azure.cn' },
};
const SCOPE = (cloud) => `${cloud.arm}/.default offline_access openid profile`;
const TIMEOUT_MS = 60 * 1000;
const TRIES = 5;
const MAX_WAIT_S = 60;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function explain(status, body) {
  const e = body?.error;
  if (typeof e === 'string') { // the login service
    const text = String(body.error_description || e).split(/\r?\n/)[0];
    if (/AADSTS7000222/.test(text)) return 'The client secret has expired: create a new one in the app registration';
    if (/AADSTS7000215/.test(text)) return 'Wrong client secret: use the secret\'s Value, not its Secret ID';
    if (/AADSTS700016/.test(text)) return 'There is no application with this client ID in the tenant';
    if (/AADSTS9000(2|23)\b/.test(text)) return 'There is no tenant with this ID';
    if (/AADSTS53003|AADSTS530\d\d\b/.test(text)) return 'Your company\'s Conditional Access policy does not allow this sign-in: use an app registration, or import a snapshot';
    if (/AADSTS65001|AADSTS90094/.test(text)) return 'An Entra admin has to approve this application first';
    if (e === 'expired_token') return 'The code has expired: start again';
    if (/declined|access_denied/.test(e)) return 'The sign-in was declined';
    if (/invalid_grant|interaction_required/.test(e)) return `The Microsoft sign-in has ended: sign in again under Tenants (${text.match(/AADSTS\d+/)?.[0] || e})`;
    return text;
  }
  const deep = e?.details?.map((d) => d.message).filter(Boolean).join(' ');
  return `HTTP ${status}: ${[e?.message, deep].filter(Boolean).join(' ') || 'no explanation given'}`;
}

// conn: { cloud, tenantId, clientId, clientSecret }; { ..., refreshToken, onRefreshToken } for a person who
// signed in (see signin.js); or { cloud, token } with a token made elsewhere.
function client(conn, fetchImpl = fetch) {
  const cloud = CLOUDS[conn.cloud || 'public'];
  if (!cloud) throw new Error('Unknown Azure cloud');
  let token = null;

  async function send(url, options) {
    for (let n = 1; ; n++) {
      let res, body;
      try {
        res = await fetchImpl(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
        const text = await res.text();
        try { body = JSON.parse(text); } catch { body = null; }
      } catch (err) {
        if (n < TRIES) { await sleep(500 * 2 ** n); continue; }
        throw new Error(`Cannot reach ${new URL(url).host}: ${err.cause?.code || err.cause?.message || err.message}`);
      }
      if (res.ok && body) return body;
      if ((res.status === 429 || res.status >= 500) && n < TRIES) {
        const wait = Number(res.headers.get('retry-after')) || 2 ** n;
        await sleep(Math.min(wait, MAX_WAIT_S) * 1000);
        continue;
      }
      throw Object.assign(new Error(res.ok ? 'Azure sent an answer that is not JSON' : explain(res.status, body)),
        { azureStatus: res.status, code: typeof body?.error === 'string' ? body.error : body?.error?.code, details: JSON.stringify(body?.error || '') });
    }
  }

  const login = (what, body, tenantId = conn.tenantId) => send(`${cloud.login}/${encodeURIComponent(tenantId)}/oauth2/v2.0/${what}`,
    { method: 'POST', body: new URLSearchParams({ client_id: conn.clientId, ...body }) });

  let refresh = conn.refreshToken;
  async function newToken() {
    const r = await login('token', refresh ? { grant_type: 'refresh_token', refresh_token: refresh, scope: SCOPE(cloud) }
      : { grant_type: 'client_credentials', client_secret: conn.clientSecret, scope: `${cloud.arm}/.default` });
    // Each answer has a newer refresh token, which is valid for longer.
    if (refresh && r.refresh_token) conn.onRefreshToken?.(refresh = r.refresh_token);
    return { value: r.access_token, until: Date.now() + (Number(r.expires_in) - 300) * 1000 };
  }
  let asking = null; // several calls at once share one new token
  async function bearer() {
    if (conn.token) return conn.token;
    if (token && token.until > Date.now()) return token.value;
    asking ||= newToken().finally(() => { asking = null; });
    token = await asking;
    return token.value;
  }

  async function call(url, body) {
    // A nextLink must not take the token to another host.
    if (new URL(url).origin !== cloud.arm) throw new Error('Azure sent a link to another host');
    return send(url, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: `Bearer ${await bearer()}`, ...(body && { 'Content-Type': 'application/json' }) },
      ...(body && { body: JSON.stringify(body) }),
    });
  }

  // Every item of a list, following its pages.
  async function list(path, apiVersion) {
    const out = [];
    let url = `${cloud.arm}${path}?api-version=${apiVersion}`;
    while (url) {
      const r = await call(url);
      out.push(...(r.value || []));
      url = r.nextLink;
    }
    return out;
  }

  // A Resource Graph query. It must be ordered by id, or its pages could overlap.
  async function graph(query, subscriptions) {
    const out = [];
    let top = 1000, skipToken;
    for (;;) {
      let r;
      try {
        r = await call(`${cloud.arm}/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01`,
          { query, subscriptions, options: { resultFormat: 'objectArray', $top: top, ...(skipToken && { $skipToken: skipToken }) } });
      } catch (err) {
        if (!/ResponsePayloadTooLarge/i.test(err.details || '') || top <= 10) throw err;
        top = Math.floor(top / 4); // fewer resources in each page
        continue;
      }
      out.push(...r.data);
      skipToken = r.$skipToken;
      if (skipToken) continue;
      if (r.resultTruncated === 'true') throw new Error('Resource Graph did not return every resource');
      break;
    }
    return out;
  }

  const subscriptions = async () => (await list('/subscriptions', '2022-12-01'))
    .filter((s) => s.state !== 'Disabled' && s.state !== 'Deleted')
    .map((s) => ({ id: s.subscriptionId, name: s.displayName, tenantId: s.tenantId }))
    .sort((a, b) => a.name.localeCompare(b.name));

  return { list, graph, subscriptions, login };
}

module.exports = { client, CLOUDS, SCOPE };

// OIDC Relying Party demo with a step-by-step "debugger" mode.
// Authorization Code + PKCE against Keycloak. No dependencies: Node 22+.
//
//   Step mode:  the flow pauses before every request; the presenter clicks
//               "Run" (or presses → / Space) to execute it and see the real
//               request and response, then "Next" to move on.
//   Auto mode:  the same steps run without pausing, like a normal app.
//
// TEACHING DEMO: runs on localhost against the bundled Keycloak realm only.
// It deliberately shows tokens and secrets on screen and keeps validation
// hand-written so every check is visible. It is not meant to be deployed.
import http from "node:http";
import crypto from "node:crypto";

// Matched to keycloak/demo-realm.json (client, secret, redirect URIs).
const ISSUER = "http://localhost:8080/realms/demo";
const CLIENT_ID = "demo-app";
const CLIENT_SECRET = "demo-app-secret";
const PORT = 3000;
const APP = `http://localhost:${PORT}`;
const REDIRECT_URI = `${APP}/callback`;

const sessions = new Map(); // sid -> { flow?, user? }

// ---------- helpers ----------
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const pre = (o) => `<pre>${esc(typeof o === "string" ? o : JSON.stringify(o, null, 2))}</pre>`;
const trunc = (s, n = 28) => (s && s.length > n ? s.slice(0, n) + "…" : s);
const decodeJwt = (jwt) => {
  const [h, p] = jwt.split(".");
  return { header: JSON.parse(Buffer.from(h, "base64url")), payload: JSON.parse(Buffer.from(p, "base64url")) };
};
const verifySig = (jwt, jwk) => {
  const [h, p, s] = jwt.split(".");
  if (JSON.parse(Buffer.from(h, "base64url")).alg !== "RS256") return false;
  const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
  return crypto.verify("RSA-SHA256", Buffer.from(`${h}.${p}`), key, Buffer.from(s, "base64url"));
};
const table = (rows, head) =>
  `<table>${head ? `<tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr>` : ""}${rows
    .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`)
    .join("")}</table>`;
const code = (s) => `<code>${esc(s)}</code>`;
const tick = (ok) => (ok ? `<span class=ok>✔</span>` : `<span class=bad>✘</span>`);

async function tokenPost(endpoint, body) {
  const r = await fetch(endpoint, {
    method: "POST",
    body,
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: "Basic " + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64"),
    },
  });
  return { status: r.status, ok: r.ok, body: await r.json() };
}

// ---------- the flow, as a list of steps ----------
// Each step: what it is, what request it makes, how to run it, and how to show the result.
const STEPS = [
  {
    id: "discovery",
    title: "Discovery",
    channel: "back",
    explain: `The app is configured with only one URL: the <b>issuer</b>. It asks Keycloak for its
      OpenID metadata to find every other endpoint and where the signing keys are published.`,
    request: () => `GET ${ISSUER}/.well-known/openid-configuration`,
    runLabel: "Send discovery request",
    run: async (d) => {
      d.disc = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
    },
    result: (d) => {
      const k = ["issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint", "code_challenge_methods_supported"];
      return pre(Object.fromEntries(k.map((x) => [x, d.disc[x]]))) +
        `<details><summary>Full response (${Object.keys(d.disc).length} fields)</summary>${pre(d.disc)}</details>`;
    },
  },
  {
    id: "secrets",
    title: "Generate state, nonce & PKCE",
    channel: "local",
    explain: `Before sending the user anywhere, the app creates three one-time random values and keeps them in
      <b>its own server-side session</b>:
      <ul><li><b>state</b>: stops CSRF. The callback must return the same value.</li>
      <li><b>nonce</b>: Keycloak copies it into the ID token, so an ID token from another login can't be replayed here.</li>
      <li><b>PKCE code_verifier</b>: only its SHA-256 hash (<i>code_challenge</i>) goes out now. The verifier itself is revealed
      later, server-to-server, to prove that whoever redeems the code is whoever started the flow.</li></ul>`,
    request: () => "(nothing is sent: the values are generated locally)",
    runLabel: "Generate values",
    run: async (d) => {
      d.state = b64url(crypto.randomBytes(16));
      d.nonce = b64url(crypto.randomBytes(16));
      d.verifier = b64url(crypto.randomBytes(32));
      d.challenge = b64url(crypto.createHash("sha256").update(d.verifier).digest());
    },
    result: (d) =>
      table([
        ["state", code(d.state), "goes to Keycloak and comes back"],
        ["nonce", code(d.nonce), "goes to Keycloak, comes back <i>inside</i> the ID token"],
        ["code_verifier", code(d.verifier), "<b>stays on the server</b> for now"],
        ["code_challenge", code(d.challenge), "= BASE64URL(SHA256(code_verifier)), sent to Keycloak"],
      ], ["value", "", "where it goes"]),
  },
  {
    id: "authorize",
    title: "Authorization request",
    channel: "front",
    explain: `The app redirects the <b>browser</b> to Keycloak. This is the front channel: everything here is visible in the
      address bar and browser history, so nothing secret is sent. <code>scope=openid</code> is what makes this an
      <b>OIDC login</b> rather than plain OAuth. The user then signs in on <b>Keycloak's</b> page, so the app never sees the password.`,
    request: (d) => {
      const params = authParams(d);
      return `<pre>302 Found\nLocation: ${esc(d.disc.authorization_endpoint)}?…</pre>` +
        table(Object.entries(params).map(([k, v]) => [code(k), code(v)]), ["parameter", "value"]);
    },
    runLabel: "Redirect browser to Keycloak ↗",
    run: async (d) => {
      d.authUrl = `${d.disc.authorization_endpoint}?${new URLSearchParams(authParams(d))}`;
      return { redirect: d.authUrl };
    },
    result: () => "",
  },
  {
    id: "callback",
    title: "Callback with authorization code",
    channel: "front",
    explain: `After the user signs in, Keycloak redirects the browser back to the registered <code>redirect_uri</code> with a
      short-lived, <b>single-use authorization code</b>. The code on its own is useless to an attacker: redeeming it also needs
      the client secret and the PKCE verifier. The app first checks that <code>state</code> matches.`,
    request: (d) => `GET ${REDIRECT_URI}?code=${trunc(d.callback?.code, 36)}&state=${d.callback?.state}&session_state=…&iss=…`,
    runLabel: "Check callback",
    run: async (d) => {
      const c = d.callback;
      if (c.error) throw new Error(`Keycloak returned error=${c.error}: ${c.error_description ?? ""}`);
      d.stateOk = c.state === d.state;
      if (!d.stateOk) throw new Error("state mismatch (possible CSRF): the app refuses to continue");
      d.code = c.code;
    },
    result: (d) =>
      table([
        ["state we stored", code(d.state), ""],
        ["state that came back", code(d.callback.state), tick(d.stateOk)],
        ["authorization code", code(trunc(d.code, 48)), "single-use; expires in 10 min here (Keycloak default: 60s)"],
      ]),
  },
  {
    id: "token",
    title: "Token exchange",
    channel: "back",
    explain: `Now <b>server-to-server</b> (back channel): the app redeems the code. It authenticates itself with its
      <b>client secret</b> and reveals the <b>PKCE code_verifier</b>. Keycloak hashes the verifier and compares it with the
      challenge from step 3. The browser never sees this request or the tokens.`,
    request: (d) =>
      pre(`POST ${d.disc.token_endpoint}
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64("${CLIENT_ID}:••••••••")

grant_type=authorization_code
&code=${trunc(d.code, 48)}
&redirect_uri=${REDIRECT_URI}
&code_verifier=${d.verifier}`),
    runLabel: "POST to token endpoint",
    run: async (d) => {
      d.tokenBody = new URLSearchParams({ grant_type: "authorization_code", code: d.code, redirect_uri: REDIRECT_URI, code_verifier: d.verifier }).toString();
      d.tokenRes = await tokenPost(d.disc.token_endpoint, d.tokenBody);
      if (!d.tokenRes.ok) throw new Error(`Token endpoint returned HTTP ${d.tokenRes.status}: ${JSON.stringify(d.tokenRes.body)}`);
      d.tokens = d.tokenRes.body;
    },
    result: (d) => {
      const t = d.tokens;
      return `<p>HTTP ${d.tokenRes.status}. Tokens shortened:</p>` +
        pre({ ...t, access_token: trunc(t.access_token, 40), id_token: trunc(t.id_token, 40), refresh_token: trunc(t.refresh_token, 40) }) +
        table([
          ["id_token", "for the <b>app</b>: who the user is (OIDC)"],
          ["access_token", "for <b>APIs</b>: what the app may do (OAuth 2.0)"],
          ["refresh_token", "for the <b>app</b>: get new tokens without asking the user again"],
        ]) +
        `<details><summary>Full ID token (paste into a JWT decoder)</summary>${pre(t.id_token)}</details>`;
    },
    attacks: [{ kind: "replay", label: "Attack: replay the same code" }],
  },
  {
    id: "validate",
    title: "Validate the ID token",
    channel: "back",
    explain: `The ID token is a JWT signed by Keycloak's private key. The app fetches Keycloak's <b>public keys (JWKS)</b>,
      picks the one whose <code>kid</code> matches the token header, verifies the signature, then checks the claims.
      <b>Only after this</b> does the app trust who the user is.`,
    request: (d) => `GET ${d.disc.jwks_uri}`,
    runLabel: "Fetch JWKS & verify",
    run: async (d) => {
      const { header, payload } = decodeJwt(d.tokens.id_token);
      d.idHeader = header;
      d.idPayload = payload;
      d.jwks = await (await fetch(d.disc.jwks_uri)).json();
      d.jwk = d.jwks.keys.find((k) => k.kid === header.kid);
      const sig = d.jwk ? verifySig(d.tokens.id_token, d.jwk) : false;
      const now = Date.now();
      d.checks = [
        ["signature", `RS256 with key kid=${trunc(header.kid, 12)}`, sig ? "valid" : "INVALID", sig],
        ["iss", ISSUER, payload.iss, payload.iss === ISSUER],
        ["aud", CLIENT_ID, JSON.stringify(payload.aud), [].concat(payload.aud).includes(CLIENT_ID)],
        ["exp", `after now (${new Date(now).toLocaleTimeString()})`, new Date(payload.exp * 1000).toLocaleTimeString(), payload.exp * 1000 > now],
        ["nonce", d.nonce, payload.nonce, payload.nonce === d.nonce],
      ];
      if (!d.checks.every((c) => c[3])) throw new Error("ID token rejected: see the failed checks");
    },
    result: (d) =>
      `<h4>Header</h4>${pre(d.idHeader)}
       <h4>Matching public key from JWKS</h4>${pre({ ...d.jwk, n: trunc(d.jwk?.n, 40), x5c: d.jwk?.x5c ? ["…"] : undefined })}
       <h4>Checks</h4>${table(d.checks.map(([c, e, a, ok]) => [code(c), esc(e), esc(a), tick(ok)]), ["claim", "expected", "actual", ""])}
       <h4>Claims: who the user is</h4>${pre(d.idPayload)}`,
    attacks: [{ kind: "tamper", label: "Attack: forge a claim in the ID token" }],
  },
  {
    id: "userinfo",
    title: "Call an API with the access token",
    channel: "back",
    explain: `The access token is a <b>bearer credential for APIs</b>. Here the "API" is Keycloak's UserInfo endpoint, but your own
      services would accept it the same way. Notice its <code>aud</code> and roles: it describes <i>what may be done</i>,
      not just <i>who is logged in</i>.`,
    request: (d) => `GET ${d.disc.userinfo_endpoint}\nAuthorization: Bearer ${trunc(d.tokens.access_token, 40)}`,
    runLabel: "Call UserInfo",
    run: async (d) => {
      d.atPayload = decodeJwt(d.tokens.access_token).payload;
      const r = await fetch(d.disc.userinfo_endpoint, { headers: { Authorization: `Bearer ${d.tokens.access_token}` } });
      const text = await r.text();
      d.userinfo = { status: r.status, body: text ? JSON.parse(text) : null, wwwAuth: r.headers.get("www-authenticate") };
      if (!r.ok) {
        throw new Error(`UserInfo rejected the access token: HTTP ${r.status} ${d.userinfo.wwwAuth ?? ""}` +
          (d.replayed ? ". This is because the code was replayed in step 5: Keycloak treats a reused code as possible theft and revokes" +
            " the tokens already issued from it. Note that the ID token still passed local validation in step 6, because a" +
            " signature check can't see revocation. Restart to run the flow cleanly." : ""));
      }
    },
    result: (d) => {
      const a = d.atPayload;
      return `<h4>UserInfo response (HTTP ${d.userinfo.status})</h4>${pre(d.userinfo.body)}
        <h4>Inside the access token</h4>${pre({ aud: a.aud, azp: a.azp, scope: a.scope, realm_access: a.realm_access, exp: a.exp })}`;
    },
  },
  {
    id: "session",
    title: "Create the app session",
    channel: "front",
    explain: `The login is done. The app creates <b>its own session</b> (an HttpOnly cookie) for the user and keeps the tokens on the
      server. From now on the app relies on its own session, not on Keycloak. Keycloak also keeps an SSO session, so other apps
      in the realm can sign this user in without a password prompt.`,
    request: () => `302 Found\nLocation: /\nSet-Cookie: sid=…; HttpOnly; SameSite=Lax`,
    runLabel: "Sign the user in ✓",
    run: async (d, s) => {
      s.user = { claims: d.idPayload, access: d.atPayload, id_token: d.tokens.id_token };
      delete s.flow;
      return { redirect: "/" };
    },
    result: () => "",
  },
];
const IDX = Object.fromEntries(STEPS.map((s, i) => [s.id, i]));

function authParams(d) {
  return {
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: "openid profile email",
    state: d.state,
    nonce: d.nonce,
    code_challenge: d.challenge,
    code_challenge_method: "S256",
  };
}

// "What if" demos the presenter can trigger after a step has run.
const ATTACKS = {
  async replay(d) {
    const r = await tokenPost(d.disc.token_endpoint, d.tokenBody);
    d.replayed = true;
    return {
      title: "Replaying the same authorization code",
      html: `<p>The exact same request was sent a second time:</p>${pre({ status: r.status, ...r.body })}
        <p>${r.ok ? "⚠ Keycloak accepted it." : "Keycloak rejects it: a code can be used <b>only once</b>. An intercepted code that was already redeemed is worthless."}</p>
        <p><b>Side effect:</b> a reused code looks like theft, so Keycloak also <b>revokes the tokens it already issued</b> for this code
        (RFC 6749 §4.1.2 recommends this). Keep going and watch step 7 fail, or restart for a clean run.</p>`,
    };
  },
  async tamper(d) {
    const [h, p, s] = d.tokens.id_token.split(".");
    const forged = { ...JSON.parse(Buffer.from(p, "base64url")), sub: "attacker-id", name: "Mallory", email: "mallory@evil.test", preferred_username: "mallory" };
    const jwt = `${h}.${b64url(JSON.stringify(forged))}.${s}`;
    const ok = verifySig(jwt, d.jwk);
    return {
      title: "Forging the ID token: claims changed, original signature kept",
      html: `<p>The payload was edited to claim the user is Mallory, and the original signature was kept:</p>
        ${pre({ sub: forged.sub, name: forged.name, email: forged.email })}
        <p>Signature check: ${tick(ok)} <b>${ok ? "valid?!" : "INVALID"}</b>. The signature covers the header and payload,
        so changing a single byte breaks it, and without Keycloak's private key nobody can re-sign.</p>`,
    };
  },
};

// ---------- sequence diagram ----------
const DIAGRAM = {
  discovery: [["A", "K", "GET .well-known/openid-config"], ["K", "A", "endpoints + jwks_uri"]],
  secrets: [["A", "A", "state, nonce, PKCE"]],
  authorize: [["A", "B", "302 → Keycloak /auth"], ["B", "K", "GET /auth?…code_challenge"], ["K", "B", "login page, user signs in"]],
  callback: [["K", "B", "302 → /callback?code&state"], ["B", "A", "GET /callback?code&state"]],
  token: [["A", "K", "POST /token code+verifier+secret"], ["K", "A", "id / access / refresh tokens"]],
  validate: [["A", "K", "GET /certs (JWKS)"], ["K", "A", "public keys"], ["A", "A", "verify sig + claims"]],
  userinfo: [["A", "K", "GET /userinfo (Bearer)"], ["K", "A", "profile claims"]],
  session: [["A", "B", "Set-Cookie: session, 302 /"]],
};
function diagram(cur, executed) {
  const X = { B: 70, A: 215, K: 360 }, ROW = 30, TOP = 58;
  let y = TOP, body = "";
  STEPS.forEach((st, i) => {
    const state = i < cur || (i === cur && executed) ? "done" : i === cur ? "cur" : "todo";
    const y0 = y;
    for (const [f, t, label] of DIAGRAM[st.id]) {
      y += ROW;
      if (f === t) {
        body += `<rect class="note ${state}" x="${X[f] - 62}" y="${y - 17}" width="124" height="22" rx="5"/>
          <text class="lbl ${state}" x="${X[f]}" y="${y - 2}" text-anchor="middle">${esc(label)}</text>`;
      } else {
        const mid = (X[f] + X[t]) / 2;
        body += `<line class="arr ${state}" x1="${X[f]}" y1="${y}" x2="${X[t] + (X[t] > X[f] ? -4 : 4)}" y2="${y}" marker-end="url(#h-${state})"/>
          <text class="lbl ${state}" x="${mid}" y="${y - 6}" text-anchor="middle">${esc(label)}</text>`;
      }
    }
    body += `<circle class="num ${state}" cx="16" cy="${(y0 + y) / 2 + 10}" r="10"/>
      <text class="numt ${state}" x="16" y="${(y0 + y) / 2 + 14}" text-anchor="middle">${i + 1}</text>`;
    y += 8;
  });
  const H = y + 16;
  const lane = (k, name) => `<line class="life" x1="${X[k]}" y1="34" x2="${X[k]}" y2="${H - 6}"/>
    <rect class="lane" x="${X[k] - 52}" y="8" width="104" height="26" rx="6"/><text class="lanet" x="${X[k]}" y="26" text-anchor="middle">${name}</text>`;
  const mk = (id) => `<marker id="h-${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="head ${id}" d="M0,0 L10,5 L0,10 z"/></marker>`;
  return `<svg viewBox="0 0 420 ${H}" role="img" aria-label="OIDC sequence diagram"><defs>${mk("done")}${mk("cur")}${mk("todo")}</defs>
    ${lane("B", "Browser")}${lane("A", "Demo App")}${lane("K", "Keycloak")}${body}</svg>`;
}

// ---------- pages ----------
const CSS = `
:root{--bg:#fff;--fg:#1d2129;--muted:#6b7280;--line:#e5e7eb;--soft:#f5f6f8;--accent:#3b5bdb;--accent-soft:#edf2ff;--ok:#2b8a3e;--bad:#c92a2a;--warn-soft:#fff4e6;--warn:#e8590c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,sans-serif}
header{border-bottom:1px solid var(--line);padding:12px 24px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
header b{font-size:17px}header .mode{font-size:13px;color:var(--muted)}
.steps{display:flex;gap:6px;flex-wrap:wrap;padding:12px 24px;border-bottom:1px solid var(--line);background:var(--soft)}
.pill{font-size:12.5px;padding:3px 10px;border-radius:999px;border:1px solid var(--line);background:#fff;color:var(--muted)}
.pill.done{color:var(--fg)}.pill.done::before{content:"✓ ";color:var(--ok)}
.pill.cur{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
main{max-width:1320px;margin:0 auto;padding:24px;display:grid;grid-template-columns:minmax(0,1fr) 420px;gap:32px;align-items:start}
aside{position:sticky;top:16px;border:1px solid var(--line);border-radius:10px;padding:10px;background:#fff}
@media (max-width:980px){main{grid-template-columns:1fr}aside{position:static}}
h1{font-size:26px;margin:0 0 4px}h3{font-size:15px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:26px 0 8px}h4{margin:18px 0 6px;font-size:15px}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:6px;margin-bottom:10px}
.badge.front{background:var(--warn-soft);color:var(--warn)}.badge.back{background:var(--accent-soft);color:var(--accent)}.badge.local{background:var(--soft);color:var(--muted)}
.explain{font-size:17px}.explain ul{padding-left:20px}
pre{background:var(--soft);padding:12px 14px;overflow:auto;font-size:13px;border-radius:8px;margin:6px 0;white-space:pre-wrap;word-break:break-all}
code{font-size:13px;background:var(--soft);padding:1px 5px;border-radius:4px;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:14px;margin:6px 0}td,th{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:500;font-size:12.5px}
details{margin:8px 0}summary{cursor:pointer;color:var(--accent);font-size:14px}
.bar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:22px 0 4px}
button,.btn{font:inherit;font-size:15px;border-radius:8px;padding:10px 18px;border:1px solid var(--accent);background:var(--accent);color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.ghost,.btn.ghost{background:#fff;color:var(--accent)}button.attack{background:#fff;color:var(--bad);border-color:#ffc9c9}
form{display:inline}.hint{font-size:12.5px;color:var(--muted)}
.ok{color:var(--ok);font-weight:700}.bad{color:var(--bad);font-weight:700}
.err{border:1px solid #ffc9c9;background:#fff5f5;border-radius:8px;padding:12px 14px;margin:14px 0}
.attackbox{border:1px dashed #ffa8a8;border-radius:8px;padding:12px 14px;margin:16px 0;background:#fffafa}
.card{max-width:780px;margin:40px auto;padding:0 24px}
svg{width:100%;height:auto;display:block}
svg .life{stroke:var(--line);stroke-dasharray:4 4}svg .lane{fill:var(--soft);stroke:var(--line)}svg .lanet{font-size:12.5px;font-weight:600;fill:var(--fg)}
svg .arr{stroke-width:1.5}svg .arr.done{stroke:#495057}svg .arr.cur{stroke:var(--accent);stroke-width:2.5}svg .arr.todo{stroke:#ced4da;stroke-dasharray:4 3}
svg .head.done{fill:#495057}svg .head.cur{fill:var(--accent)}svg .head.todo{fill:#ced4da}
svg .lbl{font-size:10.5px}svg .lbl.done{fill:#495057}svg .lbl.cur{fill:var(--accent);font-weight:700}svg .lbl.todo{fill:#adb5bd}
svg .note{stroke-width:1}svg .note.done{fill:#f1f3f5;stroke:#adb5bd}svg .note.cur{fill:var(--accent-soft);stroke:var(--accent)}svg .note.todo{fill:#fff;stroke:#dee2e6;stroke-dasharray:3 3}
svg .num.done{fill:#495057}svg .num.cur{fill:var(--accent)}svg .num.todo{fill:#e9ecef}svg .numt{font-size:11px;font-weight:700;fill:#fff}svg .numt.todo{fill:#868e96}
`;
const KEYS = `<script>
document.addEventListener('keydown',e=>{
  if(e.target.closest('input,textarea,select'))return;
  if(['ArrowRight','Enter',' '].includes(e.key)){const b=document.querySelector('[data-primary]');if(b){e.preventDefault();b.click();}}
});
</script>`;
const layout = (title, inner) =>
  `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style>${inner}${KEYS}</html>`;

function stepPage(s) {
  const f = s.flow, st = STEPS[f.idx], d = f.d;
  const pills = STEPS.map((x, i) => `<span class="pill ${i < f.idx || (i === f.idx && f.executed) ? "done" : i === f.idx ? "cur" : ""}">${i + 1}. ${x.title}</span>`).join("");
  const chan = { front: "Front channel: through the browser", back: "Back channel: server ↔ Keycloak", local: "Local: inside the app" }[st.channel];
  const req = st.request(d);
  let actions;
  if (f.error) actions = `<a class=btn data-primary href="/login?mode=step">↺ Restart the flow</a>`;
  else if (!f.executed) actions = `<form method=post action="/step/run"><button data-primary>▶ ${esc(st.runLabel)}</button></form>`;
  else actions = `<form method=post action="/step/next"><button data-primary>Next: ${esc(STEPS[f.idx + 1].title)} →</button></form>` +
    (st.attacks ?? []).map((a) => `<form method=post action="/step/attack?kind=${a.kind}"><button class=attack>⚡ ${esc(a.label)}</button></form>`).join("");
  return layout(`Step ${f.idx + 1}: ${st.title}`, `
<header><b>OIDC login, step by step</b><span class=mode>Authorization Code + PKCE · Keycloak realm “demo” · client “${CLIENT_ID}”</span>
  <span style="flex:1"></span><a class="btn ghost" href="/reset" style="padding:6px 12px;font-size:13px">Exit</a></header>
<nav class=steps>${pills}</nav>
<main><section>
  <span class="badge ${st.channel}">${chan}</span>
  <h1>${f.idx + 1}. ${esc(st.title)}</h1>
  <div class=explain>${st.explain}</div>
  <h3>${f.executed && st.id === "callback" ? "Request received" : f.executed ? "Request sent" : "Request to send"}</h3>
  ${req.startsWith("<") ? req : pre(req)}
  ${f.executed && !f.error ? `<h3>Result</h3>${st.result(d)}` : ""}
  ${f.error ? `<div class=err><b>✘ ${esc(f.error)}</b></div>${d.checks && st.id === "validate" ? st.result(d) : ""}` : ""}
  ${f.attack ? `<div class=attackbox><h4 style="margin-top:0">⚡ ${esc(f.attack.title)}</h4>${f.attack.html}</div>` : ""}
  <div class=bar>${actions}</div>
  <div class=hint>Tip: press → or Space for the blue button.</div>
</section>
<aside>${diagram(f.idx, f.executed)}</aside></main>`);
}

function homePage(s) {
  if (!s.user) {
    return layout("Demo App", `<div class=card>
  <h1>Demo App</h1>
  <p>You are <b>not signed in</b>. This app has no passwords of its own: it delegates login to <b>Keycloak</b> using OpenID Connect.</p>
  <div class=bar>
    <a class=btn data-primary href="/login?mode=step">▶ Sign in, step by step</a>
    <a class="btn ghost" href="/login?mode=auto">Sign in normally</a>
  </div>
  <p class=hint>Step by step pauses before every request so you can show the audience what is sent and received.</p>
  <aside style="margin-top:28px">${diagram(-1, false)}</aside></div>`);
  }
  const c = s.user.claims, a = s.user.access;
  return layout("Signed in", `<div class=card>
  <h1>Hello, ${esc(c.name)} 👋</h1>
  <p>You are signed in to the Demo App through Keycloak.</p>
  ${table([
    ["sub", code(c.sub)], ["username", code(c.preferred_username)], ["email", code(c.email)],
    ["roles (access token)", (a?.realm_access?.roles ?? []).map(code).join(" ")],
  ])}
  <div class=bar>
    <a class=btn data-primary href="/logout?mode=step">Log out, step by step</a>
    <a class="btn ghost" href="/logout">Log out</a>
    <form method=post action="/forget"><button class=ghost>Drop app session only (SSO demo)</button></form>
  </div>
  <p class=hint><b>SSO demo:</b> “Drop app session only” forgets you here but leaves Keycloak's session alive.
  Sign in again and Keycloak skips the password page: that is single sign-on.</p></div>`);
}

function logoutPage(s, url) {
  const u = new URL(url);
  return layout("Logout", `<div class=card>
  <span class="badge front">Front channel: through the browser</span>
  <h1>RP-initiated logout</h1>
  <p class=explain>Deleting the app's cookie isn't enough: Keycloak still has an SSO session and would sign the user straight
  back in. So the app sends the browser to Keycloak's <code>end_session_endpoint</code>. Keycloak ends its session, then redirects
  back to an allowed <code>post_logout_redirect_uri</code>.</p>
  <h3>Request to send</h3>${pre(`302 Found\nLocation: ${u.origin}${u.pathname}?…`)}
  ${table([...u.searchParams].map(([k, v]) => [code(k), code(k === "id_token_hint" ? trunc(v, 40) : v)]), ["parameter", "value"])}
  <div class=bar><form method=post action="/logout/go"><button data-primary>Redirect to Keycloak to log out ↗</button></form></div></div>`);
}

// ---------- server ----------
function getSession(req, res) {
  const sid = /(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];
  if (sid && sessions.has(sid)) return sessions.get(sid);
  const s = { id: crypto.randomUUID() };
  sessions.set(s.id, s);
  res.setHeader("Set-Cookie", `sid=${s.id}; HttpOnly; SameSite=Lax; Path=/`);
  return s;
}
const redirect = (res, to, status = 303) => res.writeHead(status, { Location: to }).end();
const html = (res, body, status = 200) => res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" }).end(body);
const newFlow = (mode) => ({ mode, idx: 0, executed: false, error: null, attack: null, d: {} });

async function runStep(s) {
  const f = s.flow;
  f.attack = null;
  try {
    const r = await STEPS[f.idx].run(f.d, s);
    f.executed = true;
    return r?.redirect;
  } catch (e) {
    f.executed = true;
    f.error = e.message;
    console.error(`[step ${STEPS[f.idx].id}]`, e.message);
  }
}
// Auto mode: keep running steps until one redirects the browser or fails.
async function runAuto(s) {
  while (s.flow) {
    const to = await runStep(s);
    if (to) return to;
    if (s.flow.error) return "/step";
    s.flow.idx++;
    s.flow.executed = false;
  }
}

async function logoutUrl(s) {
  const disc = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
  return `${disc.end_session_endpoint}?` + new URLSearchParams({
    client_id: CLIENT_ID,
    post_logout_redirect_uri: `${APP}/`,
    ...(s.user?.id_token && { id_token_hint: s.user.id_token }),
  });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, APP);
  const s = getSession(req, res);
  const route = `${req.method} ${url.pathname}`;
  try {
    switch (route) {
      case "GET /":
        return html(res, homePage(s));

      case "GET /login": {
        delete s.user;
        s.flow = newFlow(url.searchParams.get("mode") === "auto" ? "auto" : "step");
        return redirect(res, s.flow.mode === "auto" ? await runAuto(s) : "/step");
      }

      case "GET /step":
        return s.flow ? html(res, stepPage(s)) : redirect(res, "/");

      case "POST /step/run": {
        if (!s.flow) return redirect(res, "/");
        if (s.flow.executed) return redirect(res, "/step");
        return redirect(res, (await runStep(s)) ?? "/step");
      }

      case "POST /step/next": {
        const f = s.flow;
        if (f && f.executed && !f.error && f.idx < STEPS.length - 1 && STEPS[f.idx].id !== "authorize") {
          f.idx++;
          f.executed = false;
          f.attack = null;
        }
        return redirect(res, "/step");
      }

      case "POST /step/attack": {
        const f = s.flow, kind = url.searchParams.get("kind");
        if (f && f.executed && !f.error && (STEPS[f.idx].attacks ?? []).some((a) => a.kind === kind)) f.attack = await ATTACKS[kind](f.d);
        return redirect(res, "/step");
      }

      case "GET /callback": {
        const f = s.flow;
        if (!f || f.idx !== IDX.authorize) {
          return html(res, layout("Unexpected callback", `<div class=card><h1>Unexpected callback</h1>
            <p>There is no login in progress for this browser (did the app restart?). Without the stored state, nonce and PKCE verifier,
            this code can't be redeemed.</p><a class=btn href="/">Start over</a></div>`), 400);
        }
        f.d.callback = Object.fromEntries(url.searchParams);
        f.idx = IDX.callback;
        f.executed = false;
        await runStep(s); // the callback has already happened, so run its check immediately
        if (f.mode === "auto" && !f.error) {
          f.idx++;
          f.executed = false;
          return redirect(res, await runAuto(s), 302);
        }
        return redirect(res, "/step", 302);
      }

      case "GET /logout": {
        const to = await logoutUrl(s);
        if (url.searchParams.get("mode") === "step") {
          s.pendingLogout = to;
          return html(res, logoutPage(s, to));
        }
        sessions.delete(s.id);
        return res.writeHead(302, { Location: to, "Set-Cookie": "sid=; Max-Age=0; Path=/" }).end();
      }

      case "POST /logout/go": {
        const to = s.pendingLogout ?? (await logoutUrl(s));
        sessions.delete(s.id);
        return res.writeHead(303, { Location: to, "Set-Cookie": "sid=; Max-Age=0; Path=/" }).end();
      }

      case "POST /forget":
        delete s.user;
        return redirect(res, "/");

      case "GET /reset":
        delete s.flow;
        return redirect(res, "/", 302);

      default:
        return res.writeHead(404).end("not found");
    }
  } catch (e) {
    console.error(e);
    html(res, layout("Error", `<div class=card><h1>Something went wrong</h1>${pre(e.message)}<a class=btn href="/">Back</a></div>`), 500);
  }
}).listen(PORT, "127.0.0.1", () => console.log(`Demo RP on ${APP}  (issuer ${ISSUER})`));

# OpenIDLab

> **Interactive Step-by-Step OIDC Login Lab with Keycloak**  
> _Authorization Code + PKCE • Live Sequence Diagram • Attack Simulations • Zero npm Dependencies_

OpenIDLab is an interactive teaching demo of **OpenID Connect (OIDC) login** using the **Authorization Code flow with PKCE**.
A Keycloak container acts as the identity provider, and a zero-dependency Node.js app acts as the client (the "relying party")
that can **pause before every request** so an audience can inspect each step live.

> **This is a teaching demo, not production software.** It runs entirely on `localhost` with throwaway
> credentials and is built to make every part of the flow *visible*, not to be deployed or reused as a
> starting template. See [Demo scope](#demo-scope).

---

## Contents

- [Why OIDC, if OAuth 2.0 already exists?](#why-oidc-if-oauth-20-already-exists)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [What's in the box](#whats-in-the-box)
- [The flow](#the-flow)
- [Presenting the demo](#presenting-the-demo)
- [Customizing the demo](#customizing-the-demo)
- [Troubleshooting](#troubleshooting)
- [Demo scope](#demo-scope)

---

## Why OIDC, if OAuth 2.0 already exists?

**OAuth 2.0 is for authorization.** It gives an app an *access token* to call APIs on a user's behalf.
It doesn't define how the app learns **who the user is**, and building login on access tokens alone
led to problems: tokens issued to one app could be replayed against another, and every provider had its own `/me` endpoint.

**OIDC is a thin identity layer on top of OAuth 2.0.** It adds:

| OIDC adds | Purpose |
|---|---|
| `scope=openid` | Turns an OAuth request into a login request |
| **ID token** (signed JWT) | Says who the user is (`sub`), who issued it (`iss`), which app it's for (`aud`), when the user logged in (`auth_time`), and includes a `nonce` against replay |
| Discovery + JWKS | Endpoints and signing keys are published at well-known URLs |
| UserInfo + standard claims | Fields like `email` and `name` are named the same everywhere |
| Logout endpoint | Ends the provider's SSO session |

One login flow returns both tokens: the **ID token** tells the *app* who the user is, and the
**access token** tells *APIs* what the app may do.

---

## Prerequisites

| Tool | Version | Check |
|---|---|---|
| Docker (with Compose) | any recent | `docker compose version` |
| Node.js | **22+** (uses built-in `fetch`, `crypto`, and JWK support) | `node --version` |

The app has no third-party dependencies, so there is no `npm install`. Ports **8080** (Keycloak) and **3000** (demo app) must be free (`127.0.0.1`).

---

## Quick start

```bash
git clone https://github.com/gitApurv/OpenIDLab.git
cd OpenIDLab
docker compose up -d          # starts Keycloak and imports the "demo" realm (~10s after image pull)
node app/server.mjs           # starts the demo app on http://localhost:3000
```

Open **http://localhost:3000** and choose **▶ Sign in, step by step** (or **Sign in normally** to run the same flow without pausing).

| Role | Credentials | Source |
|---|---|---|
| Test user (Alice) | `alice` / `alice123` | [`keycloak/demo-realm.json`](keycloak/demo-realm.json) |
| Keycloak admin console ([localhost:8080/admin](http://localhost:8080/admin)) | `admin` / `admin` | [`docker-compose.yml`](docker-compose.yml) |

Stop everything:

```bash
docker compose down           # then Ctrl+C the Node process
```

Keycloak runs in dev mode with no persistent volume, so each `up` starts fresh from the realm file.

---

## What's in the box

```text
.
├── docker-compose.yml        Keycloak 26.0.7 in dev mode; mounts ./keycloak for realm import
├── keycloak/
│   └── demo-realm.json       Realm "demo": client "demo-app", role "employee", test user Alice
└── app/
    └── server.mjs            The client app: step engine, live SVG sequence diagram, attack demos
```

**Realm `demo`**

| Item | Setting |
|---|---|
| Client | `demo-app`, confidential (`client-secret`), standard flow only |
| PKCE | Required, `S256` |
| Redirect URI | `http://localhost:3000/callback` |
| Post-logout redirect | `http://localhost:3000/` |
| Implicit flow / password grant | Disabled |
| User | `alice`, realm role `employee` |

**App routes**

| Route | Purpose |
|---|---|
| `GET /` | Home page: signed-out or signed-in view |
| `GET /login?mode=step\|auto` | Start a login flow (`step` pauses at each step; `auto` runs straight through) |
| `GET /step`, `POST /step/run`, `POST /step/next` | Render, execute, and advance the current step |
| `POST /step/attack?kind=replay\|tamper` | Run "What if" attack simulations |
| `GET /callback` | Redirect URI registered in Keycloak |
| `GET /logout[?mode=step]`, `POST /logout/go` | RP-initiated logout (preview step or immediate logout) |
| `POST /forget` | Drop only the app session (SSO demo) |
| `GET /reset` | Abandon the current flow and return home |

---

## The flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Demo App
    participant K as Keycloak
    A->>K: GET /.well-known/openid-configuration
    K-->>A: endpoints, jwks_uri
    Note over A: generate state, nonce, PKCE verifier
    A->>B: 302 to Keycloak /auth
    B->>K: GET /auth?scope=openid&state&nonce&code_challenge
    K-->>B: login page (user signs in)
    K->>B: 302 /callback?code&state
    B->>A: GET /callback?code&state
    A->>K: POST /token (code, code_verifier, client secret)
    K-->>A: id_token, access_token, refresh_token
    A->>K: GET /certs (JWKS)
    K-->>A: public keys (JWKS)
    Note over A: verify signature, iss, aud, exp, nonce
    A->>K: GET /userinfo (Bearer access_token)
    K-->>A: profile claims
    A->>B: Set-Cookie: session, 302 /
```

| # | Step | Channel | Key point |
|---|---|---|---|
| 1 | Discovery | back | The app is configured with only the issuer URL |
| 2 | Generate state, nonce & PKCE | local | Only the SHA-256 *challenge* leaves the server; the *verifier* stays |
| 3 | Authorization request | front | `scope=openid` makes it OIDC; the password is typed at Keycloak, never into the app |
| 4 | Callback with authorization code | front | Single-use, short-lived code; `state` must match (CSRF protection) |
| 5 | Token exchange | back | Client secret + PKCE verifier; the browser never sees the tokens |
| 6 | Validate the ID token | back | JWKS RS256 signature, then `iss`, `aud`, `exp`, `nonce` |
| 7 | Call an API with the access token | back | The access token is an API credential: note its `aud` and roles |
| 8 | Create the app session | front | The app sets its own `HttpOnly` cookie; Keycloak keeps an SSO session |

- **Front channel:** passes through the browser, so everything is visible in the address bar and history; never carries secrets.
- **Back channel:** direct server-to-Keycloak request (HTTPS in production; HTTP locally in this demo); where secrets and tokens travel.

---

## Presenting the demo

### Controls

- The blue primary button runs the current step (e.g., **▶ Send discovery request**, **▶ Generate values**), then switches to **Next: \<Step\> →** to advance.
- **→ / Space / Enter** triggers the primary blue button, so a presentation clicker works.
- **Exit** (top right) abandons the flow; **↺ Restart the flow** appears after any error.
- Use a browser window **wider than 980px** so the live sequence diagram sits beside the step details (narrower windows stack it below).

### Suggested 10-minute script

1. **Home page:** "This app stores no passwords." Click **▶ Sign in, step by step**.
2. **Steps 1–2:** discovery, then the three one-time values. Stress that `code_verifier` stays on the server.
3. **Step 3:** walk through the query parameter table, then redirect. Sign in as `alice` (`alice123`) on *Keycloak's* page.
4. **Step 4:** point out that the authorization code is visible in the URL—which is why it must be single-use and useless without the client secret and PKCE verifier.
5. **Step 5:** the back-channel exchange. Optionally trigger **⚡ Attack: replay the same code** (see below).
6. **Step 6:** walk through the ID token validation checks table. Trigger **⚡ Attack: forge a claim in the ID token** to show signature verification failing.
7. **Steps 7–8:** compare the access token's `aud` and roles with the ID token's identity claims, then create the app session.
8. **SSO:** click **Drop app session only (SSO demo)**, sign in again, and show that Keycloak skips the password prompt.
9. **Logout:** click **Log out, step by step** to inspect the `end_session_endpoint` request (with `id_token_hint`) that ends Keycloak's SSO session too.

### "What if" demos

| Where | Button | What the audience sees |
|---|---|---|
| Step 5 | **⚡ Attack: replay the same code** | `400 invalid_grant`: codes are single-use. **Keycloak also revokes the tokens already issued** for that code (RFC 6749 §4.1.2), so Step 7 fails with `401`, while Step 6 still passes because a local signature check cannot see revocation. |
| Step 6 | **⚡ Attack: forge a claim in the ID token** | Payload modified to "Mallory" while keeping the original signature: RS256 verification fails immediately. |
| Signed in | **Drop app session only (SSO demo)** | Next sign-in skips the Keycloak password screen: single sign-on in action. |

### Timing gotchas

Keycloak's defaults are tuned for production users, not presenters who pause to explain each step, so [`keycloak/demo-realm.json`](keycloak/demo-realm.json) stretches them:

| Setting (realm) | Keycloak default | This demo | Affects |
|---|---|---|---|
| `accessCodeLifespan` | 60s | **600s (10 min)** | Time allowed between Step 4 (callback) and Step 5 (exchange) |
| `accessTokenLifespan` | 300s | **1800s (30 min)** | Steps 6 (`exp` check) and 7 (UserInfo) |

Worth pointing out to your audience: these lifetimes are deliberately stretched for speaking pauses. Keycloak's short defaults exist because a short-lived code limits exposure on the front channel.

---

## Customizing the demo

The app and the realm are a matched pair: the constants at the top of [`app/server.mjs`](app/server.mjs) mirror [`keycloak/demo-realm.json`](keycloak/demo-realm.json).

| To change… | Edit | Then |
|---|---|---|
| Step titles, explanations, or order | `STEPS` in [`app/server.mjs`](app/server.mjs) | restart `node app/server.mjs` |
| Attack simulations | `ATTACKS` in [`app/server.mjs`](app/server.mjs) | restart `node app/server.mjs` |
| Issuer, client ID/secret, or port | Constants at top of [`app/server.mjs`](app/server.mjs) | restart `node app/server.mjs` (and sync `demo-realm.json` if needed) |
| Test users, roles, or token timeouts | [`keycloak/demo-realm.json`](keycloak/demo-realm.json) | `docker compose down && docker compose up -d` |
| Login page title | `displayName` in [`keycloak/demo-realm.json`](keycloak/demo-realm.json) | `docker compose down && docker compose up -d` |

The realm JSON is only imported when Keycloak starts from a clean state, so realm edits always require `docker compose down && docker compose up -d`.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `fetch failed` on Step 1 | Keycloak isn't ready yet; wait ~10s after `docker compose up -d` or check `docker compose logs -f keycloak` |
| `EADDRINUSE` / port in use | Something else is using `3000` or `8080` — macOS/Linux: `lsof -iTCP:3000,8080 -sTCP:LISTEN`; Windows PowerShell: `Get-NetTCPConnection -LocalPort 3000,8080` |
| Step 5: `invalid_grant`, "Code not valid" | Code expired (10 min in this realm) or was already used. Click **↺ Restart the flow** |
| Step 7: `401 invalid_token` | Access token expired (30 min in this realm), or was revoked by the Step 5 replay attack. Restart |
| "Unexpected callback" | The Node process restarted mid-flow and lost its in-memory session (`sessions` map). Start over |
| Keycloak skips the password page | Expected: Keycloak's SSO session is still active. Use **Log out** (or **Log out, step by step**) to end it |
| Keycloak asks to update the profile | A custom user is missing `email` / `firstName` / `lastName` in `demo-realm.json` |
| Realm changes not applied | The realm is only imported on startup: run `docker compose down && docker compose up -d` |

---

## Demo scope

This project exists to **teach and demonstrate** the OIDC flow, so it makes deliberate trade-offs that only make sense for local presentations:

| Choice | Why it helps the demo |
|---|---|
| Validation is hand-written (no OIDC library) | Each check (`RS256` signature, `iss`, `aud`, `exp`, `nonce`) is visible on screen |
| Tokens, codes, and the PKCE verifier are displayed | The audience can see exactly what travels on each channel |
| Credentials are committed; Keycloak runs `start-dev` over HTTP | One command starts everything with zero setup |
| Sessions live in memory (`Map`) | Nothing external to install; restarting the app resets state |
| Code and token lifetimes are stretched | The presenter can pause and discuss any step without timeouts |

**Not in scope:** production deployment, TLS/HTTPS termination, real user data, and use as a production starter template. Everything binds to `127.0.0.1`, and all credentials are throwaway demo values.

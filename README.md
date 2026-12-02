# OIDC Login Demo with Keycloak

An interactive teaching demo of **OpenID Connect (OIDC) login** using the **Authorization Code flow with PKCE**.
A Keycloak container acts as the identity provider. A small Node.js app is the client (the "relying party"),
and it can **pause before every request** so an audience can follow the flow one step at a time.

> **This is a teaching demo, not production software.** It runs entirely on `localhost` with throwaway
> credentials and is built to make every part of the flow *visible*, not to be deployed or reused as a
> starting point. See [Demo scope](#demo-scope).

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
| Node.js | **22+** (uses built-in `fetch` and JWK support) | `node --version` |

The app has no dependencies, so there's no `npm install`. Ports **8080** (Keycloak) and **3000** (app) must be free.

---

## Quick start

```bash
docker compose up -d          # start Keycloak; it imports the "demo" realm on boot (~10s)
node app/server.mjs           # start the demo app
```

Open **http://localhost:3000** and choose **▶ Sign in, step by step**.

- **Test user login:** `username` and the `credentials[].value` for user Alice in
  [`keycloak/demo-realm.json`](keycloak/demo-realm.json)
- **Keycloak admin console:** http://localhost:8080/admin, using `KC_BOOTSTRAP_ADMIN_*` from
  [`docker-compose.yml`](docker-compose.yml)

Stop everything:

```bash
docker compose down           # then Ctrl+C the Node process
```

Keycloak keeps no data between runs, so each `up` starts again from the realm file.

---

## What's in the box

```
.
├── docker-compose.yml        Keycloak 26.0.7 in dev mode; mounts ./keycloak for realm import
├── keycloak/
│   └── demo-realm.json       Realm "demo": client "demo-app", role "employee", test user Alice
└── app/
    └── server.mjs            The client app: step engine, sequence diagram, attack demos
```

**Realm `demo`**

| Item | Setting |
|---|---|
| Client | `demo-app`, confidential (client secret), standard flow only |
| PKCE | Required, `S256` |
| Redirect URI | `http://localhost:3000/callback` |
| Post-logout redirect | `http://localhost:3000/` |
| Implicit flow / password grant | Disabled |
| User | `alice`, realm role `employee` |

**App routes**

| Route | Purpose |
|---|---|
| `GET /` | Home page: signed-out or signed-in view |
| `GET /login?mode=step\|auto` | Start a login flow |
| `GET /step`, `POST /step/run`, `POST /step/next` | Show, run and advance the current step |
| `POST /step/attack?kind=replay\|tamper` | "What if" demos |
| `GET /callback` | Redirect URI registered in Keycloak |
| `GET /logout[?mode=step]`, `POST /logout/go` | RP-initiated logout |
| `POST /forget` | Drop only the app session (SSO demo) |
| `GET /reset` | Abandon the current flow |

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
    Note over A: verify signature, iss, aud, exp, nonce
    A->>K: GET /userinfo (Bearer access_token)
    K-->>A: profile claims
    A->>B: Set-Cookie: session, 302 /
```

| # | Step | Channel | Key point |
|---|---|---|---|
| 1 | Discovery | back | The app is configured with only the issuer URL |
| 2 | state, nonce, PKCE | local | Only the SHA-256 *challenge* leaves the server; the *verifier* stays |
| 3 | Authorization request | front | `scope=openid` makes it OIDC; the password is typed at Keycloak, never into the app |
| 4 | Callback | front | Single-use, short-lived code; `state` must match (CSRF) |
| 5 | Token exchange | back | Client secret + PKCE verifier; the browser never sees the tokens |
| 6 | Validate ID token | back | JWKS signature, then `iss`, `aud`, `exp`, `nonce` |
| 7 | Call UserInfo | back | The access token is an API credential: note its `aud` and roles |
| 8 | App session | front | The app uses its own cookie from here on; Keycloak keeps an SSO session |

**Front channel** = through the browser, so visible in the address bar and history; never carries secrets.
**Back channel** = direct server-to-Keycloak HTTPS; where secrets and tokens travel.

---

## Presenting the demo

### Controls

- **▶ Run** executes the current step; **Next →** moves on.
- **→ / Space / Enter** press the blue button, so a presentation clicker works.
- **Exit** (top right) abandons the flow; **↺ Restart** appears after any error.
- Use a browser window **at least ~1000px wide** so the sequence diagram sits beside the content
  (narrower windows stack it below).

### Suggested 10-minute script

1. **Home page:** "This app stores no passwords." Click **Sign in, step by step**.
2. **Steps 1–2:** discovery, then the three one-time values. Stress that the verifier stays on the server.
3. **Step 3:** walk through the parameter table, then redirect. Sign in as Alice on *Keycloak's* page.
4. **Step 4:** the code is in the URL, which is why it must be single-use and useless on its own.
5. **Step 5:** the back-channel exchange. Optionally run **⚡ Replay the same code** (see below).
6. **Step 6:** the checks table. Run **⚡ Forge a claim** to show the signature break.
7. **Steps 7–8:** compare the access token's `aud` with the ID token's, then sign in.
8. **SSO:** click **Drop app session only**, sign in again, and no password is asked.
9. **Logout:** **Log out, step by step** shows the request that ends Keycloak's session too.

### "What if" demos

| Where | Button | What the audience sees |
|---|---|---|
| Step 5 | ⚡ Replay the same code | `400 invalid_grant`: codes are single-use. **Keycloak also revokes the tokens already issued** for that code, so step 7 then fails with `401`, while step 6 still passes (a local signature check can't see revocation). Restart for a clean run. |
| Step 6 | ⚡ Forge a claim | Payload changed to "Mallory", original signature kept: verification fails. |
| Signed in | Drop app session only | Next sign-in skips the password page: single sign-on. |

### Timing gotchas

Keycloak's defaults are tuned for real users, not for presenters who pause to talk, so this realm
**raises them** in [`keycloak/demo-realm.json`](keycloak/demo-realm.json):

| Setting (realm) | Keycloak default | This demo | Affects |
|---|---|---|---|
| `accessCodeLifespan` | 60s | **600s (10 min)** | Time allowed between step 4 (callback) and step 5 (exchange) |
| `accessTokenLifespan` | 300s | **1800s (30 min)** | Steps 6 (`exp` check) and 7 (UserInfo) |

Worth mentioning to the audience: these values are stretched for the demo. Keycloak's short defaults
exist on purpose, because a short-lived code is part of what makes the front channel safe.

---

## Customizing the demo

The app and the realm are a matched pair: the app's settings are constants at the top of
[`app/server.mjs`](app/server.mjs) that mirror [`keycloak/demo-realm.json`](keycloak/demo-realm.json).

| To change… | Edit | Then |
|---|---|---|
| Step titles and explanations | the `STEPS` list in `app/server.mjs` (one entry per step: text, request, run logic, result) | restart the app |
| Attack demos | `ATTACKS` in `app/server.mjs` | restart the app |
| Test users, roles, timeouts | `keycloak/demo-realm.json` | `docker compose down && docker compose up -d` |
| Login page title | `displayName` in `keycloak/demo-realm.json` | `docker compose down && docker compose up -d` |

The realm is only imported when Keycloak starts, so realm edits always need the `down`/`up` cycle.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `fetch failed` on step 1 | Keycloak isn't ready yet; wait ~10s after `docker compose up -d` |
| `EADDRINUSE` / port in use | Something else is on 3000 or 8080: `lsof -iTCP:3000 -sTCP:LISTEN` |
| Step 5: `invalid_grant`, "Code not valid" | Code expired (10 min in this realm) or was already used. Restart |
| Step 7: `401 invalid_token` | Access token expired (30 min in this realm), or revoked by the replay demo. Restart |
| "Unexpected callback" | The app restarted mid-flow and lost its in-memory state. Start over |
| Keycloak skips the password page | Expected: its SSO session is still alive. Use **Log out** to end it |
| Keycloak asks to update the profile | The user is missing `email` / `firstName` / `lastName` in the realm file |
| Realm changes not applied | The realm is only imported on startup: `docker compose down && docker compose up -d` |

---

## Demo scope

This project exists to **show** the OIDC flow, so it makes choices that only make sense on a presenter's laptop:

| Choice | Why it helps the demo |
|---|---|
| Validation is hand-written, no OIDC library | Each check (signature, `iss`, `aud`, `exp`, `nonce`) is visible on screen |
| Tokens, codes and the PKCE verifier are shown on screen | The audience can see exactly what travels where |
| Credentials are committed, Keycloak runs `start-dev` over HTTP | One command starts everything, with no setup |
| Sessions live in memory | Nothing to install; restarting the app resets everything |
| Code and token lifetimes are stretched | The presenter can pause and talk at any step |

**Not in scope:** deployment, hosting, real users or real credentials, and use as a template for an application.
Everything runs on `localhost`, and all credentials are throwaway demo values.

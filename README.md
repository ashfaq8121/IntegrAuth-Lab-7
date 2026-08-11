# integrauth-oidc-rp

A minimal OIDC Relying Party for [IntegrAuth Lab](https://lab.integrauth.com),
built on Cloudflare Workers, for the P7 extension assignment. Implements the
authorization code flow with PKCE and validates the ID token by hand
(no auth library for the core flow) — see `HLD.md` for the sequence diagram
and `DECISIONS.md` for the trade-offs made.

## What it does

- `/` — home page: "Sign in with IntegrAuth Lab", or "Signed in as ..." + logout
- `/login` — starts the flow (PKCE + state + nonce, redirect to the Lab)
- `/callback` — handles the redirect back, exchanges the code, validates the ID token
- `/me` — JSON dump of the signed-in user, for debugging
- `/logout` — clears the session

## Prerequisites

- Node.js 18+
- A Cloudflare account (free tier is fine) for `wrangler dev` / deploy
- A registered client on IntegrAuth Lab (see below — this step is invite-gated)

## 1. Register the client on the Lab

Client registration is invite-gated. Email **akhil@integrauth.com** for an
invite code, then:

1. Sign in to the Lab and go to **Account → Your apps (OIDC clients)**.
2. Click **Register an app**.
3. Client type: **Confidential** (has a secret — this app is a server-side Worker).
4. Grant type: **Authorization Code**.
5. Set the redirect URI to match `OIDC_REDIRECT_URI` below exactly
   (e.g. `http://localhost:8787/callback` for local dev).
6. Copy the `client_id` and `client_secret` shown — **the secret is shown
   only once**; the Lab only stores its hash.

## 2. Configure environment variables

Copy the example file and fill in what you got above:

```bash
cp .dev.vars.example .dev.vars
```

```
OIDC_CLIENT_ID=<from step 1>
OIDC_CLIENT_SECRET=<from step 1, shown once>
SESSION_SECRET=<any long random string, e.g. `openssl rand -base64 32`>
```

`OIDC_ISSUER` and `OIDC_REDIRECT_URI` are set in `wrangler.toml` under
`[vars]` (non-secret) — update `OIDC_REDIRECT_URI` if you're not running on
the default local port.

## 3. Install and run locally

```bash
npm install
npm run dev
```

This starts the Worker at `http://localhost:8787`. Open it, click **Sign in
with IntegrAuth Lab**, and complete the login on the Lab's consent screen.
You should land back on `/` showing your email.

## 4. Run the tests

```bash
npm test
```

These are fully offline: the test suite generates its own ES256 keypair,
signs test JWTs itself, and runs them through the real `validateIdToken`
function — no network access or live Lab connection required. Covers the
happy path plus tampered signature, expired token, wrong issuer, wrong
audience, mismatched nonce, and unknown key ID.

## 5. Deploy (optional)

```bash
npx wrangler secret put OIDC_CLIENT_ID
npx wrangler secret put OIDC_CLIENT_SECRET
npx wrangler secret put SESSION_SECRET
npm run deploy
```

Update `OIDC_REDIRECT_URI` in `wrangler.toml` to your deployed URL, and
update the redirect URI registered on the Lab to match.

## Project layout

```
src/
  index.js    routes: /, /login, /callback, /me, /logout
  oidc.js     discovery, authorize URL, code exchange, manual ID token validation
  crypto.js   PKCE, random tokens, AES-GCM sealed cookies
  cookies.js  cookie header parsing/serialization
test/
  oidc.test.js  offline validateIdToken tests
HLD.md        architecture + Mermaid sequence diagram
DECISIONS.md  design choices and trade-offs
```

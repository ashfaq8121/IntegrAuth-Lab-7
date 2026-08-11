# High-Level Design

## What this is

A minimal OIDC Relying Party running on Cloudflare Workers. It signs a user
in through IntegrAuth Lab's OIDC provider using the authorization code flow
with PKCE, validates the returned ID token by hand (no auth library for the
core flow), and maintains its own encrypted session cookie.

## Components

- **`src/index.js`** — routing and the five HTTP endpoints (`/`, `/login`,
  `/callback`, `/me`, `/logout`).
- **`src/oidc.js`** — the protocol logic: discovery, building the
  `/authorize` URL, exchanging the code at `/oidc/token`, and manually
  validating the ID token against JWKS (signature, `iss`, `aud`, `exp`,
  `nonce`).
- **`src/crypto.js`** — PKCE generation and an AES-GCM "sealed cookie"
  primitive used for both the short-lived flow state and the session.
- **`src/cookies.js`** — plain cookie header parsing/serialization with
  `HttpOnly; Secure; SameSite=Lax` applied by default.

## Why a sealed cookie instead of KV/a database

Workers are stateless per request. Rather than requiring a KV namespace or
external store just to hold `state`/`nonce`/`code_verifier` between
`/login` and `/callback` (or the session between requests), both are kept
in an AES-GCM encrypted, integrity-checked cookie on the client. The
browser can't read or forge the contents; the server is the only party
that can open it. See `DECISIONS.md` for the trade-offs of this approach.

## Sequence diagram

```mermaid
sequenceDiagram
    actor User
    participant RP as Our Worker (RP)
    participant Lab as IntegrAuth Lab (OP)

    User->>RP: GET /login
    RP->>Lab: GET /.well-known/openid-configuration
    Lab-->>RP: endpoints (authorize, token, jwks, userinfo)
    RP->>RP: generate PKCE verifier/challenge, state, nonce
    RP->>RP: seal {state, nonce, verifier} into oidc_flow cookie
    RP-->>User: 302 redirect to /authorize (+ Set-Cookie oidc_flow)

    User->>Lab: GET /authorize?client_id&redirect_uri&code_challenge&state&nonce
    Lab-->>User: consent screen
    User->>Lab: approve
    Lab-->>User: 302 redirect to /callback?code&state

    User->>RP: GET /callback?code&state (cookie: oidc_flow)
    RP->>RP: open oidc_flow cookie, check state matches
    RP->>Lab: POST /oidc/token (code, code_verifier, client_secret)
    Lab-->>RP: access_token, id_token

    RP->>Lab: GET /.well-known/jwks.json
    Lab-->>RP: public keys
    RP->>RP: verify id_token signature (ES256), iss, aud, exp, nonce

    RP->>Lab: GET /oidc/userinfo (Bearer access_token)
    Lab-->>RP: {email, sub, ...}

    RP->>RP: seal session {sub, email} into session cookie
    RP-->>User: 302 redirect to / (+ Set-Cookie session, clear oidc_flow)

    User->>RP: GET /
    RP-->>User: "Signed in as ..."
```

## Failure paths

- Missing/expired `oidc_flow` cookie at `/callback` → user re-starts login.
- `state` in the callback query string doesn't match the sealed cookie →
  400, flow cookie cleared, no token exchange attempted.
- Any ID token validation failure (bad signature, wrong `iss`/`aud`,
  expired, `nonce` mismatch, unknown `kid`) → 400, no session is created.
- Token exchange or userinfo call fails → 400, no session is created.

In every failure case above, no session cookie is ever set - a partially
completed or tampered flow never results in a signed-in state.

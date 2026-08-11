# Decisions

## Sealed cookies instead of KV for flow/session state

**What:** `state`, `nonce`, and the PKCE `code_verifier` are stored between
`/login` and `/callback` in an AES-GCM encrypted cookie (`oidc_flow`),
rather than in Workers KV or Durable Objects keyed by a session ID. The
post-login session works the same way.

**Why:** This assignment's grading and local dev shouldn't require
provisioning a KV namespace just to run the flow. A sealed cookie gives us
the same guarantees that matter here - the client can't read or forge the
contents (AES-GCM's auth tag causes decryption to fail on any tampering) -
without external state.

**Trade-off:** Sessions can't be revoked server-side (no "log out this
device" from an admin panel) since there's no server-side session table -
revocation is just "cookie expires or is cleared." For a small demo RP
that's an acceptable trade; a production system with revocation
requirements would want server-side session storage instead, using the
cookie only as an opaque session ID.

## client_secret_post over HTTP Basic

**What:** The code exchange sends `client_secret` as a form field rather
than an `Authorization: Basic` header.

**Why:** Both are permitted by the assignment and by the OIDC spec.
`client_secret_post` keeps everything in one place (the form body) which
made the code path in `oidc.js` slightly simpler to read and test. Either
is equally secure over TLS; this was a readability call, not a security
one.

## No JWT/auth library for the core flow

**What:** PKCE generation, JWT decoding, and ES256 signature verification
are all hand-rolled on top of Web Crypto, per the assignment's explicit
requirement.

**Why it's feasible without a library:** Web Crypto's ECDSA operations
already use the raw `r || s` signature format that JOSE/JWT uses - so no
DER conversion step was needed, which is usually the fiddliest part of
hand-rolling JWT verification. This made "no library" a reasonable ask
rather than a trap.

**Trade-off:** This implementation only supports `ES256`. A general-purpose
RP would need to support whatever algorithms `jwks_uri` actually publishes
and handle key rollover (multiple `kid`s, `alg` fallback) - out of scope
here, but noted as a real gap if this were reused past the assignment.

## Discovery is cached in-memory, not persisted

**What:** `discover()` in `oidc.js` caches the OIDC configuration for the
lifetime of a single Worker isolate, not across isolates or requests.

**Why:** Workers isolates are short-lived and this avoids repeated
`/.well-known/openid-configuration` fetches within a burst of requests,
without adding a persistence layer for something that rarely changes and
is cheap to re-fetch on a cold start.

## Errors fail closed

**What:** Every failure branch in `/callback` (state mismatch, token
exchange failure, ID token validation failure, userinfo failure) returns
an error page and never sets the session cookie.

**Why:** The whole point of manual validation is that a login is only
trusted once every check passes. A "mostly working" login that still signs
the user in on a validation failure would defeat the assignment's purpose.

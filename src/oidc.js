// oidc.js
// The actual OIDC Relying Party logic. Per the assignment, the CORE flow
// (discovery, PKCE, code exchange, ID token validation) uses no auth
// library - just fetch + Web Crypto. JSON parsing/base64 are the only
// "helpers" leaned on.

import { base64urlToBytes } from "./crypto.js";

// --- Discovery -------------------------------------------------------

let discoveryCache = null; // simple in-memory cache per Worker isolate

export async function discover(issuer) {
  if (discoveryCache && discoveryCache.issuer === issuer) return discoveryCache.config;
  const res = await fetch(`${issuer}/.well-known/openid-configuration`);
  if (!res.ok) throw new Error(`discovery failed: ${res.status}`);
  const config = await res.json();
  discoveryCache = { issuer, config };
  return config;
}

// --- Step 1: build the /authorize redirect ---------------------------

export function buildAuthorizeUrl(authorizationEndpoint, params) {
  const url = new URL(authorizationEndpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", params.client_id);
  url.searchParams.set("redirect_uri", params.redirect_uri);
  url.searchParams.set("scope", params.scope || "openid email");
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("code_challenge", params.code_challenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

// --- Step 2: exchange the code for tokens -----------------------------

export async function exchangeCode(tokenEndpoint, params) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirect_uri,
    client_id: params.client_id,
    code_verifier: params.code_verifier,
  });

  // client_secret_post: secret goes in the form body. (HTTP Basic is the
  // other option the assignment allows - swap this for an Authorization
  // header + omit client_secret from the body if you'd rather use that.)
  body.set("client_secret", params.client_secret);

  const res = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(`token exchange failed: ${res.status} ${JSON.stringify(data)}`);
  }
  return data; // { access_token, id_token, token_type, expires_in, ... }
}

// --- Step 3: validate the ID token ourselves --------------------------

function decodeJwtParts(idToken) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("malformed JWT");
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(new TextDecoder().decode(base64urlToBytes(headerB64)));
  const payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(payloadB64)));
  const signature = base64urlToBytes(sigB64);
  const signedData = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  return { header, payload, signature, signedData };
}

async function importJwk(jwk) {
  // ES256 = ECDSA over P-256 with SHA-256. Web Crypto's ECDSA signature
  // format (r||s concatenated) is the same as JOSE's, so no DER conversion
  // is needed - this is one of the few places raw JWT bytes and Web Crypto
  // line up without extra glue code.
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

/**
 * Validate an ID token against the issuer's JWKS, by hand:
 *  - signature (ES256 / P-256)
 *  - iss, aud, exp
 *  - nonce matches what we sent at /authorize
 *
 * Throws with a specific reason on any failure; never returns a token
 * we haven't fully checked.
 */
export async function validateIdToken(idToken, { jwks, issuer, audience, nonce }) {
  const { header, payload, signature, signedData } = decodeJwtParts(idToken);

  if (header.alg !== "ES256") throw new Error(`unexpected alg: ${header.alg}`);

  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("no matching JWKS key for kid");

  const key = await importJwk(jwk);
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signature,
    signedData
  );
  if (!valid) throw new Error("signature verification failed");

  if (payload.iss !== issuer) throw new Error(`iss mismatch: ${payload.iss}`);

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(audience)) throw new Error(`aud mismatch: ${payload.aud}`);

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || nowSeconds >= payload.exp) {
    throw new Error("token expired");
  }

  if (payload.nonce !== nonce) throw new Error("nonce mismatch");

  return payload; // caller trusts this now - every check above passed
}

// --- Step 4: fetch the user's profile ---------------------------------

export async function fetchUserinfo(userinfoEndpoint, accessToken) {
  const res = await fetch(userinfoEndpoint, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) throw new Error(`userinfo failed: ${res.status}`);
  return res.json();
}

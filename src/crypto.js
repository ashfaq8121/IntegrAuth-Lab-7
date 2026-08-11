// crypto.js
// Low-level crypto helpers built directly on the Web Crypto API available
// in the Workers runtime. Deliberately dependency-free: PKCE generation,
// random state/nonce, and an AES-GCM "sealed cookie" primitive we use for
// both the short-lived OIDC flow cookie and the long-lived session cookie.

function base64url(bytes) {
  let str = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return str.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlToBytes(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// Random URL-safe string, e.g. for state / nonce / PKCE verifier.
export function randomToken(byteLength = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return base64url(bytes);
}

// PKCE S256: code_verifier is a random string; code_challenge is
// base64url(SHA-256(code_verifier)).
export async function generatePkce() {
  const code_verifier = randomToken(32);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code_verifier));
  const code_challenge = base64url(digest);
  return { code_verifier, code_challenge, code_challenge_method: "S256" };
}

async function deriveAesKey(secret) {
  // SESSION_SECRET is an arbitrary string; hash it down to a 256-bit AES key.
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

// Seal a JSON-serializable payload into an opaque, tamper-proof string
// suitable for a cookie value. AES-GCM gives us confidentiality AND
// integrity (auth tag) in one step, so a client can't read or edit it.
export async function sealCookie(secret, payload) {
  const key = await deriveAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return `${base64url(iv)}.${base64url(ciphertext)}`;
}

// Inverse of sealCookie. Returns null (never throws) if the cookie is
// missing, malformed, expired, or fails the AES-GCM auth tag check -
// callers should treat all of those as "no valid session/flow state".
export async function openCookie(secret, sealed) {
  try {
    const [ivPart, ctPart] = sealed.split(".");
    if (!ivPart || !ctPart) return null;
    const key = await deriveAesKey(secret);
    const iv = base64urlToBytes(ivPart);
    const ciphertext = base64urlToBytes(ctPart);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    // Decrypt/auth-tag failure, bad JSON, whatever - all just mean "invalid".
    return null;
  }
}

export { base64url, base64urlToBytes };

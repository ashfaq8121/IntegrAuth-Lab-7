// oidc.test.js
// Fully offline: we generate our own ES256 keypair, sign test JWTs
// ourselves, and feed them through the *real* validateIdToken function.
// No network calls, no live Lab required to run this suite.

import { describe, it, expect, beforeAll } from "vitest";
import { validateIdToken } from "../src/oidc.js";

function base64url(bytes) {
  let str = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return str.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function encodeJson(obj) {
  return base64url(new TextEncoder().encode(JSON.stringify(obj)));
}

const ISSUER = "https://lab.integrauth.com";
const AUDIENCE = "test-client-id";
const NONCE = "test-nonce-123";

let privateKey, jwks, kid;

async function signToken(payloadOverrides = {}, { badSignature = false, kidOverride } = {}) {
  const header = { alg: "ES256", typ: "JWT", kid: kidOverride ?? kid };
  const payload = {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "user-123",
    email: "test@example.com",
    nonce: NONCE,
    exp: Math.floor(Date.now() / 1000) + 300, // 5 min from now
    iat: Math.floor(Date.now() / 1000),
    ...payloadOverrides,
  };

  const headerB64 = encodeJson(header);
  const payloadB64 = encodeJson(payload);
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);

  let signature;
  if (badSignature) {
    signature = crypto.getRandomValues(new Uint8Array(64));
  } else {
    signature = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signingInput)
    );
  }

  return `${headerB64}.${payloadB64}.${base64url(signature)}`;
}

beforeAll(async () => {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  privateKey = keyPair.privateKey;
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  kid = "test-key-1";
  jwks = { keys: [{ ...publicJwk, kid, use: "sig", alg: "ES256" }] };
});

describe("validateIdToken - happy path", () => {
  it("accepts a correctly signed, fresh token with matching claims", async () => {
    const token = await signToken();
    const payload = await validateIdToken(token, {
      jwks,
      issuer: ISSUER,
      audience: AUDIENCE,
      nonce: NONCE,
    });
    expect(payload.sub).toBe("user-123");
    expect(payload.email).toBe("test@example.com");
  });
});

describe("validateIdToken - rejections", () => {
  it("rejects a tampered signature", async () => {
    const token = await signToken({}, { badSignature: true });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/signature/i);
  });

  it("rejects an expired token", async () => {
    const token = await signToken({ exp: Math.floor(Date.now() / 1000) - 60 });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/expired/i);
  });

  it("rejects a wrong issuer", async () => {
    const token = await signToken({ iss: "https://evil.example.com" });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/iss mismatch/i);
  });

  it("rejects a wrong audience", async () => {
    const token = await signToken({ aud: "some-other-client" });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/aud mismatch/i);
  });

  it("rejects a mismatched nonce (replay protection)", async () => {
    const token = await signToken({ nonce: "different-nonce" });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/nonce mismatch/i);
  });

  it("rejects an unknown kid not present in JWKS", async () => {
    const token = await signToken({}, { kidOverride: "some-other-key" });
    await expect(
      validateIdToken(token, { jwks, issuer: ISSUER, audience: AUDIENCE, nonce: NONCE })
    ).rejects.toThrow(/no matching JWKS key/i);
  });
});

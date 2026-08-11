var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// .wrangler/tmp/bundle-FFhpzz/strip-cf-connecting-ip-header.js
function stripCfConnectingIPHeader(input, init) {
  const request = new Request(input, init);
  request.headers.delete("CF-Connecting-IP");
  return request;
}
__name(stripCfConnectingIPHeader, "stripCfConnectingIPHeader");
globalThis.fetch = new Proxy(globalThis.fetch, {
  apply(target, thisArg, argArray) {
    return Reflect.apply(target, thisArg, [
      stripCfConnectingIPHeader.apply(null, argArray)
    ]);
  }
});

// src/crypto.js
function base64url(bytes) {
  let str = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return str.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
__name(base64url, "base64url");
function base64urlToBytes(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++)
    bytes[i] = bin.charCodeAt(i);
  return bytes;
}
__name(base64urlToBytes, "base64urlToBytes");
function randomToken(byteLength = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return base64url(bytes);
}
__name(randomToken, "randomToken");
async function generatePkce() {
  const code_verifier = randomToken(32);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code_verifier));
  const code_challenge = base64url(digest);
  return { code_verifier, code_challenge, code_challenge_method: "S256" };
}
__name(generatePkce, "generatePkce");
async function deriveAesKey(secret) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
__name(deriveAesKey, "deriveAesKey");
async function sealCookie(secret, payload) {
  const key = await deriveAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return `${base64url(iv)}.${base64url(ciphertext)}`;
}
__name(sealCookie, "sealCookie");
async function openCookie(secret, sealed) {
  try {
    const [ivPart, ctPart] = sealed.split(".");
    if (!ivPart || !ctPart)
      return null;
    const key = await deriveAesKey(secret);
    const iv = base64urlToBytes(ivPart);
    const ciphertext = base64urlToBytes(ctPart);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    if (payload.exp && Date.now() > payload.exp)
      return null;
    return payload;
  } catch {
    return null;
  }
}
__name(openCookie, "openCookie");

// src/oidc.js
var discoveryCache = null;
async function discover(issuer) {
  if (discoveryCache && discoveryCache.issuer === issuer)
    return discoveryCache.config;
  const res = await fetch(`${issuer}/.well-known/openid-configuration`);
  if (!res.ok)
    throw new Error(`discovery failed: ${res.status}`);
  const config = await res.json();
  discoveryCache = { issuer, config };
  return config;
}
__name(discover, "discover");
function buildAuthorizeUrl(authorizationEndpoint, params) {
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
__name(buildAuthorizeUrl, "buildAuthorizeUrl");
async function exchangeCode(tokenEndpoint, params) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirect_uri,
    client_id: params.client_id,
    code_verifier: params.code_verifier
  });
  body.set("client_secret", params.client_secret);
  const res = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString()
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(`token exchange failed: ${res.status} ${JSON.stringify(data)}`);
  }
  return data;
}
__name(exchangeCode, "exchangeCode");
function decodeJwtParts(idToken) {
  const parts = idToken.split(".");
  if (parts.length !== 3)
    throw new Error("malformed JWT");
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(new TextDecoder().decode(base64urlToBytes(headerB64)));
  const payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(payloadB64)));
  const signature = base64urlToBytes(sigB64);
  const signedData = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  return { header, payload, signature, signedData };
}
__name(decodeJwtParts, "decodeJwtParts");
async function importJwk(jwk) {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}
__name(importJwk, "importJwk");
async function validateIdToken(idToken, { jwks, issuer, audience, nonce }) {
  const { header, payload, signature, signedData } = decodeJwtParts(idToken);
  if (header.alg !== "ES256")
    throw new Error(`unexpected alg: ${header.alg}`);
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk)
    throw new Error("no matching JWKS key for kid");
  const key = await importJwk(jwk);
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signature,
    signedData
  );
  if (!valid)
    throw new Error("signature verification failed");
  if (payload.iss !== issuer)
    throw new Error(`iss mismatch: ${payload.iss}`);
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(audience))
    throw new Error(`aud mismatch: ${payload.aud}`);
  const nowSeconds = Math.floor(Date.now() / 1e3);
  if (typeof payload.exp !== "number" || nowSeconds >= payload.exp) {
    throw new Error("token expired");
  }
  if (payload.nonce !== nonce)
    throw new Error("nonce mismatch");
  return payload;
}
__name(validateIdToken, "validateIdToken");
async function fetchUserinfo(userinfoEndpoint, accessToken) {
  const res = await fetch(userinfoEndpoint, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });
  if (!res.ok)
    throw new Error(`userinfo failed: ${res.status}`);
  return res.json();
}
__name(fetchUserinfo, "fetchUserinfo");

// src/cookies.js
function parseCookies(request) {
  const header = request.headers.get("Cookie") || "";
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1)
      continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name)
      out[name] = decodeURIComponent(value);
  }
  return out;
}
__name(parseCookies, "parseCookies");
function serializeCookie(name, value, { maxAgeSeconds, path = "/" } = {}) {
  let cookie = `${name}=${encodeURIComponent(value)}; Path=${path}; HttpOnly; Secure; SameSite=Lax`;
  if (typeof maxAgeSeconds === "number")
    cookie += `; Max-Age=${maxAgeSeconds}`;
  return cookie;
}
__name(serializeCookie, "serializeCookie");

// src/index.js
var FLOW_COOKIE = "oidc_flow";
var SESSION_COOKIE = "session";
var FLOW_TTL_SECONDS = 10 * 60;
var SESSION_TTL_SECONDS = 60 * 60;
function html(body) {
  return new Response(
    `<!doctype html><html><head><meta charset="utf-8"><title>IntegrAuth RP demo</title>
     <style>body{font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto;padding:0 1rem}
     a.button{display:inline-block;background:#4f46e5;color:#fff;padding:.6rem 1.2rem;border-radius:.4rem;text-decoration:none}
     code{background:#f3f4f6;padding:.1rem .3rem;border-radius:.3rem}</style></head>
     <body>${body}</body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } }
  );
}
__name(html, "html");
async function handleHome(request, env) {
  const cookies = parseCookies(request);
  const session = cookies[SESSION_COOKIE] && await openCookie(env.SESSION_SECRET, cookies[SESSION_COOKIE]);
  if (session?.email) {
    return html(`
      <h1>IntegrAuth OIDC RP demo</h1>
      <p>Signed in as <strong>${session.email}</strong></p>
      <p><a href="/me">/me</a> \xB7 <a href="/logout">Log out</a></p>
    `);
  }
  return html(`
    <h1>IntegrAuth OIDC RP demo</h1>
    <p>Minimal relying party for the IntegrAuth Lab assignment (P7).</p>
    <p><a class="button" href="/login">Sign in with IntegrAuth Lab</a></p>
  `);
}
__name(handleHome, "handleHome");
async function handleLogin(request, env) {
  const config = await discover(env.OIDC_ISSUER);
  const { code_verifier, code_challenge } = await generatePkce();
  const state = randomToken(16);
  const nonce = randomToken(16);
  const authorizeUrl = buildAuthorizeUrl(config.authorization_endpoint, {
    client_id: env.OIDC_CLIENT_ID,
    redirect_uri: env.OIDC_REDIRECT_URI,
    scope: "openid email",
    state,
    nonce,
    code_challenge
  });
  const flowCookie = await sealCookie(env.SESSION_SECRET, {
    state,
    nonce,
    code_verifier,
    exp: Date.now() + FLOW_TTL_SECONDS * 1e3
  });
  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizeUrl,
      "Set-Cookie": serializeCookie(FLOW_COOKIE, flowCookie, { maxAgeSeconds: FLOW_TTL_SECONDS })
    }
  });
}
__name(handleLogin, "handleLogin");
async function handleCallback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  const error = url.searchParams.get("error");
  if (error) {
    return html(`<h1>Login failed</h1><p>${error}: ${url.searchParams.get("error_description") || ""}</p>`);
  }
  const cookies = parseCookies(request);
  const flow = cookies[FLOW_COOKIE] && await openCookie(env.SESSION_SECRET, cookies[FLOW_COOKIE]);
  const clearFlow = serializeCookie(FLOW_COOKIE, "", { maxAgeSeconds: 0 });
  if (!flow) {
    return html(`<h1>Login failed</h1><p>Missing or expired flow state. Please try again.</p>`);
  }
  if (!code || returnedState !== flow.state) {
    return new Response(html_string("Login failed", "state mismatch or missing code"), {
      status: 400,
      headers: { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": clearFlow }
    });
  }
  try {
    const config = await discover(env.OIDC_ISSUER);
    const tokens = await exchangeCode(config.token_endpoint, {
      code,
      redirect_uri: env.OIDC_REDIRECT_URI,
      client_id: env.OIDC_CLIENT_ID,
      client_secret: env.OIDC_CLIENT_SECRET,
      code_verifier: flow.code_verifier
    });
    const jwksRes = await fetch(config.jwks_uri);
    const jwks = await jwksRes.json();
    const idTokenPayload = await validateIdToken(tokens.id_token, {
      jwks,
      issuer: config.issuer,
      audience: env.OIDC_CLIENT_ID,
      nonce: flow.nonce
    });
    const userinfo = await fetchUserinfo(config.userinfo_endpoint, tokens.access_token);
    const session = await sealCookie(env.SESSION_SECRET, {
      sub: idTokenPayload.sub,
      email: userinfo.email || idTokenPayload.email,
      access_token: tokens.access_token,
      exp: Date.now() + SESSION_TTL_SECONDS * 1e3
    });
    const headers = new Headers({ Location: "/" });
    headers.append("Set-Cookie", serializeCookie(SESSION_COOKIE, session, { maxAgeSeconds: SESSION_TTL_SECONDS }));
    headers.append("Set-Cookie", clearFlow);
    return new Response(null, { status: 302, headers });
  } catch (err) {
    return new Response(html_string("Login failed", String(err.message || err)), {
      status: 400,
      headers: { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": clearFlow }
    });
  }
}
__name(handleCallback, "handleCallback");
function html_string(title, message) {
  return `<!doctype html><html><body style="font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto">
  <h1>${title}</h1><p>${message}</p><p><a href="/login">Try again</a></p></body></html>`;
}
__name(html_string, "html_string");
async function handleMe(request, env) {
  const cookies = parseCookies(request);
  const session = cookies[SESSION_COOKIE] && await openCookie(env.SESSION_SECRET, cookies[SESSION_COOKIE]);
  if (!session)
    return new Response(JSON.stringify({ error: "not signed in" }), { status: 401 });
  return new Response(JSON.stringify({ sub: session.sub, email: session.email }, null, 2), {
    headers: { "Content-Type": "application/json" }
  });
}
__name(handleMe, "handleMe");
async function handleLogout() {
  return new Response(null, {
    status: 302,
    headers: {
      Location: "/",
      "Set-Cookie": serializeCookie(SESSION_COOKIE, "", { maxAgeSeconds: 0 })
    }
  });
}
__name(handleLogout, "handleLogout");
var src_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      switch (url.pathname) {
        case "/":
          return handleHome(request, env);
        case "/login":
          return handleLogin(request, env);
        case "/callback":
          return handleCallback(request, env);
        case "/me":
          return handleMe(request, env);
        case "/logout":
          return handleLogout();
        default:
          return new Response("Not found", { status: 404 });
      }
    } catch (err) {
      return new Response(`Internal error: ${err.message}`, { status: 500 });
    }
  }
};

// node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;

// node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError(e.cause)
  };
}
__name(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError(e);
    return Response.json(error, {
      status: 500,
      headers: { "MF-Experimental-Error-Stack": "true" }
    });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;

// .wrangler/tmp/bundle-FFhpzz/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = src_default;

// node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");

// .wrangler/tmp/bundle-FFhpzz/middleware-loader.entry.ts
var __Facade_ScheduledController__ = class {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof __Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
__name(__Facade_ScheduledController__, "__Facade_ScheduledController__");
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = (request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    };
    #dispatcher = (type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    };
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;
export {
  __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default as default
};
//# sourceMappingURL=index.js.map

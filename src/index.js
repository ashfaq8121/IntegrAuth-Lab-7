// index.js
// The whole app. Five routes, on purpose - this Worker's only job is to
// demonstrate a correct, self-validated OIDC login end to end.
//
//   GET  /          Home page - "Sign in" button, or "Signed in as ..." + logout
//   GET  /login      Starts the flow: PKCE + state + nonce, redirect to /authorize
//   GET  /callback    Handles the redirect back: exchanges code, validates ID token
//   GET  /me         JSON dump of the signed-in user (debug helper)
//   GET  /logout      Clears the session cookie

import { discover, buildAuthorizeUrl, exchangeCode, validateIdToken, fetchUserinfo } from "./oidc.js";
import { generatePkce, randomToken, sealCookie, openCookie } from "./crypto.js";
import { parseCookies, serializeCookie } from "./cookies.js";

const FLOW_COOKIE = "oidc_flow";
const SESSION_COOKIE = "session";
const FLOW_TTL_SECONDS = 10 * 60; // the code itself is single-use/60s; this is just our local wrapper's shelf life
const SESSION_TTL_SECONDS = 60 * 60; // 1 hour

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

async function handleHome(request, env) {
  const cookies = parseCookies(request);
  const session = cookies[SESSION_COOKIE] && (await openCookie(env.SESSION_SECRET, cookies[SESSION_COOKIE]));

  if (session?.email) {
    return html(`
      <h1>IntegrAuth OIDC RP demo</h1>
      <p>Signed in as <strong>${session.email}</strong></p>
      <p><a href="/me">/me</a> · <a href="/logout">Log out</a></p>
    `);
  }
  return html(`
    <h1>IntegrAuth OIDC RP demo</h1>
    <p>Minimal relying party for the IntegrAuth Lab assignment (P7).</p>
    <p><a class="button" href="/login">Sign in with IntegrAuth Lab</a></p>
  `);
}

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
    code_challenge,
  });

  // state/nonce/verifier only ever live server-side, sealed in this cookie -
  // the browser can't read or forge them, and they're single-use (consumed
  // and the cookie cleared in /callback).
  const flowCookie = await sealCookie(env.SESSION_SECRET, {
    state,
    nonce,
    code_verifier,
    exp: Date.now() + FLOW_TTL_SECONDS * 1000,
  });

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizeUrl,
      "Set-Cookie": serializeCookie(FLOW_COOKIE, flowCookie, { maxAgeSeconds: FLOW_TTL_SECONDS }),
    },
  });
}

async function handleCallback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  const error = url.searchParams.get("error");

  if (error) {
    return html(`<h1>Login failed</h1><p>${error}: ${url.searchParams.get("error_description") || ""}</p>`);
  }

  const cookies = parseCookies(request);
  const flow = cookies[FLOW_COOKIE] && (await openCookie(env.SESSION_SECRET, cookies[FLOW_COOKIE]));

  // Clear the flow cookie regardless of outcome - it's single-use.
  const clearFlow = serializeCookie(FLOW_COOKIE, "", { maxAgeSeconds: 0 });

  if (!flow) {
    return html(`<h1>Login failed</h1><p>Missing or expired flow state. Please try again.</p>`, );
  }
  if (!code || returnedState !== flow.state) {
    return new Response(html_string("Login failed", "state mismatch or missing code"), {
      status: 400,
      headers: { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": clearFlow },
    });
  }

  try {
    const config = await discover(env.OIDC_ISSUER);

    const tokens = await exchangeCode(config.token_endpoint, {
      code,
      redirect_uri: env.OIDC_REDIRECT_URI,
      client_id: env.OIDC_CLIENT_ID,
      client_secret: env.OIDC_CLIENT_SECRET,
      code_verifier: flow.code_verifier,
    });

    const jwksRes = await fetch(config.jwks_uri);
    const jwks = await jwksRes.json();

    const idTokenPayload = await validateIdToken(tokens.id_token, {
      jwks,
      issuer: config.issuer,
      audience: env.OIDC_CLIENT_ID,
      nonce: flow.nonce,
    });

    const userinfo = await fetchUserinfo(config.userinfo_endpoint, tokens.access_token);

    const session = await sealCookie(env.SESSION_SECRET, {
      sub: idTokenPayload.sub,
      email: userinfo.email || idTokenPayload.email,
      access_token: tokens.access_token,
      exp: Date.now() + SESSION_TTL_SECONDS * 1000,
    });

    // IMPORTANT: two cookies means two Set-Cookie headers - you cannot join
    // them into one comma-separated value (that's valid for most headers,
    // but Set-Cookie is a special case; commas are also legal inside a
    // cookie's own Expires date, so a joined string is ambiguous and gets
    // dropped or mis-parsed by browsers). Headers.append() is what actually
    // emits two separate Set-Cookie lines on the wire.
    const headers = new Headers({ Location: "/" });
    headers.append("Set-Cookie", serializeCookie(SESSION_COOKIE, session, { maxAgeSeconds: SESSION_TTL_SECONDS }));
    headers.append("Set-Cookie", clearFlow);

    return new Response(null, { status: 302, headers });
  } catch (err) {
    return new Response(html_string("Login failed", String(err.message || err)), {
      status: 400,
      headers: { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": clearFlow },
    });
  }
}

function html_string(title, message) {
  return `<!doctype html><html><body style="font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto">
  <h1>${title}</h1><p>${message}</p><p><a href="/login">Try again</a></p></body></html>`;
}

async function handleMe(request, env) {
  const cookies = parseCookies(request);
  const session = cookies[SESSION_COOKIE] && (await openCookie(env.SESSION_SECRET, cookies[SESSION_COOKIE]));
  if (!session) return new Response(JSON.stringify({ error: "not signed in" }), { status: 401 });
  return new Response(JSON.stringify({ sub: session.sub, email: session.email }, null, 2), {
    headers: { "Content-Type": "application/json" },
  });
}

async function handleLogout() {
  return new Response(null, {
    status: 302,
    headers: {
      Location: "/",
      "Set-Cookie": serializeCookie(SESSION_COOKIE, "", { maxAgeSeconds: 0 }),
    },
  });
}

export default {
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
  },
};
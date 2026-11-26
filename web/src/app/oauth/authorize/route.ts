// OAuth authorization endpoint + consent page for the MCP connector.
//
// Stays BEHIND Cloudflare Access, so reaching it means the person has signed
// in the usual way. It still verifies the Access JWT rather than trusting the
// email header, because this is where credentials get minted.
//
// GET shows the consent page; POST (from that page only — the Origin must be
// ours) records the decision and redirects back to the client.

import { getDb } from "@/lib/db";
import { verifyAccessEmail } from "@/lib/mcp/access-jwt";
import {
  checkAuthorizeRequest,
  issueCode,
  issuerFor,
  redirectWith,
  type AuthorizeParams,
  type OAuthClient,
} from "@/lib/mcp/oauth";

const PARAM_KEYS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "code_challenge",
  "code_challenge_method",
  "scope",
  "resource",
] as const;

const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  // A consent button must never be clickable inside someone else's frame.
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "frame-ancestors 'none'; form-action 'self' https: http://localhost:* http://127.0.0.1:*",
  // Not "no-referrer": that makes browsers send `Origin: null` on the form
  // POST, which the same-origin check below would reject.
  "Referrer-Policy": "same-origin",
};

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function page(title: string, inner: string, status = 200): Response {
  const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · Orange Inbox</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         background:#fafafa; color:#171717; }
  @media (prefers-color-scheme: dark) { body { background:#0a0a0a; color:#f5f5f5; } .card { background:#171717 !important; border-color:#262626 !important; } .muted { color:#a3a3a3 !important; } .secondary { background:transparent !important; color:inherit !important; border-color:#404040 !important; } }
  .card { width:100%; max-width:420px; margin:24px; padding:28px; border:1px solid #e5e5e5; border-radius:14px; background:#fff; }
  .brand { display:flex; align-items:center; gap:8px; font-weight:600; color:#f38020; margin-bottom:18px; }
  .dot { width:10px; height:10px; border-radius:50%; background:#f38020; }
  h1 { font-size:19px; margin:0 0 10px; line-height:1.35; }
  p, li { font-size:14px; line-height:1.55; }
  .muted { color:#525252; }
  ul { padding-left:18px; margin:10px 0 18px; }
  .who { font-size:13px; padding:10px 12px; border-radius:8px; background:rgba(243,128,32,.08); margin:14px 0; }
  .row { display:flex; gap:10px; margin-top:20px; }
  button { flex:1; padding:10px 14px; border-radius:8px; font-size:14px; font-weight:600; cursor:pointer; border:1px solid #f38020; }
  .primary { background:#f38020; color:#fff; }
  .secondary { background:#fff; color:#171717; border-color:#d4d4d4; }
  code { font-size:12px; word-break:break-all; }
</style></head>
<body><main class="card"><div class="brand"><span class="dot"></span>Orange Inbox</div>${inner}</main></body></html>`;
  return new Response(html, { status, headers: PAGE_HEADERS });
}

function errorPage(message: string, status = 400): Response {
  return page("Can't connect", `<h1>Can't connect this app</h1><p class="muted">${esc(message)}</p>`, status);
}

async function resolveUser(req: Request): Promise<{ id: string; email: string } | null> {
  const email = await verifyAccessEmail(req);
  if (!email) return null;
  const row = await getDb()
    .prepare("SELECT id, email FROM users WHERE email = ?")
    .bind(email)
    .first<{ id: string; email: string }>();
  return row ?? null;
}

function consentPage(client: OAuthClient, p: AuthorizeParams, email: string): Response {
  const redirectHost = new URL(p.redirectUri).host;
  const appName = client.name ?? redirectHost;
  const hidden = (
    [
      ["response_type", "code"],
      ["client_id", p.clientId],
      ["redirect_uri", p.redirectUri],
      ["state", p.state],
      ["code_challenge", p.codeChallenge],
      ["code_challenge_method", "S256"],
      ["scope", p.scope],
      ["resource", p.resource],
    ] as const
  )
    .filter(([, v]) => v !== null && v !== undefined)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${esc(String(v))}">`)
    .join("");
  return page(
    "Connect",
    `<h1>Allow <strong>${esc(appName)}</strong> to use your Orange Inbox?</h1>
     <p class="muted">It will be able to, on every mailbox you can access:</p>
     <ul>
       <li>read and search your email</li>
       <li>send email and save drafts as you</li>
       <li>archive, star and mark threads read or unread</li>
     </ul>
     <div class="who">Signed in as <strong>${esc(email)}</strong><br>
       <span class="muted">Sends you back to <code>${esc(redirectHost)}</code></span></div>
     <p class="muted" style="font-size:12px">Only allow apps you added yourself. The app's name is what it reported about itself.</p>
     <form method="post" action="/oauth/authorize">${hidden}
       <div class="row">
         <button class="secondary" type="submit" name="decision" value="deny">Cancel</button>
         <button class="primary" type="submit" name="decision" value="allow">Allow</button>
       </div>
     </form>`,
  );
}

// Origin must be ours. Some browsers send `Origin: null` under strict
// referrer settings; then fall back to Sec-Fetch-Site, which page scripts
// can't set.
function isSameOriginPost(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (origin && origin !== "null") return origin === issuerFor(req);
  return req.headers.get("sec-fetch-site") === "same-origin";
}

export async function GET(req: Request) {
  const url = new URL(req.url);
  const check = await checkAuthorizeRequest(req, k => url.searchParams.get(k));
  if (!check.ok) {
    if (check.fatal) return errorPage(check.message);
    return Response.redirect(
      redirectWith(check.redirectUri, { error: check.error, error_description: check.message, state: check.state }),
      302,
    );
  }
  const user = await resolveUser(req);
  if (!user) {
    return errorPage("Your Orange Inbox sign-in couldn't be verified. Open Orange Inbox in this browser, then try connecting again.", 401);
  }
  return consentPage(check.client, check.params, user.email);
}

export async function POST(req: Request) {
  // Cross-site form posts are how consent screens get abused; only accept
  // the form when it was submitted from our own page.
  if (!isSameOriginPost(req)) {
    return errorPage("This request didn't come from the Orange Inbox consent page.", 403);
  }
  const form = new URLSearchParams(await req.text());
  const get = (k: string) => (PARAM_KEYS.includes(k as (typeof PARAM_KEYS)[number]) ? form.get(k) : null);
  const check = await checkAuthorizeRequest(req, get);
  if (!check.ok) {
    if (check.fatal) return errorPage(check.message);
    return Response.redirect(
      redirectWith(check.redirectUri, { error: check.error, error_description: check.message, state: check.state }),
      303,
    );
  }
  const { params } = check;
  if (form.get("decision") !== "allow") {
    return Response.redirect(
      redirectWith(params.redirectUri, { error: "access_denied", error_description: "The user declined.", state: params.state }),
      303,
    );
  }
  const user = await resolveUser(req);
  if (!user) return errorPage("Your Orange Inbox sign-in couldn't be verified. Reload and try again.", 401);

  const code = await issueCode(user.id, params);
  return Response.redirect(
    redirectWith(params.redirectUri, { code, state: params.state, iss: issuerFor(req) }),
    303,
  );
}

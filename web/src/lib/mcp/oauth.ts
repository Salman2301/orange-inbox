// OAuth 2.1 authorization server for the remote MCP endpoint.
//
// Public clients only: Claude (and other MCP clients) register through
// dynamic client registration and prove possession with PKCE (S256), so
// there is no client secret to leak. Codes, access tokens and refresh tokens
// are random 256-bit strings; only their SHA-256 hashes are stored.
//
// Routes that use this module sit OUTSIDE Cloudflare Access (/mcp,
// /mcp/oauth/*, /.well-known/*) and must never trust the
// cf-access-authenticated-user-email header — a caller could forge it there.
// The only step that identifies the person is /oauth/authorize, which stays
// behind Access and also verifies the Access JWT (see access-jwt.ts).

import { getDb } from "@/lib/db";

export const MCP_SCOPE = "mail";

const CODE_TTL_S = 5 * 60;
const ACCESS_TTL_S = 60 * 60;
const REFRESH_TTL_S = 30 * 24 * 60 * 60;

const MAX_REDIRECT_URIS = 10;
const MAX_URI_LENGTH = 2000;
const MAX_CLIENT_NAME = 200;

export interface OAuthClient {
  id: string;
  name: string | null;
  redirect_uris: string[];
}

export interface TokenOwner {
  userId: string;
  clientId: string;
  scope: string;
}

export class OAuthError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 400,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------
// URLs

export function issuerFor(req: Request): string {
  return new URL(req.url).origin;
}

export function mcpResourceFor(req: Request): string {
  return `${issuerFor(req)}/mcp`;
}

export function resourceMetadataUrlFor(req: Request): string {
  return `${issuerFor(req)}/.well-known/oauth-protected-resource/mcp`;
}

export function authorizationServerMetadata(req: Request) {
  const issuer = issuerFor(req);
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/mcp/oauth/token`,
    registration_endpoint: `${issuer}/mcp/oauth/register`,
    revocation_endpoint: `${issuer}/mcp/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    revocation_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [MCP_SCOPE],
  };
}

export function protectedResourceMetadata(req: Request) {
  return {
    resource: mcpResourceFor(req),
    authorization_servers: [issuerFor(req)],
    scopes_supported: [MCP_SCOPE],
    bearer_methods_supported: ["header"],
    resource_name: "Orange Inbox",
  };
}

// ---------------------------------------------------------------------------
// Crypto helpers

export function randomToken(prefix: string): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return prefix + base64url(bytes);
}

export async function sha256Hex(s: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

function base64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function now(): number {
  return Math.floor(Date.now() / 1000);
}

// Constant-time string compare, for PKCE.
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Clients (RFC 7591 dynamic registration)

// https anywhere, or http only on a loopback host (native/desktop clients).
export function isAllowedRedirectUri(raw: string): boolean {
  if (raw.length > MAX_URI_LENGTH) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.hash) return false;
  if (u.protocol === "https:") return true;
  if (u.protocol === "http:") {
    return u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  }
  return false;
}

export async function registerClient(body: unknown): Promise<OAuthClient> {
  const b = (body ?? {}) as Record<string, unknown>;
  const uris = b.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0) {
    throw new OAuthError("invalid_redirect_uri", "redirect_uris is required.");
  }
  if (uris.length > MAX_REDIRECT_URIS) {
    throw new OAuthError("invalid_redirect_uri", "Too many redirect_uris.");
  }
  for (const u of uris) {
    if (typeof u !== "string" || !isAllowedRedirectUri(u)) {
      throw new OAuthError(
        "invalid_redirect_uri",
        "Each redirect_uri must be https, or http on localhost.",
      );
    }
  }
  const method = b.token_endpoint_auth_method;
  if (method !== undefined && method !== "none") {
    throw new OAuthError(
      "invalid_client_metadata",
      "Only public clients are supported (token_endpoint_auth_method: none).",
    );
  }
  const grantTypes = b.grant_types;
  if (
    grantTypes !== undefined &&
    (!Array.isArray(grantTypes) ||
      grantTypes.some(g => g !== "authorization_code" && g !== "refresh_token"))
  ) {
    throw new OAuthError("invalid_client_metadata", "Unsupported grant_types.");
  }
  const name =
    typeof b.client_name === "string" ? b.client_name.trim().slice(0, MAX_CLIENT_NAME) || null : null;

  const id = `oic_${crypto.randomUUID().replace(/-/g, "")}`;
  await getDb()
    .prepare("INSERT INTO oauth_clients (id, name, redirect_uris) VALUES (?, ?, ?)")
    .bind(id, name, JSON.stringify(uris))
    .run();
  return { id, name, redirect_uris: uris as string[] };
}

export async function getClient(clientId: string): Promise<OAuthClient | null> {
  if (!clientId || clientId.length > 100) return null;
  const row = await getDb()
    .prepare("SELECT id, name, redirect_uris FROM oauth_clients WHERE id = ?")
    .bind(clientId)
    .first<{ id: string; name: string | null; redirect_uris: string }>();
  if (!row) return null;
  let uris: string[] = [];
  try {
    const parsed = JSON.parse(row.redirect_uris);
    if (Array.isArray(parsed)) uris = parsed.filter((x): x is string => typeof x === "string");
  } catch {
    // Corrupt row — treat as having no valid redirect.
  }
  return { id: row.id, name: row.name, redirect_uris: uris };
}

// ---------------------------------------------------------------------------
// Authorization request validation (shared by GET and POST /oauth/authorize)

export interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  scope: string;
  resource: string | null;
}

export type AuthorizeCheck =
  // The client or redirect_uri can't be trusted: show an error page, never
  // redirect (redirecting would be an open redirect).
  | { ok: false; fatal: true; message: string }
  // Safe to report back to the client's redirect_uri.
  | { ok: false; fatal: false; redirectUri: string; state: string | null; error: string; message: string }
  | { ok: true; client: OAuthClient; params: AuthorizeParams };

export async function checkAuthorizeRequest(
  req: Request,
  get: (k: string) => string | null,
): Promise<AuthorizeCheck> {
  const clientId = get("client_id") ?? "";
  const redirectUri = get("redirect_uri") ?? "";
  const client = await getClient(clientId);
  if (!client) return { ok: false, fatal: true, message: "Unknown client. Add the connector again." };
  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return { ok: false, fatal: true, message: "The redirect address doesn't match this client." };
  }
  const state = get("state");
  const fail = (error: string, message: string): AuthorizeCheck => ({
    ok: false,
    fatal: false,
    redirectUri,
    state,
    error,
    message,
  });

  if (get("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code.");
  const challenge = get("code_challenge") ?? "";
  if (get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) {
    return fail("invalid_request", "PKCE with code_challenge_method=S256 is required.");
  }
  const requested = (get("scope") ?? "").split(/\s+/).filter(Boolean);
  if (requested.some(s => s !== MCP_SCOPE)) return fail("invalid_scope", `Only the "${MCP_SCOPE}" scope exists.`);
  const resource = get("resource");
  if (resource && resource.replace(/\/$/, "") !== mcpResourceFor(req)) {
    return fail("invalid_target", "Unknown resource.");
  }
  return {
    ok: true,
    client,
    params: {
      clientId,
      redirectUri,
      state,
      codeChallenge: challenge,
      scope: MCP_SCOPE,
      resource: resource || null,
    },
  };
}

export function redirectWith(redirectUri: string, params: Record<string, string | null>): string {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== null) u.searchParams.set(k, v);
  return u.toString();
}

export async function issueCode(userId: string, p: AuthorizeParams): Promise<string> {
  const code = randomToken("oac_");
  await getDb()
    .prepare(
      `INSERT INTO oauth_codes
         (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      await sha256Hex(code),
      p.clientId,
      userId,
      p.redirectUri,
      p.codeChallenge,
      p.scope,
      p.resource,
      now() + CODE_TTL_S,
    )
    .run();
  return code;
}

// ---------------------------------------------------------------------------
// Token endpoint

export interface TokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_token: string;
  scope: string;
}

async function issueTokenPair(
  userId: string,
  clientId: string,
  scope: string,
  resource: string | null,
): Promise<TokenResponse> {
  const access = randomToken("oat_");
  const refresh = randomToken("ort_");
  const t = now();
  const insert = `INSERT INTO oauth_tokens
      (token_hash, kind, client_id, user_id, scope, resource, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`;
  const db = getDb();
  await db.batch([
    db.prepare(insert).bind(await sha256Hex(access), "access", clientId, userId, scope, resource, t + ACCESS_TTL_S),
    db.prepare(insert).bind(await sha256Hex(refresh), "refresh", clientId, userId, scope, resource, t + REFRESH_TTL_S),
    // Opportunistic cleanup so expired rows don't pile up.
    db.prepare("DELETE FROM oauth_tokens WHERE expires_at < ?").bind(t),
    db.prepare("DELETE FROM oauth_codes WHERE expires_at < ?").bind(t),
  ]);
  return {
    access_token: access,
    token_type: "Bearer",
    expires_in: ACCESS_TTL_S,
    refresh_token: refresh,
    scope,
  };
}

export async function exchangeToken(form: URLSearchParams): Promise<TokenResponse> {
  const grant = form.get("grant_type");
  const clientId = form.get("client_id") ?? "";
  if (!(await getClient(clientId))) throw new OAuthError("invalid_client", "Unknown client.", 401);

  if (grant === "authorization_code") {
    const code = form.get("code") ?? "";
    const verifier = form.get("code_verifier") ?? "";
    if (!code || !verifier) throw new OAuthError("invalid_request", "code and code_verifier are required.");
    // DELETE ... RETURNING makes the code single-use even under a race.
    const row = await getDb()
      .prepare(
        `DELETE FROM oauth_codes WHERE code_hash = ?
         RETURNING client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at`,
      )
      .bind(await sha256Hex(code))
      .first<{
        client_id: string;
        user_id: string;
        redirect_uri: string;
        code_challenge: string;
        scope: string;
        resource: string | null;
        expires_at: number;
      }>();
    if (!row || row.expires_at < now()) throw new OAuthError("invalid_grant", "The code is invalid or expired.");
    if (row.client_id !== clientId) throw new OAuthError("invalid_grant", "The code was issued to another client.");
    const redirect = form.get("redirect_uri");
    if (redirect !== null && redirect !== row.redirect_uri) {
      throw new OAuthError("invalid_grant", "redirect_uri doesn't match the authorization request.");
    }
    if (!safeEqual(await s256(verifier), row.code_challenge)) {
      throw new OAuthError("invalid_grant", "PKCE verification failed.");
    }
    return issueTokenPair(row.user_id, row.client_id, row.scope, row.resource);
  }

  if (grant === "refresh_token") {
    const refresh = form.get("refresh_token") ?? "";
    if (!refresh) throw new OAuthError("invalid_request", "refresh_token is required.");
    const row = await getDb()
      .prepare(
        `DELETE FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'
         RETURNING client_id, user_id, scope, resource, expires_at`,
      )
      .bind(await sha256Hex(refresh))
      .first<{ client_id: string; user_id: string; scope: string; resource: string | null; expires_at: number }>();
    if (!row || row.expires_at < now()) throw new OAuthError("invalid_grant", "The refresh token is invalid or expired.");
    if (row.client_id !== clientId) throw new OAuthError("invalid_grant", "The token was issued to another client.");
    return issueTokenPair(row.user_id, row.client_id, row.scope, row.resource);
  }

  throw new OAuthError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token.");
}

// RFC 7009. Revoking either token of a pair disconnects the whole client for
// that user — simpler to reason about than revoking half a pair.
export async function revokeToken(token: string): Promise<void> {
  if (!token) return;
  const row = await getDb()
    .prepare("SELECT client_id, user_id FROM oauth_tokens WHERE token_hash = ?")
    .bind(await sha256Hex(token))
    .first<{ client_id: string; user_id: string }>();
  if (!row) return;
  await getDb()
    .prepare("DELETE FROM oauth_tokens WHERE user_id = ? AND client_id = ?")
    .bind(row.user_id, row.client_id)
    .run();
}

// ---------------------------------------------------------------------------
// Resource server: validate the bearer token on /mcp.

export async function verifyBearer(req: Request): Promise<TokenOwner | null> {
  const auth = req.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(\S+)$/i.exec(auth);
  if (!m) return null;
  const row = await getDb()
    .prepare(
      `SELECT client_id, user_id, scope, resource, expires_at
         FROM oauth_tokens WHERE token_hash = ? AND kind = 'access'`,
    )
    .bind(await sha256Hex(m[1]))
    .first<{ client_id: string; user_id: string; scope: string; resource: string | null; expires_at: number }>();
  if (!row || row.expires_at < now()) return null;
  // A token minted for another resource (RFC 8707) is not valid here.
  if (row.resource && row.resource.replace(/\/$/, "") !== mcpResourceFor(req)) return null;
  return { userId: row.user_id, clientId: row.client_id, scope: row.scope };
}

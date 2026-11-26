// Response helpers for the public MCP / OAuth endpoints.
//
// CORS is open (*) on purpose: these endpoints authenticate with bearer
// tokens or PKCE, never cookies, so a cross-origin caller gains nothing it
// couldn't do server-side — and browser-based MCP clients (e.g. the MCP
// Inspector) need it.

const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
  "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
  "Access-Control-Max-Age": "86400",
};

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...CORS, ...extra },
  });
}

export function empty(status: number, extra: Record<string, string> = {}): Response {
  return new Response(null, { status, headers: { ...CORS, ...extra } });
}

export function preflight(): Response {
  return empty(204);
}

// OAuth error body (RFC 6749 §5.2).
export function oauthError(code: string, description: string, status = 400): Response {
  return json({ error: code, error_description: description }, status);
}

// Token endpoints take application/x-www-form-urlencoded per the spec; accept
// JSON too, since some clients send it.
export async function readForm(req: Request): Promise<URLSearchParams> {
  const type = req.headers.get("content-type") ?? "";
  if (type.includes("application/json")) {
    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    const out = new URLSearchParams();
    for (const [k, v] of Object.entries(body ?? {})) if (typeof v === "string") out.set(k, v);
    return out;
  }
  return new URLSearchParams(await req.text());
}

// OAuth token endpoint: authorization_code (with PKCE) and refresh_token.

import { json, oauthError, preflight, readForm } from "@/lib/mcp/http";
import { OAuthError, exchangeToken } from "@/lib/mcp/oauth";

export async function POST(req: Request) {
  try {
    const tokens = await exchangeToken(await readForm(req));
    return json(tokens, 200, { Pragma: "no-cache" });
  } catch (e) {
    if (e instanceof OAuthError) return oauthError(e.code, e.message, e.status);
    console.error("oauth token failed", e);
    return oauthError("server_error", "Token request failed.", 500);
  }
}

export async function OPTIONS() {
  return preflight();
}

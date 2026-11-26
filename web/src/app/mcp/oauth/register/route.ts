// OAuth dynamic client registration (RFC 7591). Public: Claude registers
// itself here before sending the user to /oauth/authorize. Registering grants
// nothing on its own — the user still has to sign in and approve.

import { json, oauthError, preflight } from "@/lib/mcp/http";
import { OAuthError, registerClient } from "@/lib/mcp/oauth";

export async function POST(req: Request) {
  const body = await req.json().catch(() => null);
  if (!body || typeof body !== "object") return oauthError("invalid_client_metadata", "Expected a JSON body.");
  try {
    const client = await registerClient(body);
    return json(
      {
        client_id: client.id,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: client.name ?? undefined,
        redirect_uris: client.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      201,
    );
  } catch (e) {
    if (e instanceof OAuthError) return oauthError(e.code, e.message, e.status);
    console.error("oauth register failed", e);
    return oauthError("server_error", "Registration failed.", 500);
  }
}

export async function OPTIONS() {
  return preflight();
}

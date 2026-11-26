// Remote MCP endpoint (Streamable HTTP). Add https://<host>/mcp as a custom
// connector in Claude. Outside Cloudflare Access: every request must carry an
// OAuth bearer token issued by /mcp/oauth/token; the Access email header is
// never read here.

import { handleMcpPayload } from "@/lib/mcp/server";
import { empty, json, preflight } from "@/lib/mcp/http";
import { issuerFor, resourceMetadataUrlFor, verifyBearer } from "@/lib/mcp/oauth";

function unauthorized(req: Request, reason: string): Response {
  return json(
    { jsonrpc: "2.0", id: null, error: { code: -32001, message: reason } },
    401,
    {
      "WWW-Authenticate": `Bearer resource_metadata="${resourceMetadataUrlFor(req)}", error="invalid_token", error_description="${reason}"`,
    },
  );
}

export async function POST(req: Request) {
  const owner = await verifyBearer(req);
  if (!owner) return unauthorized(req, "Sign in to Orange Inbox to use this connector.");

  let payload: unknown;
  try {
    payload = await req.json();
  } catch {
    return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

  const reply = await handleMcpPayload(payload, owner.userId, issuerFor(req));
  return reply === null ? empty(202) : json(reply);
}

// No server-initiated stream and no sessions in this stateless server.
export async function GET() {
  return empty(405, { Allow: "POST, OPTIONS" });
}

export async function DELETE() {
  return empty(405, { Allow: "POST, OPTIONS" });
}

export async function OPTIONS() {
  return preflight();
}

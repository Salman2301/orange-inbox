// OAuth authorization server metadata (RFC 8414) for the MCP connector.

import { json, preflight } from "@/lib/mcp/http";
import { authorizationServerMetadata } from "@/lib/mcp/oauth";

export async function GET(req: Request) {
  return json(authorizationServerMetadata(req));
}

export async function OPTIONS() {
  return preflight();
}

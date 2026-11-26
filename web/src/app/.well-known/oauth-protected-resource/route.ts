// OAuth protected resource metadata (RFC 9728) for /mcp. Served at both
// /.well-known/oauth-protected-resource and .../mcp (the path-suffixed form
// MCP clients derive from the resource URL).

import { json, preflight } from "@/lib/mcp/http";
import { protectedResourceMetadata } from "@/lib/mcp/oauth";

export async function GET(req: Request) {
  return json(protectedResourceMetadata(req));
}

export async function OPTIONS() {
  return preflight();
}

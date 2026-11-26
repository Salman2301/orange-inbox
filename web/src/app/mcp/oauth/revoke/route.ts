// OAuth token revocation (RFC 7009). Always 200, per the spec, so it can't
// be used to probe which tokens exist.

import { empty, preflight, readForm } from "@/lib/mcp/http";
import { revokeToken } from "@/lib/mcp/oauth";

export async function POST(req: Request) {
  try {
    await revokeToken((await readForm(req)).get("token") ?? "");
  } catch (e) {
    console.error("oauth revoke failed", e);
  }
  return empty(200);
}

export async function OPTIONS() {
  return preflight();
}

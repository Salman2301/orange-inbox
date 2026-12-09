import { headers } from "next/headers";

// GET /api/session — "is this browser signed in?" for the access-session
// guard (lib/access-session.ts), which asks when a signed-out tab regains
// focus or hears that another tab loaded. Cloudflare Access fronts /api/*,
// so reaching the Worker at all means the session is good; a lapsed one gets
// Access's own 401 (the guard sends X-Requested-With) and never lands here.
// No D1 work, so frequent checks stay cheap.
export async function GET() {
  const h = await headers();
  const signedIn =
    Boolean(h.get("cf-access-authenticated-user-email")?.trim()) ||
    (process.env.NODE_ENV === "development" && Boolean(process.env.DEV_USER_EMAIL));
  return new Response(null, {
    status: signedIn ? 204 : 401,
    headers: { "cache-control": "no-store" },
  });
}

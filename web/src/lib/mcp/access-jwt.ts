// Verify the Cloudflare Access JWT (Cf-Access-Jwt-Assertion) on a request.
//
// The rest of the app trusts the cf-access-authenticated-user-email header,
// which is fine only while Access sits in front of every route that reads it.
// /oauth/authorize mints credentials for whoever it decides the user is, so it
// checks the signed JWT too: if an Access bypass ever widened to cover it, a
// forged header must not be enough to get tokens for someone else's mailbox.
//
// Config (wrangler vars):
//   ACCESS_TEAM_DOMAIN  e.g. "ascodelabs.cloudflareaccess.com" (required)
//   ACCESS_AUD          the Access application's AUD tag (optional, recommended)

import { getEnv } from "@/lib/db";

interface Jwk {
  kid: string;
  kty: string;
  n: string;
  e: string;
  alg?: string;
}

const CERTS_TTL_MS = 10 * 60 * 1000;
let certsCache: { team: string; keys: Jwk[]; fetchedAt: number } | null = null;

async function loadKeys(team: string, force = false): Promise<Jwk[]> {
  if (!force && certsCache && certsCache.team === team && Date.now() - certsCache.fetchedAt < CERTS_TTL_MS) {
    return certsCache.keys;
  }
  const res = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`Access certs fetch failed: ${res.status}`);
  const body = (await res.json()) as { keys?: Jwk[] };
  const keys = Array.isArray(body.keys) ? body.keys : [];
  certsCache = { team, keys, fetchedAt: Date.now() };
  return keys;
}

function b64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function decodeJson(part: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(part))) as Record<string, unknown>;
}

function accessConfig(): { team: string | null; aud: string | null } {
  const env = getEnv() as unknown as Record<string, unknown>;
  const team = typeof env.ACCESS_TEAM_DOMAIN === "string" ? env.ACCESS_TEAM_DOMAIN.trim() : "";
  const aud = typeof env.ACCESS_AUD === "string" ? env.ACCESS_AUD.trim() : "";
  return {
    team: team ? team.replace(/^https?:\/\//, "").replace(/\/$/, "") : null,
    aud: aud || null,
  };
}

// Returns the verified, lower-cased email, or null if the request doesn't
// carry a valid Access JWT. Throws only on configuration problems.
export async function verifyAccessEmail(req: Request): Promise<string | null> {
  const { team, aud } = accessConfig();
  if (!team) {
    // Local `next dev` has no Access in the loop.
    if (process.env.NODE_ENV === "development" && process.env.DEV_USER_EMAIL) {
      return process.env.DEV_USER_EMAIL.trim().toLowerCase();
    }
    throw new Error("ACCESS_TEAM_DOMAIN is not configured");
  }

  const jwt = req.headers.get("cf-access-jwt-assertion");
  if (!jwt) return null;
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = decodeJson(parts[0]);
    payload = decodeJson(parts[1]);
  } catch {
    return null;
  }
  if (header.alg !== "RS256" || typeof header.kid !== "string") return null;

  let keys = await loadKeys(team);
  let jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) {
    // Access rotates keys; refetch once before giving up.
    keys = await loadKeys(team, true);
    jwk = keys.find(k => k.kid === header.kid);
  }
  if (!jwk) return null;

  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  if (!valid) return null;

  const nowS = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp < nowS) return null;
  if (typeof payload.nbf === "number" && payload.nbf > nowS + 60) return null;
  if (payload.iss !== `https://${team}`) return null;
  if (aud) {
    const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!auds.includes(aud)) return null;
  }
  const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
  return email || null;
}

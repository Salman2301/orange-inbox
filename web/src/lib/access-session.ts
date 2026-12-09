// Cloudflare Access session awareness for the browser.
//
// Access fronts the whole app (bar the /p/* and /_next/* bypasses). When its
// session lapses, protected requests stop reaching the Worker:
//
//   • A plain fetch() follows Access's 302 to <team>.cloudflareaccess.com,
//     fails CORS and throws "Failed to fetch" — indistinguishable from being
//     offline. Sends were queued "until online", the service worker kept
//     serving the thread list from cache, and each tab only found out when it
//     was next clicked, by bouncing to the Access login page.
//   • An Access login page is good for ten minutes: its OAuth state is minted
//     when the page renders and expires 600 s later. A tab or PWA left on it
//     (or brought back to it with Back) fails with "invalid state" at
//     oauth-callbacks.cloudflareaccess.com when the user finally clicks
//     through.
//
// So the app now:
//   1. sends X-Requested-With on same-origin requests, which makes Access
//      answer `401` + `WWW-Authenticate: Cloudflare-Access …` instead of
//      redirecting (Access's documented AJAX behaviour), so "signed out" is
//      told apart from "offline";
//   2. after the first such 401, answers protected requests locally with a
//      401 until the session is back, and tells the other tabs and the
//      service worker — nothing keeps poking Access in the background;
//   3. shows one "Signed out — Sign in" banner (AccessSessionBanner), so a
//      login starts only when the user asks, in the tab they are looking at;
//   4. once any tab is signed in again, the others notice (BroadcastChannel,
//      focus, visibility) through GET /api/session and carry on in place.
//
// Requests that still carry the CF_AppSession cookie don't disturb a sign-in
// in progress (Access only mints that cookie when it is missing), so the
// /api/session check is safe to run while another tab is mid-login.

export type AccessSessionState = "signed-in" | "signed-out";

type FetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export type AccessChannelMessage =
  | { type: "signed-out" }
  | { type: "signed-in" }
  | { type: "hello" };

export type AccessServiceWorkerMessage =
  | { type: "access-signed-out" }
  | { type: "access-signed-in" };

export interface AccessGuardDeps {
  /** The real fetch the guard wraps. */
  fetch: FetchFn;
  /** The app's origin; only same-origin requests are guarded. */
  origin: string;
  /** Base for resolving relative request URLs. Defaults to `origin`. */
  baseUrl?: () => string;
  /** Cross-tab channel (a BroadcastChannel in the browser). */
  channel?: { postMessage(message: AccessChannelMessage): void } | null;
  notifyServiceWorker?: (message: AccessServiceWorkerMessage) => void;
}

export const ACCESS_CHANNEL_NAME = "orange-access";
export const SIGNED_OUT_MESSAGE = "You're signed out. Sign in again to continue.";

const SESSION_CHECK_PATH = "/api/session";
const SIGNED_OUT_HEADER = "x-orange-access";
// Access lets these through without a session (README → Post-deploy setup),
// so they never meet an Access challenge and stay usable while signed out.
const BYPASS_PREFIXES = ["/_next/", "/p/"];

/** A real Access challenge: the session behind this request has lapsed. */
export function isAccessChallenge(res: Response): boolean {
  return (
    res.status === 401 &&
    /^Cloudflare-Access\b/i.test(res.headers.get("www-authenticate") ?? "")
  );
}

/** True for an Access challenge or the guard's local stand-in for one. */
export function isSignedOutResponse(res: Response): boolean {
  return res.headers.get(SIGNED_OUT_HEADER) === "signed-out" || isAccessChallenge(res);
}

function signedOutResponse(url: URL): Response {
  const res = new Response(JSON.stringify({ error: SIGNED_OUT_MESSAGE }), {
    status: 401,
    statusText: "Signed out",
    headers: { "content-type": "application/json", [SIGNED_OUT_HEADER]: "signed-out" },
  });
  // Constructed responses have url "", and Next's router builds URLs from it.
  try {
    Object.defineProperty(res, "url", { value: url.href });
  } catch {
    // Read-only in some engines; "" is still handled by callers.
  }
  return res;
}

function withAccessHeader(input: RequestInfo | URL, init?: RequestInit): RequestInit {
  // fetch(input, init) replaces a Request's headers with init.headers when
  // given, so start from whichever the browser would have used.
  const headers = new Headers(
    init?.headers ?? (input instanceof Request ? input.headers : undefined),
  );
  if (!headers.has("x-requested-with")) headers.set("x-requested-with", "XMLHttpRequest");
  return { ...init, headers };
}

export type AccessGuard = ReturnType<typeof createAccessGuard>;

export function createAccessGuard(deps: AccessGuardDeps) {
  let state: AccessSessionState = "signed-in";
  const listeners = new Set<() => void>();
  let check: Promise<AccessSessionState | null> | null = null;

  // `announce` when this tab learnt it first-hand (a response), so the other
  // tabs and the service worker hear it once; not when it came from them.
  function setState(next: AccessSessionState, announce: boolean) {
    if (state === next) return;
    state = next;
    if (announce) {
      deps.channel?.postMessage({ type: next });
      deps.notifyServiceWorker?.({
        type: next === "signed-out" ? "access-signed-out" : "access-signed-in",
      });
    }
    for (const listener of listeners) listener();
  }

  function guardedUrl(input: RequestInfo | URL): URL | null {
    let url: URL;
    try {
      const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      url = new URL(raw, deps.baseUrl?.() ?? deps.origin);
    } catch {
      return null;
    }
    // blob: URLs report the page's origin but never reach Access.
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.origin !== deps.origin) return null;
    if (BYPASS_PREFIXES.some(p => url.pathname.startsWith(p))) return null;
    return url;
  }

  async function guardedFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = guardedUrl(input);
    if (!url) return deps.fetch(input, init);
    if (state === "signed-out") return signedOutResponse(url);
    const res = await deps.fetch(input, withAccessHeader(input, init));
    if (isAccessChallenge(res)) {
      setState("signed-out", true);
      return signedOutResponse(url);
    }
    return res;
  }

  async function runCheck(): Promise<AccessSessionState | null> {
    try {
      const res = await deps.fetch(SESSION_CHECK_PATH, {
        headers: { "x-requested-with": "XMLHttpRequest" },
        cache: "no-store",
        credentials: "same-origin",
      });
      if (res.ok) {
        setState("signed-in", true);
        return "signed-in";
      }
      if (isAccessChallenge(res)) {
        setState("signed-out", true);
        return "signed-out";
      }
    } catch {
      // Offline or a blip: no news about the session.
    }
    return null;
  }

  /** Ask the server whether this browser is signed in; null if unknown. */
  function checkSession(): Promise<AccessSessionState | null> {
    if (!check) {
      const pending = runCheck();
      check = pending;
      void pending.finally(() => {
        if (check === pending) check = null;
      });
    }
    return check;
  }

  /** Messages from other tabs (channel) and the service worker. */
  function handleMessage(data: unknown) {
    const type = (data as { type?: unknown } | null)?.type;
    if (type === "signed-out" || type === "access-signed-out") {
      setState("signed-out", false);
    } else if ((type === "signed-in" || type === "hello") && state === "signed-out") {
      // Another tab loaded or signed in: verify for ourselves before resuming.
      void checkSession();
    }
  }

  return {
    fetch: guardedFetch,
    getState: () => state,
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    checkSession,
    handleMessage,
    /** The page came back into view or online: recheck if signed out. */
    recheck() {
      if (state === "signed-out") void checkSession();
    },
  };
}

const GLOBAL_KEY = "__orangeAccessGuard";

/** The installed guard, or null on the server and on public /p/* pages. */
export function getAccessGuard(): AccessGuard | null {
  if (typeof window === "undefined") return null;
  return ((window as unknown as Record<string, unknown>)[GLOBAL_KEY] as AccessGuard) ?? null;
}

// Wraps window.fetch and wires the guard to the other tabs, the service worker
// and page visibility. Runs from instrumentation-client.ts, before hydration,
// so Next's router and every component fetch go through it.
export function installAccessGuard(): AccessGuard | null {
  if (typeof window === "undefined") return null;
  const existing = getAccessGuard();
  if (existing) return existing;
  // Public pages are for people without an Access account.
  if (window.location.pathname.startsWith("/p/")) return null;

  let channel: BroadcastChannel | null = null;
  try {
    channel = new BroadcastChannel(ACCESS_CHANNEL_NAME);
  } catch {
    // Old browser: tabs fall back to rechecking on focus.
  }
  const guard = createAccessGuard({
    fetch: window.fetch.bind(window),
    origin: window.location.origin,
    baseUrl: () => window.location.href,
    channel,
    notifyServiceWorker: message => {
      try {
        navigator.serviceWorker?.controller?.postMessage(message);
      } catch {
        // No controlling worker yet.
      }
    },
  });
  window.fetch = guard.fetch;
  (window as unknown as Record<string, unknown>)[GLOBAL_KEY] = guard;

  if (channel) channel.onmessage = event => guard.handleMessage(event.data);
  navigator.serviceWorker?.addEventListener("message", event => guard.handleMessage(event.data));
  const recheck = () => guard.recheck();
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") recheck();
  });
  window.addEventListener("focus", recheck);
  window.addEventListener("online", recheck);
  window.addEventListener("pageshow", recheck);
  // A page loading may be a sign-in that just finished: let waiting tabs check.
  channel?.postMessage({ type: "hello" });
  return guard;
}

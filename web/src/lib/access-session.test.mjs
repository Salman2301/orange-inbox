// node --test src/lib/access-session.test.mjs   (Node 23.6+ runs the .ts import)
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createAccessGuard,
  isAccessChallenge,
  isSignedOutResponse,
  SIGNED_OUT_MESSAGE,
} from "./access-session.ts";

const ORIGIN = "https://mbox.example.com";

const accessChallenge = () =>
  new Response("<html>Sign in</html>", {
    status: 401,
    headers: {
      "content-type": "text/html",
      "www-authenticate": 'Cloudflare-Access resource_metadata="https://mbox.example.com/.well-known/x"',
    },
  });

// A fake network: records every request that would leave the browser and
// answers from `respond`.
function fakeNetwork(respond = () => new Response("{}", { status: 200 })) {
  const calls = [];
  const fetch = async (input, init) => {
    const req = new Request(input instanceof Request ? input : new URL(String(input), ORIGIN), init);
    calls.push({ url: new URL(req.url), method: req.method, headers: req.headers });
    return respond(req);
  };
  return { calls, fetch };
}

// Tabs of one browser: what one tab posts, the others receive.
function browser() {
  const tabs = [];
  return {
    tab(network) {
      const sent = [];
      const sw = [];
      const self = {
        sent,
        sw,
        network,
        guard: createAccessGuard({
          fetch: network.fetch,
          origin: ORIGIN,
          channel: {
            postMessage(msg) {
              sent.push(msg);
              for (const other of tabs) if (other !== self) other.guard.handleMessage(msg);
            },
          },
          notifyServiceWorker: msg => sw.push(msg),
        }),
      };
      tabs.push(self);
      return self;
    },
  };
}

test("same-origin requests ask Access for a 401 instead of a redirect", async () => {
  const net = fakeNetwork();
  const { guard } = browser().tab(net);
  await guard.fetch("/api/storage");
  await guard.fetch(`${ORIGIN}/inbox/all?_rsc=1`, { headers: { RSC: "1" } });
  await guard.fetch(new Request(`${ORIGIN}/api/threads/t1`, { method: "PATCH", headers: { "content-type": "application/json" }, body: "{}" }));
  assert.equal(net.calls.length, 3);
  for (const c of net.calls) assert.equal(c.headers.get("x-requested-with"), "XMLHttpRequest");
  assert.equal(net.calls[1].headers.get("rsc"), "1", "caller headers kept");
  assert.equal(net.calls[2].method, "PATCH");
  assert.equal(net.calls[2].headers.get("content-type"), "application/json");
});

test("bypassed and cross-origin requests pass through untouched", async () => {
  const net = fakeNetwork();
  const { guard } = browser().tab(net);
  await guard.fetch("/_next/static/chunk.js");
  await guard.fetch("/p/api/track/abc");
  await guard.fetch("https://other.example.com/x");
  assert.equal(net.calls.length, 3);
  for (const c of net.calls) assert.equal(c.headers.get("x-requested-with"), null);
});

test("an Access 401 signs the tab out and is reported once", async () => {
  const net = fakeNetwork(() => accessChallenge());
  const tab = browser().tab(net);
  const res = await tab.guard.fetch("/api/storage");
  assert.equal(tab.guard.getState(), "signed-out");
  assert.equal(res.status, 401);
  assert.ok(isSignedOutResponse(res));
  assert.deepEqual(await res.json(), { error: SIGNED_OUT_MESSAGE });
  assert.deepEqual(tab.sent, [{ type: "signed-out" }]);
  assert.deepEqual(tab.sw, [{ type: "access-signed-out" }]);
});

test("the app's own 401 is not mistaken for a lapsed Access session", async () => {
  const net = fakeNetwork(() => Response.json({ error: "unauthenticated" }, { status: 401 }));
  const { guard } = browser().tab(net);
  const res = await guard.fetch("/api/me");
  assert.equal(guard.getState(), "signed-in");
  assert.ok(!isSignedOutResponse(res));
  assert.ok(!isAccessChallenge(res));
});

test("while signed out, protected requests never reach Access", async () => {
  const net = fakeNetwork(() => accessChallenge());
  const { guard } = browser().tab(net);
  await guard.fetch("/api/storage");
  const before = net.calls.length;
  // The 60 s storage poll, a link prefetch and a click, all after the lapse.
  const answers = await Promise.all([
    guard.fetch("/api/storage"),
    guard.fetch("/inbox/all/t2?_rsc=x", { headers: { RSC: "1", "Next-Router-Prefetch": "1" } }),
    guard.fetch("/api/threads/t2", { method: "PATCH", body: "{}" }),
  ]);
  assert.equal(net.calls.length, before, "no request left the tab");
  for (const r of answers) assert.ok(isSignedOutResponse(r));
  assert.equal(answers[1].url, `${ORIGIN}/inbox/all/t2?_rsc=x`, "Next's router can still read the URL");
  await guard.fetch("/_next/static/chunk.js");
  assert.equal(net.calls.length, before + 1, "bypassed paths still load");
  // blob: URLs report the page's origin but never touch the network.
  await guard.fetch(`blob:${ORIGIN}/2f1c6a3e`).catch(() => {});
  assert.equal(net.calls.length, before + 2, "blob: URLs are left alone");
});

test("one tab hitting the lapse quiets the other tabs without a request", async () => {
  const b = browser();
  const a = b.tab(fakeNetwork(() => accessChallenge()));
  const otherNet = fakeNetwork();
  const other = b.tab(otherNet);
  await a.guard.fetch("/api/storage");
  assert.equal(other.guard.getState(), "signed-out");
  assert.deepEqual(other.sent, [], "learnt from a peer, so not re-announced");
  await other.guard.fetch("/api/storage");
  assert.equal(otherNet.calls.length, 0);
});

test("a sign-in in another tab resumes this one in place", async () => {
  let signedIn = false;
  const net = fakeNetwork(req => {
    if (!signedIn) return accessChallenge();
    return req.url.endsWith("/api/session") ? new Response(null, { status: 204 }) : Response.json({ ok: true });
  });
  const b = browser();
  const waiting = b.tab(net);
  let notified = 0;
  waiting.guard.subscribe(() => notified++);
  await waiting.guard.fetch("/api/storage");
  assert.equal(waiting.guard.getState(), "signed-out");

  // The user signs in from another tab, which loads the app and says hello.
  signedIn = true;
  waiting.guard.handleMessage({ type: "hello" });
  await waiting.guard.checkSession();
  assert.equal(waiting.guard.getState(), "signed-in");
  assert.equal(notified, 2, "listeners saw signed-out then signed-in");
  assert.deepEqual(waiting.sw.at(-1), { type: "access-signed-in" }, "service worker told to flush the outbox");
  const res = await waiting.guard.fetch("/api/storage");
  assert.equal(res.status, 200);
});

test("the session check is single-flight and ignores network blips", async () => {
  let fail = true;
  const net = fakeNetwork(req => {
    if (req.url.endsWith("/api/session")) {
      if (fail) throw new TypeError("Failed to fetch");
      return accessChallenge();
    }
    return accessChallenge();
  });
  const { guard } = browser().tab(net);
  await guard.fetch("/api/storage");
  const sessionCalls = () => net.calls.filter(c => c.url.pathname === "/api/session").length;

  assert.equal(await guard.checkSession(), null, "offline: no news");
  assert.equal(guard.getState(), "signed-out");

  fail = false;
  const before = sessionCalls();
  guard.recheck(); // focus
  guard.recheck(); // visibilitychange, same moment
  await guard.checkSession();
  assert.equal(sessionCalls() - before, 1, "three triggers, one request");
  assert.equal(guard.getState(), "signed-out", "still signed out");
});

test("recheck does nothing while signed in", async () => {
  const net = fakeNetwork();
  const { guard } = browser().tab(net);
  guard.recheck();
  guard.handleMessage({ type: "hello" });
  await new Promise(r => setTimeout(r, 0));
  assert.equal(net.calls.length, 0);
});

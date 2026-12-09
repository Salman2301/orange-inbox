"use client";

import { useEffect, useRef, useSyncExternalStore } from "react";
import { useRouter } from "next/navigation";
import { getAccessGuard, type AccessSessionState } from "@/lib/access-session";

// Shown in every tab once the Cloudflare Access session has lapsed (see
// lib/access-session.ts). The tab stays put instead of bouncing to the Access
// login page on its own: that page's sign-in expires after ten minutes, so a
// tab left there fails with "invalid state" later. "Sign in" reloads this
// page through Access, with the user there to finish the login. When any tab
// signs in, the others drop the banner and refresh their data in place.

function subscribe(listener: () => void): () => void {
  return getAccessGuard()?.subscribe(listener) ?? (() => {});
}

function getSnapshot(): AccessSessionState {
  return getAccessGuard()?.getState() ?? "signed-in";
}

function getServerSnapshot(): AccessSessionState {
  return "signed-in";
}

export default function AccessSessionBanner() {
  const state = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  const router = useRouter();
  const previous = useRef(state);

  useEffect(() => {
    // Signed in again (here or in another tab): reload server data in place.
    if (previous.current === "signed-out" && state === "signed-in") router.refresh();
    previous.current = state;
  }, [state, router]);

  if (state !== "signed-out") return null;
  return (
    <div
      role="alert"
      className="fixed left-1/2 -translate-x-1/2 z-[60] flex items-center gap-3 rounded-full border border-neutral-200 bg-white px-4 py-2 text-sm shadow-lg dark:border-neutral-800 dark:bg-neutral-900"
      style={{ top: "calc(env(safe-area-inset-top) + 0.75rem)" }}
    >
      <span className="text-neutral-700 dark:text-neutral-200">
        You&apos;re signed out<span className="hidden sm:inline"> — your session ended</span>
      </span>
      <button
        type="button"
        onClick={() => window.location.reload()}
        className="rounded-full bg-[var(--color-brand)] px-3 py-1 text-xs font-medium text-white"
      >
        Sign in
      </button>
    </div>
  );
}

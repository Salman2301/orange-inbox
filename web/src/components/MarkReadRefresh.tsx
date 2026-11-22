"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

// Rendered by the thread page only when the thread was unread on entry.
// Marks it read once it is actually on screen (not during server render, so
// a hover prefetch of the thread doesn't mark it read), then refreshes so the
// inbox layout (sidebar unread badges, list row weight) picks up the change.
// The list already shows the open row as read optimistically.
export default function MarkReadRefresh({ threadId }: { threadId: string }) {
  const router = useRouter();
  useEffect(() => {
    let cancelled = false;
    void fetch(`/api/threads/${threadId}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ read: true }),
    })
      .then(res => {
        if (!cancelled && res.ok) router.refresh();
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [threadId, router]);
  return null;
}

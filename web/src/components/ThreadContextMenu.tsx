"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ThreadListItem } from "@/lib/queries";

// Right-click menu for an inbox row. Positioned at the cursor and clamped to
// the viewport. Closes on outside click, Escape, scroll or resize. The
// actions themselves live in ThreadList (they share its optimistic-dismiss
// and refresh plumbing); this component only renders and routes clicks.

export type ThreadMenuAction =
  | "open-new-tab"
  | "archive"
  | "toggle-read"
  | "toggle-star"
  | "toggle-pin"
  | "toggle-mute"
  | "report-spam"
  | "delete";

interface Props {
  thread: ThreadListItem;
  x: number;
  y: number;
  onAction: (action: ThreadMenuAction, thread: ThreadListItem) => void;
  onClose: () => void;
}

export default function ThreadContextMenu({ thread: t, x, y, onAction, onClose }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });

  // Clamp inside the viewport once we know the menu's size.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    const pad = 8;
    setPos({
      left: Math.max(pad, Math.min(x, window.innerWidth - width - pad)),
      top: Math.max(pad, Math.min(y, window.innerHeight - height - pad)),
    });
  }, [x, y]);

  useEffect(() => {
    ref.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    function onDown(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) onClose();
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    }
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", onClose);
    // Capture so scrolling the thread list (not just the window) closes it.
    window.addEventListener("scroll", onClose, true);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", onClose);
      window.removeEventListener("scroll", onClose, true);
    };
  }, [onClose]);

  function onMenuKey(e: React.KeyboardEvent) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const items = Array.from(
      ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [],
    );
    if (items.length === 0) return;
    const idx = items.indexOf(document.activeElement as HTMLElement);
    const delta = e.key === "ArrowDown" ? 1 : -1;
    items[(idx + delta + items.length) % items.length].focus();
  }

  const isUnread = t.unread_count > 0;
  const item =
    "block w-full text-left px-3 py-1.5 text-sm hover:bg-neutral-100 dark:hover:bg-neutral-900 focus:bg-neutral-100 dark:focus:bg-neutral-900 focus:outline-none";
  const danger =
    "block w-full text-left px-3 py-1.5 text-sm text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 focus:bg-red-50 dark:focus:bg-red-950/30 focus:outline-none";
  const sep = <div className="my-1 border-t border-neutral-200 dark:border-neutral-800" />;

  function btn(action: ThreadMenuAction, label: string, cls = item) {
    return (
      <button
        type="button"
        role="menuitem"
        data-action={action}
        className={cls}
        onClick={() => {
          onClose();
          onAction(action, t);
        }}
      >
        {label}
      </button>
    );
  }

  return (
    <div
      ref={ref}
      role="menu"
      aria-label="Conversation actions"
      onKeyDown={onMenuKey}
      onContextMenu={e => e.preventDefault()}
      style={{ position: "fixed", left: pos.left, top: pos.top }}
      className="z-50 w-52 rounded-md border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-950 py-1 shadow-lg"
    >
      {btn("open-new-tab", "Open in new tab")}
      {sep}
      {btn("archive", t.archived === 1 ? "Move to inbox" : "Archive")}
      {btn("toggle-read", isUnread ? "Mark as read" : "Mark as unread")}
      {btn("toggle-star", t.starred === 1 ? "Unstar" : "Star")}
      {btn("toggle-pin", t.pinned === 1 ? "Unpin" : "Pin to top")}
      {btn("toggle-mute", t.muted === 1 ? "Unmute" : "Mute thread")}
      {sep}
      {btn("report-spam", "Report spam", danger)}
      {btn("delete", "Delete", danger)}
    </div>
  );
}

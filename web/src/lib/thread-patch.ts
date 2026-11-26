import { logAudit, mailboxIdForThread, type AuditAction } from "@/lib/audit";
import { getDb } from "@/lib/db";
import { getMailDbForThread } from "@/lib/mail-db";
import { userCanAccessThread } from "@/lib/threads-mutate";

// Thread-level state changes (star, archive, read, mute, pin, follow-up),
// shared by PATCH /api/threads/[id] and the MCP update_thread tool.
//
// Source of truth for listing lives on threads_index in the control DB;
// per-message read flags still live in the thread's mail DB, so we update
// both — control for the inbox row, mail DB for the per-message reader UI.

export interface ThreadPatch {
  starred?: boolean;
  archived?: boolean;
  read?: boolean;
  muted?: boolean;
  pinned?: boolean;
  // Follow-up (issue #26 + sub-day cadences via migration 0051).
  // `follow_up_enabled` is the per-thread opt-in. `follow_up_minutes`
  // is the cadence override in minutes — explicit null clears the
  // override so the global default kicks back in. The legacy
  // `follow_up_days` field is still accepted (treated as `days * 1440`
  // minutes) so older clients keep working.
  follow_up_enabled?: boolean;
  follow_up_minutes?: number | null;
  follow_up_days?: number | null;
}

export type ThreadPatchResult =
  | { ok: true }
  | { ok: false; status: 400 | 403; error: string };

export async function applyThreadPatch(
  userId: string,
  threadId: string,
  b: ThreadPatch,
): Promise<ThreadPatchResult> {
  if (!(await userCanAccessThread(userId, threadId))) {
    return { ok: false, status: 403, error: "forbidden" };
  }

  // threads_index update — assemble a single SET clause of every field
  // that changed.
  const indexUpdates: string[] = [];
  const indexBinds: unknown[] = [];
  if (typeof b.starred === "boolean") {
    indexUpdates.push("starred = ?");
    indexBinds.push(b.starred ? 1 : 0);
  }
  if (typeof b.archived === "boolean") {
    indexUpdates.push("archived = ?");
    indexBinds.push(b.archived ? 1 : 0);
  }
  if (typeof b.read === "boolean") {
    // Marking read zeroes unread_count. Marking unread bumps it to at
    // least 1 so the inbox row goes back to bold.
    indexUpdates.push(b.read ? "unread_count = 0" : "unread_count = MAX(unread_count, 1)");
  }
  if (typeof b.muted === "boolean") {
    indexUpdates.push("muted = ?");
    indexBinds.push(b.muted ? 1 : 0);
  }
  if (typeof b.pinned === "boolean") {
    indexUpdates.push("pinned = ?");
    indexBinds.push(b.pinned ? 1 : 0);
  }
  // Follow-up (issue #26). `follow_up_enabled` toggles tracking on the
  // thread; the cadence is an optional per-thread override. Both fields are
  // independent — the caller may set one without touching the other.
  if (typeof b.follow_up_enabled === "boolean") {
    indexUpdates.push("follow_up_enabled = ?");
    indexBinds.push(b.follow_up_enabled ? 1 : 0);
  }
  // Cadence write. `follow_up_minutes` (preferred) takes precedence when
  // both are sent. We translate `follow_up_days` to minutes for older
  // clients so a single column owns the value going forward; the legacy
  // column gets cleared so reads aren't ambiguous.
  let cadenceMinutes: number | null | undefined;
  if (b.follow_up_minutes === null || typeof b.follow_up_minutes === "number") {
    cadenceMinutes = b.follow_up_minutes;
  } else if (b.follow_up_days === null || typeof b.follow_up_days === "number") {
    cadenceMinutes = typeof b.follow_up_days === "number" ? b.follow_up_days * 1440 : null;
  }
  if (cadenceMinutes !== undefined) {
    if (typeof cadenceMinutes === "number") {
      if (!Number.isFinite(cadenceMinutes) || cadenceMinutes < 1 || cadenceMinutes > 365 * 1440) {
        return { ok: false, status: 400, error: "follow_up_minutes must be between 1 and 525600" };
      }
    }
    indexUpdates.push("follow_up_minutes = ?");
    indexBinds.push(typeof cadenceMinutes === "number" ? Math.floor(cadenceMinutes) : null);
    // Keep follow_up_days in sync (NULL when minutes is set so readers
    // don't have to disambiguate).
    indexUpdates.push("follow_up_days = ?");
    indexBinds.push(null);
  }

  if (indexUpdates.length === 0) {
    return { ok: false, status: 400, error: "no_changes" };
  }

  indexBinds.push(threadId);
  await getDb()
    .prepare(`UPDATE threads_index SET ${indexUpdates.join(", ")} WHERE thread_id = ?`)
    .bind(...indexBinds)
    .run();

  // Per-message read flag lives in the thread's mail DB. Only flip it when
  // explicitly marking-read; marking-unread leaves messages alone.
  if (b.read === true) {
    const mailDb = await getMailDbForThread(threadId);
    await mailDb
      .prepare("UPDATE messages SET read = 1 WHERE thread_id = ? AND read = 0")
      .bind(threadId)
      .run();
  }

  // Audit hook: one entry per state-change. Multiple toggles in a single
  // call produce multiple audit rows. Wrapped to never throw.
  try {
    const mailboxId = await mailboxIdForThread(threadId);
    if (mailboxId) {
      const actions: AuditAction[] = [];
      if (typeof b.starred === "boolean") actions.push(b.starred ? "star" : "unstar");
      if (typeof b.archived === "boolean") actions.push(b.archived ? "archive" : "unarchive");
      if (b.read === false) actions.push("mark_unread");
      if (b.read === true) actions.push("read");
      if (typeof b.muted === "boolean") actions.push(b.muted ? "mute" : "unmute");
      if (typeof b.pinned === "boolean") actions.push(b.pinned ? "pin" : "unpin");
      for (const action of actions) {
        await logAudit({ userId, mailboxId, threadId, action });
      }
    }
  } catch (err) {
    console.error("audit thread patch failed", err);
  }

  return { ok: true };
}

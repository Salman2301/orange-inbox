import { NextRequest, NextResponse } from "next/server";
import { UnauthenticatedError, requireUser } from "@/lib/auth";
import { logAudit, mailboxIdForThread } from "@/lib/audit";
import { getDb } from "@/lib/db";
import { getMailDbForThread } from "@/lib/mail-db";
import { getThreadDetail } from "@/lib/queries";
import { applyThreadPatch, type ThreadPatch } from "@/lib/thread-patch";
import { userCanAccessThread } from "@/lib/threads-mutate";

export async function GET(
  _req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUser();
    const { id } = await ctx.params;
    const detail = await getThreadDetail(user.id, id);
    if (!detail) {
      return NextResponse.json({ error: "not found" }, { status: 404 });
    }
    return NextResponse.json(detail);
  } catch (e) {
    if (e instanceof UnauthenticatedError) {
      return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
    }
    throw e;
  }
}

// Toggle thread-level state: star, archive, read, mute, pin, follow-up.
// The logic lives in lib/thread-patch.ts so the MCP update_thread tool
// shares it.
export async function PATCH(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUser();
    const { id } = await ctx.params;

    const b = (await req.json().catch(() => null)) as ThreadPatch | null;
    if (!b) return NextResponse.json({ error: "invalid_json" }, { status: 400 });

    const result = await applyThreadPatch(user.id, id, b);
    if (!result.ok) return NextResponse.json({ error: result.error }, { status: result.status });
    return NextResponse.json({ ok: true });
  } catch (e) {
    if (e instanceof UnauthenticatedError) {
      return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
    }
    console.error(e);
    return NextResponse.json({ error: "internal_error" }, { status: 500 });
  }
}

// Hard delete. Tombstones R2 objects, deletes the mail-DB threads row
// (cascades to messages, attachments, message_labels in that DB), and
// cleans up control-DB satellites: threads_index, thread_locations,
// thread_labels.
export async function DELETE(
  _req: NextRequest,
  ctx: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUser();
    const { id } = await ctx.params;

    if (!(await userCanAccessThread(user.id, id))) {
      return NextResponse.json({ error: "forbidden" }, { status: 403 });
    }

    // Capture the mailbox before we delete the threads_index row — afterwards
    // mailboxIdForThread would return null and the audit entry would be lost.
    const auditMailboxId = await mailboxIdForThread(id);

    const controlDb = getDb();
    const mailDb = await getMailDbForThread(id);

    // R2 keys to tombstone. We have to materialise them from the mail DB
    // first (cross-DB INSERT...SELECT doesn't work in D1) and then enqueue
    // them as plain INSERTs against r2_tombstones in the control DB.
    const [rawRows, htmlRows, attachmentRows] = await Promise.all([
      mailDb
        .prepare("SELECT raw_r2_key FROM messages WHERE thread_id = ?")
        .bind(id)
        .all<{ raw_r2_key: string }>(),
      mailDb
        .prepare(
          "SELECT html_r2_key FROM messages WHERE thread_id = ? AND html_r2_key IS NOT NULL",
        )
        .bind(id)
        .all<{ html_r2_key: string }>(),
      mailDb
        .prepare(
          `SELECT a.r2_key FROM attachments a
             INNER JOIN messages m ON m.id = a.message_id
            WHERE m.thread_id = ?`,
        )
        .bind(id)
        .all<{ r2_key: string }>(),
    ]);

    const tombstoneInserts: D1PreparedStatement[] = [];
    for (const r of rawRows.results ?? []) {
      tombstoneInserts.push(
        controlDb
          .prepare("INSERT INTO r2_tombstones (bucket, r2_key) VALUES ('RAW_MAIL', ?)")
          .bind(r.raw_r2_key),
      );
    }
    for (const r of htmlRows.results ?? []) {
      tombstoneInserts.push(
        controlDb
          .prepare("INSERT INTO r2_tombstones (bucket, r2_key) VALUES ('RAW_MAIL', ?)")
          .bind(r.html_r2_key),
      );
    }
    for (const r of attachmentRows.results ?? []) {
      tombstoneInserts.push(
        controlDb
          .prepare("INSERT INTO r2_tombstones (bucket, r2_key) VALUES ('ATTACHMENTS', ?)")
          .bind(r.r2_key),
      );
    }

    // Mail-DB delete (cascades messages, attachments, message_labels in
    // that DB).
    await mailDb.prepare("DELETE FROM threads WHERE id = ?").bind(id).run();

    // Control-DB cleanup: tombstones first (so the sweeper has work to do),
    // then the satellite indexes.
    await controlDb.batch([
      ...tombstoneInserts,
      controlDb.prepare("DELETE FROM thread_labels WHERE thread_id = ?").bind(id),
      controlDb.prepare("DELETE FROM thread_locations WHERE thread_id = ?").bind(id),
      controlDb.prepare("DELETE FROM threads_index WHERE thread_id = ?").bind(id),
    ]);

    if (auditMailboxId) {
      try {
        await logAudit({
          userId: user.id,
          mailboxId: auditMailboxId,
          threadId: id,
          action: "delete",
        });
      } catch (err) {
        console.error("audit threads DELETE failed", err);
      }
    }

    return NextResponse.json({ ok: true });
  } catch (e) {
    if (e instanceof UnauthenticatedError) {
      return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
    }
    console.error(e);
    return NextResponse.json({ error: "internal_error" }, { status: 500 });
  }
}

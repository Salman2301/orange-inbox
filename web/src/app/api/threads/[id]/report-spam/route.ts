import { NextResponse } from "next/server";
import { UnauthenticatedError, requireUser } from "@/lib/auth";
import {
  blockSenderAndArchiveThread,
  flagMessageAsSpamReported,
  lookupLatestInboundMessageForThread,
} from "@/lib/blocked-senders";

// Thread-level "Report spam": same effect as the per-message
// /api/messages/<id>/report-spam, applied to the thread's latest inbound
// message. Blocks that sender on the mailbox (future mail lands
// archived+muted), archives the thread, and flags the message for the spam
// corpus. Used by the inbox-row right-click menu and the thread toolbar.
export async function POST(
  _req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUser();
    const { id } = await ctx.params;

    const msg = await lookupLatestInboundMessageForThread(user.id, id);
    if (!msg) {
      return NextResponse.json({ error: "no_inbound_sender" }, { status: 404 });
    }

    await flagMessageAsSpamReported(msg, user.id);
    await blockSenderAndArchiveThread(msg);

    return NextResponse.json({
      ok: true,
      blocked: { mailbox_id: msg.mailboxId, addr: msg.fromAddr.toLowerCase() },
    });
  } catch (e) {
    if (e instanceof UnauthenticatedError) {
      return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
    }
    console.error(e);
    return NextResponse.json({ error: "internal_error" }, { status: 500 });
  }
}

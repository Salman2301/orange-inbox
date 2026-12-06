// MCP tools for Orange Inbox. Each tool runs as the user who authorised the
// OAuth token and goes through the same library functions the web UI uses,
// so mailbox access and send permissions (readers can't send) are enforced
// exactly as they are in the app.

import { getEnv } from "@/lib/db";
import { DraftError, createDraft } from "@/lib/drafts";
import { htmlToText } from "@/lib/html-text";
import { getActiveMailDbs } from "@/lib/mail-db";
import {
  getThreadDetail,
  listMailboxesForUser,
  listStarredThreads,
  listThreads,
  type MessageCategory,
  type ThreadListItem,
} from "@/lib/queries";
import { SNIPPET_MARK_END, SNIPPET_MARK_START, searchThreads } from "@/lib/search";
import { SendError, sendMessage } from "@/lib/send";
import { applyThreadPatch } from "@/lib/thread-patch";
import { userCanAccessThread } from "@/lib/threads-mutate";

export class ToolError extends Error {}

type Args = Record<string, unknown>;

interface ToolDef {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  run: (userId: string, args: Args, appUrl: string) => Promise<unknown>;
}

const MAX_BODY_CHARS = 20_000;
const MAX_THREAD_CHARS = 120_000;
const CATEGORIES: MessageCategory[] = ["primary", "promotions", "updates", "social", "forums"];

// ---------------------------------------------------------------------------
// Argument helpers

function str(args: Args, key: string, required: true): string;
function str(args: Args, key: string, required?: false): string | undefined;
function str(args: Args, key: string, required = false): string | undefined {
  const v = args[key];
  if (v === undefined || v === null || v === "") {
    if (required) throw new ToolError(`"${key}" is required.`);
    return undefined;
  }
  if (typeof v !== "string") throw new ToolError(`"${key}" must be a string.`);
  return v;
}

function strList(args: Args, key: string): string[] {
  const v = args[key];
  if (v === undefined || v === null) return [];
  const list = typeof v === "string" ? v.split(",") : v;
  if (!Array.isArray(list) || list.some(x => typeof x !== "string")) {
    throw new ToolError(`"${key}" must be a list of email addresses.`);
  }
  return (list as string[]).map(s => s.trim()).filter(Boolean);
}

function urlList(args: Args, key: string): string[] {
  const v = args[key];
  if (v === undefined || v === null) return [];
  // Some MCP clients send arrays as a JSON string; accept that as well as a
  // single URL string.
  let list: unknown = v;
  if (typeof v === "string") {
    const t = v.trim();
    if (t.startsWith("[")) {
      try {
        list = JSON.parse(t);
      } catch {
        throw new ToolError(`"${key}" must be a list of URLs.`);
      }
    } else {
      list = [t];
    }
  }
  if (!Array.isArray(list) || list.some(x => typeof x !== "string")) {
    throw new ToolError(`"${key}" must be a list of URLs.`);
  }
  return (list as string[]).map(s => s.trim()).filter(Boolean);
}

function bool(args: Args, key: string): boolean | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "boolean") throw new ToolError(`"${key}" must be true or false.`);
  return v;
}

function limitArg(args: Args, fallback: number, max: number): number {
  const v = args.limit;
  if (v === undefined || v === null) return fallback;
  const n = Number(v);
  if (!Number.isFinite(n)) throw new ToolError(`"limit" must be a number.`);
  return Math.min(Math.max(Math.floor(n), 1), max);
}

function iso(unixSeconds: number | null | undefined): string | null {
  return typeof unixSeconds === "number" ? new Date(unixSeconds * 1000).toISOString() : null;
}

function parseAddrList(json: string | null): string[] {
  if (!json) return [];
  try {
    const v = JSON.parse(json);
    if (!Array.isArray(v)) return [];
    return v
      .map(x => (typeof x === "string" ? x : x && typeof x === "object" && "address" in x ? String(x.address) : ""))
      .filter(Boolean);
  } catch {
    return [];
  }
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max)}\n…[truncated, ${s.length - max} more characters]` : s;
}

function threadRow(t: ThreadListItem, appUrl: string) {
  return {
    thread_id: t.id,
    subject: t.last_subject ?? t.subject_normalized,
    from: t.last_from_name ? `${t.last_from_name} <${t.last_from_addr ?? ""}>` : t.last_from_addr,
    snippet: t.last_snippet,
    last_message_at: iso(t.last_message_at),
    message_count: t.message_count,
    unread: t.unread_count > 0,
    starred: t.starred === 1,
    archived: t.archived === 1,
    mailbox_id: t.mailbox_id,
    mailbox: `${t.mailbox_local_part}@${t.domain_name}`,
    labels: t.labels.map(l => l.name),
    url: `${appUrl}/inbox/${t.mailbox_id}/${t.id}`,
  };
}

// Which thread a message belongs to, across every mail DB.
async function threadIdForMessage(messageId: string): Promise<string | null> {
  for (const { db } of await getActiveMailDbs()) {
    const row = await db
      .prepare("SELECT thread_id FROM messages WHERE id = ?")
      .bind(messageId)
      .first<{ thread_id: string }>();
    if (row) return row.thread_id;
  }
  return null;
}

// A reply must target a message the user can read; otherwise a reply could
// be filed into someone else's thread.
async function assertCanReplyTo(userId: string, messageId: string): Promise<string> {
  const threadId = await threadIdForMessage(messageId);
  if (!threadId || !(await userCanAccessThread(userId, threadId))) {
    throw new ToolError("reply_to_message_id is not a message you can access. Use get_thread to find message ids.");
  }
  return threadId;
}

async function messageBody(m: { text_body: string | null; html_r2_key: string | null; snippet: string | null }) {
  if (m.text_body && m.text_body.trim()) return m.text_body;
  if (m.html_r2_key) {
    try {
      const obj = await getEnv().RAW_MAIL.get(m.html_r2_key);
      if (obj) return htmlToText(await obj.text());
    } catch (e) {
      console.error("mcp: html body load failed", e);
    }
  }
  return m.snippet ?? "";
}

// ---------------------------------------------------------------------------
// Tools

const recipientsSchema = {
  type: "array",
  items: { type: "string" },
  description: "Email addresses.",
};

export const TOOLS: ToolDef[] = [
  {
    name: "list_mailboxes",
    title: "List mailboxes",
    description:
      "List the mailboxes (email addresses) you can read in Orange Inbox, with their ids, your role and unread counts. Call this first to get a mailbox_id for list_threads, send_email or create_draft. Role 'reader' can't send.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
    async run(userId) {
      const rows = await listMailboxesForUser(userId);
      return {
        mailboxes: rows.map(m => ({
          mailbox_id: m.id,
          address: `${m.local_part}@${m.domain_name}`,
          display_name: m.display_name,
          catch_all: m.is_catch_all === 1,
          role: m.role,
          can_send: m.role !== "reader",
          unread_threads: m.unread_count,
        })),
      };
    },
  },
  {
    name: "list_threads",
    title: "List email threads",
    description:
      "List recent email threads, newest first. Without mailbox_id it covers every mailbox you can read. view: 'inbox' (default, not archived), 'archived', or 'starred'. category narrows a mailbox inbox to primary, promotions, updates, social or forums.",
    inputSchema: {
      type: "object",
      properties: {
        mailbox_id: { type: "string", description: "From list_mailboxes. Omit for all mailboxes." },
        view: { type: "string", enum: ["inbox", "archived", "starred"], default: "inbox" },
        category: { type: "string", enum: CATEGORIES },
        unread_only: { type: "boolean", description: "Only threads with unread messages." },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    async run(userId, args, appUrl) {
      const view = str(args, "view") ?? "inbox";
      const mailboxId = str(args, "mailbox_id");
      const category = str(args, "category") as MessageCategory | undefined;
      if (category && !CATEGORIES.includes(category)) throw new ToolError(`Unknown category "${category}".`);
      const limit = limitArg(args, 25, 100);
      let rows: ThreadListItem[];
      if (view === "starred") {
        rows = await listStarredThreads(userId, { limit: 200 });
        if (mailboxId) rows = rows.filter(r => r.mailbox_id === mailboxId);
      } else if (view === "archived") {
        rows = await listThreads(userId, { mailboxId, archivedOnly: true, includeMuted: true, limit: 200, category });
      } else if (view === "inbox") {
        rows = await listThreads(userId, { mailboxId, includeMuted: !mailboxId, limit: 200, category });
      } else {
        throw new ToolError(`Unknown view "${view}".`);
      }
      if (bool(args, "unread_only")) rows = rows.filter(r => r.unread_count > 0);
      return { threads: rows.slice(0, limit).map(r => threadRow(r, appUrl)) };
    },
  },
  {
    name: "search_mail",
    title: "Search email",
    description:
      "Full-text search across your mail. Supports operators: from:, to:, subject:, has:attachment, is:unread, is:starred, before:YYYY-MM-DD, after:YYYY-MM-DD, mailbox:<local part or address>. Quote phrases with double quotes. Returns one row per matching thread.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: 'e.g. "invoice from:acme.com after:2026-11-01"' },
        mailbox_id: { type: "string", description: "Limit to one mailbox (from list_mailboxes)." },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    async run(userId, args, appUrl) {
      const query = str(args, "query", true);
      const results = await searchThreads(userId, query, {
        limit: limitArg(args, 25, 100),
        mailboxId: str(args, "mailbox_id"),
      });
      const strip = (s: string) => s.split(SNIPPET_MARK_START).join("").split(SNIPPET_MARK_END).join("");
      return {
        results: results.map(r => ({
          thread_id: r.thread_id,
          message_id: r.message_id,
          subject: r.message_subject ?? r.subject_normalized,
          from: r.from_name ? `${r.from_name} <${r.from_addr}>` : r.from_addr,
          match: strip(r.match_snippet ?? ""),
          last_message_at: iso(r.last_message_at),
          mailbox: `${r.mailbox_local_part}@${r.domain_name}`,
          url: `${appUrl}/inbox/${r.mailbox_id}/${r.thread_id}`,
        })),
      };
    },
  },
  {
    name: "get_thread",
    title: "Read an email thread",
    description:
      "Read every message in a thread: sender, recipients, date, plain-text body and attachment names. Message ids from here are what send_email and create_draft take as reply_to_message_id. Reading doesn't mark the thread read; use update_thread for that.",
    inputSchema: {
      type: "object",
      properties: {
        thread_id: { type: "string" },
      },
      required: ["thread_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    async run(userId, args, appUrl) {
      const threadId = str(args, "thread_id", true);
      const detail = await getThreadDetail(userId, threadId);
      if (!detail) throw new ToolError("Thread not found, or you can't access it.");
      let budget = MAX_THREAD_CHARS;
      const messages = [];
      // Newest last, like the reader. When the thread is huge, keep the
      // latest messages whole and shorten the oldest.
      for (const m of [...detail.messages].reverse()) {
        const body = truncate(await messageBody(m), Math.max(Math.min(MAX_BODY_CHARS, budget), 500));
        budget -= body.length;
        messages.unshift({
          message_id: m.id,
          direction: m.direction,
          from: m.from_name ? `${m.from_name} <${m.from_addr}>` : m.from_addr,
          to: parseAddrList(m.to_json),
          cc: parseAddrList(m.cc_json),
          reply_to: m.reply_to_addr,
          date: iso(m.date),
          subject: m.subject,
          body,
          attachments: m.attachments.map(a => ({
            filename: a.filename,
            content_type: a.content_type,
            size: a.size,
          })),
        });
      }
      const t = detail.thread;
      const latestSubject = [...detail.messages].reverse().find(m => m.subject)?.subject;
      return {
        thread_id: t.id,
        subject: latestSubject ?? t.subject_normalized,
        mailbox_id: t.mailbox_id,
        mailbox: `${t.mailbox_local_part}@${t.domain_name}`,
        your_role: t.user_role,
        starred: t.starred === 1,
        archived: t.archived === 1,
        unread: t.unread_count > 0,
        url: `${appUrl}/inbox/${t.mailbox_id}/${t.id}`,
        messages,
      };
    },
  },
  {
    name: "send_email",
    title: "Send an email",
    description:
      "Send an email now from one of your mailboxes. To reply, pass reply_to_message_id (from get_thread) so it threads correctly; subject then defaults to 'Re: <original>'. body is plain text or HTML. This sends immediately and can't be undone — prefer create_draft when the user hasn't confirmed the exact text.",
    inputSchema: {
      type: "object",
      properties: {
        from_mailbox_id: { type: "string", description: "From list_mailboxes (needs can_send)." },
        to: recipientsSchema,
        cc: recipientsSchema,
        bcc: recipientsSchema,
        subject: { type: "string" },
        body: { type: "string", description: "Plain text or HTML." },
        reply_to_message_id: { type: "string" },
        list_unsubscribe: {
          type: "array",
          items: { type: "string" },
          description:
            "For marketing or announcement mail: unsubscribe links (mailto: or https: URLs) sent as the List-Unsubscribe header, so the recipient's mail app shows an Unsubscribe button.",
        },
        list_unsubscribe_one_click: {
          type: "boolean",
          description:
            "Also send List-Unsubscribe-Post for one-click unsubscribe (RFC 8058). Needs an https: URL in list_unsubscribe that accepts a POST.",
        },
      },
      required: ["from_mailbox_id", "to", "body"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    async run(userId, args, appUrl) {
      const fromMailboxId = str(args, "from_mailbox_id", true);
      const to = strList(args, "to");
      if (to.length === 0) throw new ToolError(`"to" needs at least one address.`);
      const body = str(args, "body", true);
      const replyTo = str(args, "reply_to_message_id");
      let subject = str(args, "subject") ?? "";
      if (replyTo) {
        const threadId = await assertCanReplyTo(userId, replyTo);
        if (!subject) {
          const detail = await getThreadDetail(userId, threadId);
          const parent = detail?.messages.find(m => m.id === replyTo);
          const base = parent?.subject ?? detail?.thread.subject_normalized ?? "";
          subject = /^re:/i.test(base) ? base : `Re: ${base}`;
        }
      }
      if (!subject) throw new ToolError(`"subject" is required for a new email.`);
      try {
        const { messageId, threadId } = await sendMessage(userId, {
          fromMailboxId,
          to,
          cc: strList(args, "cc"),
          bcc: strList(args, "bcc"),
          subject,
          body,
          replyToMessageId: replyTo,
          listUnsubscribe: urlList(args, "list_unsubscribe"),
          listUnsubscribeOneClick: bool(args, "list_unsubscribe_one_click"),
        });
        return { sent: true, message_id: messageId, thread_id: threadId, url: `${appUrl}/inbox/${fromMailboxId}/${threadId}` };
      } catch (e) {
        if (e instanceof SendError) throw new ToolError(e.message);
        throw e;
      }
    },
  },
  {
    name: "create_draft",
    title: "Create a draft",
    description:
      "Save an email as a draft in Orange Inbox without sending it, for the user to review and send from the app. Same fields as send_email.",
    inputSchema: {
      type: "object",
      properties: {
        mailbox_id: { type: "string", description: "From list_mailboxes (needs can_send)." },
        to: recipientsSchema,
        cc: recipientsSchema,
        bcc: recipientsSchema,
        subject: { type: "string" },
        body: { type: "string", description: "Plain text or HTML." },
        reply_to_message_id: { type: "string" },
      },
      required: ["mailbox_id", "body"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    async run(userId, args, appUrl) {
      const mailboxId = str(args, "mailbox_id", true);
      const replyTo = str(args, "reply_to_message_id");
      if (replyTo) await assertCanReplyTo(userId, replyTo);
      try {
        const id = await createDraft(userId, {
          mailbox_id: mailboxId,
          to: strList(args, "to"),
          cc: strList(args, "cc"),
          bcc: strList(args, "bcc"),
          subject: str(args, "subject") ?? "",
          body: str(args, "body", true),
          reply_to_message_id: replyTo ?? null,
        });
        return { draft_id: id, url: `${appUrl}/inbox/drafts` };
      } catch (e) {
        if (e instanceof DraftError) throw new ToolError(e.message);
        throw e;
      }
    },
  },
  {
    name: "update_thread",
    title: "Archive, star or mark a thread",
    description:
      "Change a thread's state: archived (true archives, false moves back to the inbox), starred, or read (false marks it unread). Pass only the fields to change.",
    inputSchema: {
      type: "object",
      properties: {
        thread_id: { type: "string" },
        archived: { type: "boolean" },
        starred: { type: "boolean" },
        read: { type: "boolean" },
      },
      required: ["thread_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(userId, args) {
      const threadId = str(args, "thread_id", true);
      const patch = { archived: bool(args, "archived"), starred: bool(args, "starred"), read: bool(args, "read") };
      const result = await applyThreadPatch(userId, threadId, patch);
      if (!result.ok) {
        throw new ToolError(
          result.error === "forbidden"
            ? "Thread not found, or you can't access it."
            : result.error === "no_changes"
              ? "Pass at least one of archived, starred, read."
              : result.error,
        );
      }
      return { ok: true, thread_id: threadId, ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)) };
    },
  },
];

export function listToolDefinitions() {
  return TOOLS.map(({ name, title, description, inputSchema, annotations }) => ({
    name,
    title,
    description,
    inputSchema,
    annotations: { title, ...annotations },
  }));
}

export async function callTool(userId: string, name: string, args: Args, appUrl: string) {
  const tool = TOOLS.find(t => t.name === name);
  if (!tool) return null;
  return tool.run(userId, args, appUrl);
}

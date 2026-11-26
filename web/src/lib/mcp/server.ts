// Minimal MCP server over the Streamable HTTP transport, stateless.
//
// Every POST carries one JSON-RPC message (or a batch, for older clients) and
// gets a plain application/json reply — the transport allows that instead of
// an SSE stream, and nothing here needs server-initiated messages, sessions
// or streaming. That keeps it a pure request/response handler on Workers.

import { APP_VERSION } from "@/lib/version";
import { ToolError, callTool, listToolDefinitions } from "./tools";

const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];

const INSTRUCTIONS =
  "Orange Inbox is the user's business email. Start with list_mailboxes to see which addresses exist and which can send. " +
  "Use search_mail or list_threads to find mail, then get_thread to read it. " +
  "Ask the user to confirm recipients and wording before send_email; when in doubt, use create_draft so they can send it from the app.";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

type JsonRpcResponse =
  | { jsonrpc: "2.0"; id: string | number | null; result: unknown }
  | { jsonrpc: "2.0"; id: string | number | null; error: { code: number; message: string } };

function ok(id: JsonRpcRequest["id"], result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function fail(id: JsonRpcRequest["id"], code: number, message: string): JsonRpcResponse {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function handleOne(
  msg: JsonRpcRequest,
  userId: string,
  appUrl: string,
): Promise<JsonRpcResponse | null> {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return fail(msg?.id, -32600, "Invalid Request");
  }
  // Notifications (no id) and client responses get no reply.
  if (msg.id === undefined || msg.method.startsWith("notifications/")) return null;

  switch (msg.method) {
    case "initialize": {
      const requested = typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : "";
      return ok(msg.id, {
        protocolVersion: SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "orange-inbox", title: "Orange Inbox", version: APP_VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case "ping":
      return ok(msg.id, {});
    case "tools/list":
      return ok(msg.id, { tools: listToolDefinitions() });
    case "tools/call": {
      const name = msg.params?.name;
      const args = msg.params?.arguments ?? {};
      if (typeof name !== "string") return fail(msg.id, -32602, "Missing tool name");
      if (typeof args !== "object" || args === null || Array.isArray(args)) {
        return fail(msg.id, -32602, "arguments must be an object");
      }
      try {
        const result = await callTool(userId, name, args as Record<string, unknown>, appUrl);
        if (result === null) return fail(msg.id, -32602, `Unknown tool: ${name}`);
        return ok(msg.id, {
          content: [{ type: "text", text: JSON.stringify(result, null, 1) }],
          structuredContent: result,
        });
      } catch (e) {
        // Tool-level failures go back to the model as a result it can read
        // and recover from, not as a protocol error.
        const message =
          e instanceof ToolError ? e.message : "Something went wrong in Orange Inbox. Try again.";
        if (!(e instanceof ToolError)) console.error(`mcp tool ${name} failed`, e);
        return ok(msg.id, { content: [{ type: "text", text: message }], isError: true });
      }
    }
    // Capabilities we don't offer; answer with empty lists rather than errors
    // so clients that probe them don't log noise.
    case "resources/list":
      return ok(msg.id, { resources: [] });
    case "resources/templates/list":
      return ok(msg.id, { resourceTemplates: [] });
    case "prompts/list":
      return ok(msg.id, { prompts: [] });
    default:
      return fail(msg.id, -32601, `Method not found: ${msg.method}`);
  }
}

// Returns the JSON body to send, or null for "202 Accepted, no body".
export async function handleMcpPayload(
  payload: unknown,
  userId: string,
  appUrl: string,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
  if (Array.isArray(payload)) {
    if (payload.length === 0) return fail(null, -32600, "Empty batch");
    const out: JsonRpcResponse[] = [];
    for (const m of payload) {
      const r = await handleOne(m as JsonRpcRequest, userId, appUrl);
      if (r) out.push(r);
    }
    return out.length ? out : null;
  }
  return handleOne(payload as JsonRpcRequest, userId, appUrl);
}

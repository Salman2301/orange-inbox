"use client";

import type { JSX } from "react";
import {
  DecoratorNode,
  type DOMConversionMap,
  type DOMExportOutput,
  type LexicalNode,
  type NodeKey,
  type SerializedLexicalNode,
  type Spread,
} from "lexical";

// A block of HTML the editor carries through untouched: email signatures with
// a logo, inline styles and a layout table. Lexical's own nodes keep only
// structure (no <img>, no style attributes), so a designed signature pasted
// through them loses its logo and gains bordered table cells.
//
// Opt-in only: an element is imported as raw HTML when it carries
// `data-raw-html`. Inbound mail can't use this — sanitizeQuotedHtml strips the
// attribute — and the HTML is still scrubbed here as defence in depth, because
// the node bypasses Lexical's "unknown elements never survive" guarantee.
//
// In the editor it shows as one read-only block (delete it with Backspace like
// an image). It's exported verbatim, so the sent email gets the exact markup.

export const RAW_HTML_ATTR = "data-raw-html";

export type SerializedRawHtmlNode = Spread<{ html: string }, SerializedLexicalNode>;

const BLOCKED_TAGS =
  "script, style, iframe, frame, frameset, object, embed, form, input, button, textarea, select, link, meta, base, noscript, svg, math";

// Remove anything that could run script or reach outside the block. Keeps
// layout, inline styles, images and http(s)/mailto/tel links.
export function scrubRawHtml(html: string): string {
  if (typeof DOMParser === "undefined") return "";
  const doc = new DOMParser().parseFromString(`<body>${html}</body>`, "text/html");
  doc.body.querySelectorAll(BLOCKED_TAGS).forEach((el) => el.remove());
  doc.body.querySelectorAll("*").forEach((el) => {
    for (const attr of [...el.attributes]) {
      const name = attr.name.toLowerCase();
      if (name.startsWith("on") || name === "srcdoc" || name === "formaction") {
        el.removeAttribute(attr.name);
        continue;
      }
      if (name === "href" || name === "src" || name === "xlink:href" || name === "action") {
        const value = attr.value.trim();
        if (!/^(https?:|mailto:|tel:|cid:|#)/i.test(value)) el.removeAttribute(attr.name);
      }
      if (name === "style" && /expression\s*\(|url\s*\(\s*['"]?\s*javascript:/i.test(attr.value)) {
        el.removeAttribute(attr.name);
      }
    }
  });
  return doc.body.innerHTML;
}

export class RawHtmlNode extends DecoratorNode<JSX.Element> {
  __html: string;

  static getType(): string {
    return "raw-html";
  }

  static clone(node: RawHtmlNode): RawHtmlNode {
    return new RawHtmlNode(node.__html, node.__key);
  }

  constructor(html: string, key?: NodeKey) {
    super(key);
    this.__html = html;
  }

  static importDOM(): DOMConversionMap | null {
    const convert = (el: HTMLElement) =>
      el.hasAttribute(RAW_HTML_ATTR)
        ? {
            // Children are not walked into Lexical nodes: a decorator node
            // can't hold them, so the whole subtree lives in __html.
            conversion: (dom: HTMLElement) => ({ node: $createRawHtmlNode(dom.outerHTML) }),
            priority: 4 as const,
          }
        : null;
    return { div: convert, table: convert };
  }

  static importJSON(json: SerializedRawHtmlNode): RawHtmlNode {
    return $createRawHtmlNode(json.html);
  }

  exportJSON(): SerializedRawHtmlNode {
    return { ...super.exportJSON(), type: "raw-html", version: 1, html: this.__html };
  }

  exportDOM(): DOMExportOutput {
    const template = document.createElement("template");
    template.innerHTML = scrubRawHtml(this.__html);
    const element = template.content.firstElementChild as HTMLElement | null;
    return { element: element ?? document.createElement("div") };
  }

  createDOM(): HTMLElement {
    const div = document.createElement("div");
    div.className = "my-2";
    div.contentEditable = "false";
    return div;
  }

  updateDOM(): false {
    return false;
  }

  isInline(): false {
    return false;
  }

  getTextContent(): string {
    if (typeof DOMParser === "undefined") return "";
    return new DOMParser().parseFromString(this.__html, "text/html").body.textContent ?? "";
  }

  decorate(): JSX.Element {
    return <div dangerouslySetInnerHTML={{ __html: scrubRawHtml(this.__html) }} />;
  }
}

export function $createRawHtmlNode(html: string): RawHtmlNode {
  return new RawHtmlNode(html);
}

export function $isRawHtmlNode(node: LexicalNode | null | undefined): node is RawHtmlNode {
  return node instanceof RawHtmlNode;
}

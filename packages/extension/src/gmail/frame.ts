/**
 * The sandboxed plaintext frame (SPEC.md §3, issue #6 deliverable 3).
 *
 * Plaintext is rendered **only** inside an extension-owned iframe, and
 * the frame is built so the content script *cannot* read it back:
 *
 * - `sandbox="allow-scripts"` with **no** `allow-same-origin` makes the
 *   frame an opaque origin: even though the content script created the
 *   element, `frame.contentDocument` is null to it and any DOM the
 *   renderer builds inside is unreachable from the page's script.
 * - The frame loads `chrome-extension://…/render.html` — our own
 *   document, never gmail.com — and everything crosses the boundary
 *   as `postMessage`: ciphertext in, plaintext out *to the frame*, and
 *   the content script's only receipt is an ack.
 *
 * The message protocol here is deliberately narrow: one direction
 * carries ciphertext plus the page's own thread id and subject line
 * (facts the content script legitimately has — it reads them off the
 * page), the other carries a status. The status may additionally
 * carry the message's **sealed** search-index entry (§8): the frame
 * builds and seals it where plaintext exists, so only ciphertext
 * ever crosses back. A plaintext-bearing message arriving at the
 * content script would be a protocol violation, and
 * {@link listenForFrameEvents} only ever hands the caller status
 * messages.
 */

import type { MessageFormat } from "@gossip/core";

/** Ciphertext request: content script → frame. */
export const DECRYPT_REQUEST = "gossip-decrypt-request" as const;
/**
 * Status ack: frame → content script. Never carries plaintext; may
 * carry the message's *sealed* index entry (§8) — ciphertext under
 * the index key, never the text it indexes.
 */
export const DECRYPT_STATUS = "gossip-decrypt-status" as const;

/**
 * The origin a sandboxed frame's messages carry: an opaque origin
 * (§3 — `sandbox="allow-scripts"` without `allow-same-origin`)
 * serializes as the string `"null"` per the HTML spec. A status from
 * any other origin means the frame is not running sandboxed the way
 * §3 requires, and is dropped: window identity authenticates the
 * sender, this asserts the sandbox property itself.
 */
export const OPAQUE_ORIGIN = "null";
/**
 * What the content script sends in: the ciphertext block it read off
 * the page, plus the two page facts the frame needs to build a §8
 * index entry — the thread id a search hit links back to, and
 * Gmail's own subject line (plaintext in the page either way, so
 * sending it inward gives away nothing the page did not already
 * show).
 */
export interface DecryptRequest {
  readonly type: typeof DECRYPT_REQUEST;
  /** Which message this request is about (index within the page). */
  readonly messageId: string;
  readonly ciphertext: string;
  readonly format: MessageFormat;
  /** Gmail thread id; null when the page exposed none — not indexed. */
  readonly threadId: string | null;
  /** Gmail's subject line for the message; null when absent. */
  readonly subject: string | null;
}

/** What the frame reports back — and *all* it may report back. */
export interface DecryptStatus {
  readonly type: typeof DECRYPT_STATUS;
  /** Which message the status is about (index within the page). */
  readonly messageId: string;
  readonly status: "rendered" | "failed";
  /**
   * The signature check's outcome, when the renderer performed one.
   * This is a *verdict bit*, not message content: it lets the content
   * script recompute the §7.5 badge (`identity-signed` is only ever
   * claimed after a check came back valid) without ever seeing the
   * plaintext the verdict is about.
   */
  readonly signature?: "valid" | "invalid";
  /** Why it failed — a reason string, never message content. */
  readonly reason?: string;
  /**
   * The message's §8 search-index entry, **already sealed inside the
   * frame**: `[GSIX][version][nonce][ciphertext+tag]` under the
   * index key, produced where plaintext exists so what crosses the
   * boundary is ciphertext, never the text it indexes. Absent when
   * the index is off or locked, when the message has no thread id to
   * link a hit back to, or when the decrypt failed.
   */
  readonly indexed?: Uint8Array;
}

/**
 * Build the frame element for one message.
 *
 * @param document - the page document to insert into (the caller
 *   places it; this only builds it).
 * @param frameUrl - the extension URL of the renderer page
 *   (`chrome.runtime.getURL("render.html")` in production): the
 *   extension id is per-install, so the URL is injected, never
 *   hardcoded.
 * @returns the iframe, sandboxed to an opaque origin and pointed at
 *   the extension's renderer page.
 */
export function createSecureFrame(
  document: Document,
  frameUrl: string,
): HTMLIFrameElement {
  if (document === null || typeof document !== "object") {
    throw new Error("gossip: createSecureFrame needs a document");
  }
  if (typeof frameUrl !== "string" || frameUrl === "") {
    throw new Error("gossip: createSecureFrame needs the renderer page URL");
  }
  const frame = document.createElement("iframe");
  // Opaque origin: no allow-same-origin, so the content script can
  // never reach into the frame's document (SPEC §3).
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("data-gossip-frame", "1");
  frame.setAttribute("title", "Gossip decrypted message");
  frame.src = frameUrl;
  return frame;
}

/**
 * Send a message's ciphertext to a frame for decryption and
 * rendering, together with the page identity the frame needs to
 * build the §8 index entry (thread id and subject — the frame is
 * where plaintext exists, so the entry is built and sealed there).
 *
 * The content script passes the block it read off the page — which
 * it already has — and receives plaintext nowhere: the frame renders
 * it and acks with {@link DECRYPT_STATUS} only, carrying sealed index
 * bytes when it built an entry.
 *
 * @param threadId - the Gmail thread id, or null when the page
 *   exposed none (such a message is rendered but never indexed — §8
 *   hits must link back to a thread).
 * @param subject - Gmail's subject line, or null when absent.
 * @returns false when the frame cannot be reached (not loaded yet) —
 *   the caller retries on load rather than failing the message.
 */
export function requestDecryption(
  frame: HTMLIFrameElement,
  messageId: string,
  ciphertext: string,
  format: MessageFormat,
  threadId: string | null,
  subject: string | null,
): boolean {
  const target = frame.contentWindow;
  if (target === null) {
    return false;
  }
  target.postMessage(
    { type: DECRYPT_REQUEST, messageId, ciphertext, format, threadId, subject },
    // "*" is required, not carelessness: the frame is sandboxed to an
    // opaque origin (§3), which serializes as "null" and matches no
    // targetOrigin string. The frame authenticates the sender by
    // window identity — `event.source === window.parent` — which is
    // the check that carries the weight here.
    "*",
  );
  return true;
}

/**
 * Listen for frame status messages, filtering to *our* frame (window
 * identity), the sandbox's opaque origin, and the status type —
 * anything else (a page message, a different frame, a plaintext-bearing
 * protocol violation) is ignored and never reaches the handler. The one
 * non-scalar field a status may carry — the sealed §8 index bytes — is
 * checked to be what it claims to be, so a malformed stand-in is
 * dropped at the boundary instead of reaching a caller that would
 * store it.
 *
 * @returns a detach function for the listener.
 */
export function listenForFrameEvents(
  window: Window,
  frame: HTMLIFrameElement,
  onStatus: (status: DecryptStatus) => void,
): () => void {
  const handler = (event: MessageEvent<unknown>): void => {
    if (event.source !== frame.contentWindow) {
      return;
    }
    // Our frame is sandboxed (§3), so its messages carry the opaque
    // origin "null". Anything else means the sandbox is not in place
    // — a build regression this boundary catches rather than trusts.
    if (event.origin !== OPAQUE_ORIGIN) {
      return;
    }
    const data = event.data;
    if (
      data === null ||
      typeof data !== "object" ||
      (data as { type?: unknown }).type !== DECRYPT_STATUS
    ) {
      return;
    }
    const status = data as DecryptStatus;
    if (typeof status.messageId !== "string" || typeof status.status !== "string") {
      return;
    }
    if (status.indexed !== undefined && !(status.indexed instanceof Uint8Array)) {
      return;
    }
    onStatus(status);
  };
  window.addEventListener("message", handler);
  return () => window.removeEventListener("message", handler);
}

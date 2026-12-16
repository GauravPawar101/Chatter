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
 * carries ciphertext (which the content script legitimately has — it
 * reads it off the page), the other carries nothing back but a
 * status. A plaintext-bearing message arriving at the content script
 * would be a protocol violation, and {@link listenForFrameEvents}
 * only ever hands the caller status messages.
 */

/** Ciphertext request: content script → frame. */
export const DECRYPT_REQUEST = "gossip-decrypt-request" as const;
/** Status ack: frame → content script. Never carries plaintext. */
export const DECRYPT_STATUS = "gossip-decrypt-status" as const;

/** The extension origin every frame message must come from / go to. */
export const FRAME_ORIGIN = "chrome-extension://gossip";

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
}

/**
 * Build the frame element for one message.
 *
 * @param document - the page document to insert into (the caller
 *   places it; this only builds it).
 * @returns the iframe, sandboxed to an opaque origin and pointed at
 *   the extension's renderer page.
 */
export function createSecureFrame(document: Document): HTMLIFrameElement {
  if (document === null || typeof document !== "object") {
    throw new Error("gossip: createSecureFrame needs a document");
  }
  const frame = document.createElement("iframe");
  // Opaque origin: no allow-same-origin, so the content script can
  // never reach into the frame's document (SPEC §3).
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("data-gossip-frame", "1");
  frame.setAttribute("title", "Gossip decrypted message");
  frame.src = `${FRAME_ORIGIN}/render.html`;
  return frame;
}

/**
 * Send ciphertext to a frame for decryption and rendering.
 *
 * The content script passes the block it read off the page — which it
 * already has — and receives plaintext nowhere: the frame renders it
 * and acks with {@link DECRYPT_STATUS} only.
 *
 * @returns false when the frame cannot be reached (not loaded yet) —
 *   the caller retries on load rather than failing the message.
 */
export function requestDecryption(
  frame: HTMLIFrameElement,
  messageId: string,
  ciphertext: string,
  format: "openpgp" | "gossip",
): boolean {
  const target = frame.contentWindow;
  if (target === null) {
    return false;
  }
  target.postMessage(
    { type: DECRYPT_REQUEST, messageId, ciphertext, format },
    FRAME_ORIGIN,
  );
  return true;
}

/**
 * Listen for frame status messages, filtering to *our* frame, our
 * origin, and the status type — anything else (a page message, a
 * different frame, a plaintext-bearing protocol violation) is ignored
 * and never reaches the handler.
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
    if (event.origin !== FRAME_ORIGIN) {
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
    onStatus(status);
  };
  window.addEventListener("message", handler);
  return () => window.removeEventListener("message", handler);
}

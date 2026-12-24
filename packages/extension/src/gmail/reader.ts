/**
 * The reading pipeline (SPEC.md §7.5, issue #6 done-when).
 *
 * One pass over one message root: extract the body through the
 * canary's selector, detect its format (§2.5), look the sender up,
 * ask core's `readingDecision` what to do, and render exactly that —
 * a banner (§7.5), a sandboxed frame with the ciphertext (§3), or
 * nothing at all.
 *
 * The pipeline holds no crypto and no keys: decryption happens inside
 * the frame (or the background worker behind it), and this module only
 * ever hands the frame the ciphertext it read off the page — which the
 * content script legitimately has. What it must never do is put
 * plaintext anywhere, and it has no code path that could: plaintext
 * enters the DOM only inside the opaque-origin frame.
 *
 * Gmail DOM knowledge stays in `selectors.ts`: the thread id, the
 * subject line, and the sender address come from helper functions
 * *there*, so this file contains no Gmail class name (the canary's
 * one-file rule checks).
 */

import {
  detectMessage,
  readingDecision,
  signatureBadge,
  type MessageFormat,
  type ReadAction,
  type ReadReason,
  type ReadingMode,
  type SignatureBadge,
  type SignatureState,
  type ThreadChoice,
} from "@gossip/core";

import { renderBanner, removeBanner, updateBannerBadge } from "./banner.js";
import {
  createSecureFrame,
  requestDecryption,
  type DecryptStatus,
} from "./frame.js";
import { GMAIL_SELECTORS, senderAddressOf, subjectOf, threadIdOf } from "./selectors.js";

/** Per-thread memory, whatever backs it (storage in the extension). */
export interface ThreadChoiceStore {
  get(threadId: string): ThreadChoice | undefined;
  set(threadId: string, choice: ThreadChoice): void;
}

/** What the sender lookup knows about one address. */
export interface ContactState {
  /** Fingerprint verified out of band (§7.3). */
  readonly verified: boolean;
  /** The contact has a Gossip bundle — the capability fact (§4.6). */
  readonly hasGossipBundle: boolean;
}

/** Everything the pipeline needs from outside. */
export interface ReadingPorts {
  /** The §5 Reading mode. */
  readonly mode: ReadingMode;
  /** Remembered per-thread choices. */
  readonly threads: ThreadChoiceStore;
  /** Sender lookup by canonical address; null = unknown sender. */
  readonly contact: (senderAddress: string) => ContactState | null;
}

/** What happened to one message. */
export type MessageOutcome =
  | { readonly state: "none" }
  | { readonly state: "truncated"; readonly format: MessageFormat }
  | {
      readonly state: "encrypted";
      readonly format: MessageFormat;
      readonly action: ReadAction;
      readonly reason: ReadReason;
      readonly badge: SignatureBadge;
      readonly threadId: string | null;
    };

/** An in-memory thread store — the tests' and the fallback's shape. */
export function memoryThreadStore(
  initial: Record<string, ThreadChoice> = {},
): ThreadChoiceStore {
  const choices = new Map<string, ThreadChoice>(Object.entries(initial));
  return {
    get: (threadId) => choices.get(threadId),
    set: (threadId, choice) => {
      choices.set(threadId, choice);
    },
  };
}

/**
 * The badge owed for a sender at a given signature state — the one
 * place the pipeline computes it, so banner-time and post-decrypt
 * badges cannot diverge.
 */
export function badgeFor(
  ports: ReadingPorts,
  senderAddress: string,
  signature: SignatureState,
): SignatureBadge {
  const contact = ports.contact(senderAddress);
  return signatureBadge({
    // An unknown sender has no pin and no bundle: classical-only is
    // the honest capability answer (§4.6), not a guess at trust.
    hasGossipBundle: contact?.hasGossipBundle ?? false,
    signature,
    contactVerified: contact?.verified ?? false,
  });
}

/**
 * Read one message root and render what the policy says.
 *
 * @param messageRoot - one `messageRoot` element from the canary.
 * @param ports - mode, thread memory, sender lookup.
 * @param onDecrypt - invoked with the block when the user (or the
 *   mode) chooses Decrypt; the caller owns the frame wiring, so this
 *   module stays testable without a real renderer.
 * @returns what happened to the message.
 */
export function readMessage(
  messageRoot: Element,
  ports: ReadingPorts,
  onDecrypt: (block: { text: string; format: MessageFormat }, threadId: string | null) => void,
): MessageOutcome {
  if (messageRoot === null || typeof messageRoot !== "object") {
    throw new Error("gossip: readMessage needs a message root element");
  }
  const body = messageRoot.querySelector(GMAIL_SELECTORS.messageBody);
  if (body === null) {
    throw new Error(
      `gossip: Gmail DOM shifted — no element matches ` +
        `${GMAIL_SELECTORS.messageBody} inside the message root`,
    );
  }

  const detection = detectMessage(body.textContent ?? "");
  if (detection.state === "none") {
    removeBanner(messageRoot);
    return { state: "none" };
  }
  if (detection.state === "truncated") {
    // §2.5: warn, never render raw ciphertext as if it were plain.
    // No banner with a Decrypt button — there is nothing to decrypt.
    removeBanner(messageRoot);
    messageRoot.setAttribute("data-gossip-truncated", detection.format);
    return { state: "truncated", format: detection.format };
  }
  messageRoot.removeAttribute("data-gossip-truncated");

  const threadId = threadIdOf(messageRoot);
  const senderAddress = senderAddressOf(messageRoot) ?? "";
  const contact = ports.contact(senderAddress);
  const decision = readingDecision({
    mode: ports.mode,
    threadChoice: threadId === null ? undefined : ports.threads.get(threadId),
    contactVerified: contact?.verified ?? false,
  });
  const badge = badgeFor(ports, senderAddress, "none");

  if (decision.action === "show-banner") {
    renderBanner(messageRoot, {
      badge,
      onDecrypt: () => {
        if (threadId !== null) {
          ports.threads.set(threadId, "decrypt");
        }
        onDecrypt(detection.block, threadId);
      },
      onLeavePlain: () => {
        if (threadId !== null) {
          ports.threads.set(threadId, "plain");
        }
        removeBanner(messageRoot);
      },
    });
  } else if (decision.action === "leave-plain") {
    removeBanner(messageRoot);
  } else {
    // auto-decrypt: straight to the frame path (§3), no banner.
    removeBanner(messageRoot);
    onDecrypt(detection.block, threadId);
  }

  return {
    state: "encrypted",
    format: detection.block.format,
    action: decision.action,
    reason: decision.reason,
    badge,
    threadId,
  };
}

/**
 * Mount the sandboxed frame for a chosen block and hand it the
 * ciphertext. The frame is opaque-origin (§3): the content script
 * passes bytes it already has off the page and gets no plaintext
 * back — only a status ack, which may carry the message's *sealed*
 * §8 index entry (ciphertext built inside the frame).
 *
 * The message's thread id and subject ride along with the request:
 * they are page facts the content script legitimately reads, and the
 * frame needs them to build the index entry where plaintext exists
 * (§8 — plaintext itself never crosses).
 *
 * @param frameUrl - the renderer page's extension URL (injected:
 *   the extension id is per-install).
 * @returns the frame element, for the caller to place or inspect.
 */
export function mountDecryptionFrame(
  messageRoot: Element,
  block: { text: string; format: MessageFormat },
  messageId: string,
  frameUrl: string,
): HTMLIFrameElement {
  const frame = createSecureFrame(messageRoot.ownerDocument, frameUrl);
  messageRoot.appendChild(frame);
  const send = (): boolean =>
    requestDecryption(
      frame,
      messageId,
      block.text,
      block.format,
      threadIdOf(messageRoot),
      subjectOf(messageRoot),
    );
  // The immediate send can race the frame's own load: a fresh iframe
  // starts at about:blank, where no listener exists, so the first
  // request may be delivered to a document that never reads it. Send
  // again once the renderer page has loaded — a duplicate is safe by
  // construction: the renderer empties its stage before every
  // attempt, the status fold is idempotent, and the §8 entry for a
  // thread overwrites itself (§8, one entry per thread).
  send();
  frame.addEventListener("load", send, { once: true });
  return frame;
}

/**
 * Fold a frame status ack into the message's badge (§7.5).
 *
 * The ack carries a signature *verdict* — never the plaintext it is a
 * verdict about — and this is the only path by which a badge can
 * become `identity-signed`: a check came back valid. No signature in
 * the ack means nothing was checked and nothing changes.
 *
 * @returns the badge now owed, or null when the ack carried no
 *   verdict (the caller has nothing to re-render).
 */
export function applySignatureVerdict(
  messageRoot: Element,
  ports: ReadingPorts,
  status: DecryptStatus,
): SignatureBadge | null {
  if (status.signature === undefined) {
    return null;
  }
  const senderAddress = senderAddressOf(messageRoot) ?? "";
  const badge = badgeFor(ports, senderAddress, status.signature);
  // Updates in place when the banner is still up (the banner-flow
  // case); returns false on the auto-decrypt flow, where the frame —
  // not a banner — is what the user is looking at. Either way the
  // caller gets the badge it now owes.
  updateBannerBadge(messageRoot, badge);
  return badge;
}

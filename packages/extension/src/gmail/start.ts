/**
 * The Gmail content script's boot loop and frame relay (SPEC.md §3,
 * §7.5, §8; issue #10).
 *
 * Everything above this file is pure or browser-free; this is where
 * the pieces are assembled against a real page:
 *
 * - **Boot**: load the §5 mode and remembered thread choices once,
 *   scan the conversation, then watch for Gmail's SPA adding message
 *   roots and scan again — Gmail never reloads, so without the
 *   observer a thread opened after boot would stay undecrypted.
 * - **Rescan discipline**: only mutations that *add a message root*
 *   trigger a scan. Our own writes (a banner, a frame) never add a
 *   message root, so the loop cannot feed itself; a message that
 *   already carries a frame is not given a second one, so a rescan
 *   cannot stack a second decrypt on the same ciphertext.
 * - **The relay**: a frame status (with its sealed §8 entry) is
 *   converted to its JSON-safe wire shape and handed to the
 *   reconnecting sender — the background worker may have shut down
 *   since the last message, and an entry that finds a dead port
 *   reconnects rather than disappearing.
 *
 * The contact lookup answers `null` (unknown sender) until contact
 * pin storage exists: an unknown sender is an *unverified* sender,
 * which is the fail-closed side of §7.2 — it can cost the
 * verified-contact fast path, never grant it.
 */

import { createReconnectingSender, type PortFactory, type Report } from "../background/ports.js";
import { CONTENT_MESSAGE, CONTENT_PORT, toWireStatus } from "../background/protocol.js";

import {
  chromeSettingsPort,
  prepareReadingPorts,
  scanConversation,
  type StorageLocal,
} from "./content.js";
import { listenForFrameEvents } from "./frame.js";
import { mountDecryptionFrame, type MessageOutcome } from "./reader.js";
import { GMAIL_SELECTORS } from "./selectors.js";

/** What the content script's wiring is built from. */
export interface GmailContentOptions {
  readonly document: Document;
  readonly window: Window;
  /** `chrome.storage.local` (declared structurally, as everywhere here). */
  readonly storage: StorageLocal;
  /** Opens a runtime port (production: `browser.runtime.connect`). */
  readonly connect: PortFactory;
  /** The renderer page URL — `browser.runtime.getURL("render.html")`, per install. */
  readonly frameUrl: string;
  /** The MutationObserver constructor (tests pass jsdom's). */
  readonly mutationObserver: typeof MutationObserver;
  /** Failures that must not vanish: relay writes, thread-choice persistence. */
  readonly report: Report;
}

/** The mounted content-script wiring. */
export interface GmailContent {
  /** Scan the conversation now (the boot scan already ran once). */
  scan(): MessageOutcome[];
  /** Stop observing and detach every frame listener. */
  dispose(): void;
}

/** Does this added node put a message root into the document? */
function addsMessageRoot(node: Node): boolean {
  // Only element nodes can be or contain a message root; text and
  // comment nodes ride along in the same records and are skipped.
  if (node.nodeType !== 1) {
    return false;
  }
  const element = node as Element;
  return (
    element.matches(GMAIL_SELECTORS.messageRoot) ||
    element.querySelector(GMAIL_SELECTORS.messageRoot) !== null
  );
}

/**
 * Wire the reading pipeline to a live Gmail conversation.
 *
 * @param options - the page, storage, port factory, and sinks.
 * @returns the handle: an explicit `scan()` for callers that want
 *   one, and `dispose()` to stop watching.
 * @throws whatever the boot scan throws (a DOM drift is loud, §7.5):
 *   the observer is attached only after the first scan succeeds, so
 *   a failed boot fails whole rather than half-working.
 */
export async function startGmailContent(options: GmailContentOptions): Promise<GmailContent> {
  const settingsPort = chromeSettingsPort(options.storage);
  const ports = await prepareReadingPorts(
    options.document,
    settingsPort,
    // No pin store yet (#10): unknown sender, hence unverified —
    // the fail-closed reading of §7.2, never a defaulted one.
    () => null,
    (error) => options.report(error),
  );

  const sender = createReconnectingSender(options.connect, CONTENT_PORT, options.report);
  const detachers = new Set<() => void>();
  let nextMessageId = 0;

  const onDecrypt = (
    block: { text: string; format: "openpgp" | "gossip" },
    threadId: string | null,
    messageRoot: Element,
  ): void => {
    // One frame per message. The rescan loop below can revisit a
    // message whose choice is already "decrypt"; a second frame
    // would be a second decrypt of the same bytes and a second
    // plaintext render of one message (§3: one place per message).
    if (messageRoot.querySelector('[data-gossip-frame="1"]') !== null) {
      return;
    }
    nextMessageId += 1;
    const frame = mountDecryptionFrame(
      messageRoot,
      block,
      `gossip-${nextMessageId}`,
      options.frameUrl,
    );
    detachers.add(
      listenForFrameEvents(options.window, frame, (status) => {
        // Wire shape at the sender: the sealed §8 bytes cross as
        // numbers so the message survives either serialization the
        // two browsers use (protocol.ts).
        sender.send({
          type: CONTENT_MESSAGE,
          threadId,
          status: toWireStatus(status),
        });
      }),
    );
  };

  function scan(): MessageOutcome[] {
    return scanConversation(options.document, ports, onDecrypt);
  }

  // The boot scan: loud on drift (§7.5), before any observer exists.
  scan();

  const observer = new options.mutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (addsMessageRoot(node)) {
          scan();
          return; // one scan per batch: the rest is already covered
        }
      }
    }
  });
  observer.observe(options.document.documentElement, {
    childList: true,
    subtree: true,
  });

  return {
    scan,
    dispose: (): void => {
      observer.disconnect();
      for (const detach of detachers) {
        detach();
      }
      detachers.clear();
    },
  };
}

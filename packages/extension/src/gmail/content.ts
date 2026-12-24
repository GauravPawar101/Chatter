/**
 * The content-script entry points (SPEC.md §3, §7.5; issue #6).
 *
 * Two jobs, both thin:
 *
 * - **Prepare** the reading ports: read the §5 mode and the
 *   remembered thread choices out of storage once, up front, so the
 *   per-message decision path (`readMessage`) stays synchronous and
 *   pure (§7.5).
 * - **Scan** every message root in the conversation and let the
 *   pipeline decide each one.
 *
 * The `chrome.*` surface appears exactly once, behind
 * {@link chromeSettingsPort}, so everything above it is testable
 * against a fake port and nothing else in the package needs a browser
 * to run.
 */

import type { ContactState, MessageOutcome, ReadingPorts } from "./reader.js";

import { readMessage } from "./reader.js";
import { GMAIL_SELECTORS, threadIdOf } from "./selectors.js";
import {
  cachedThreadStore,
  loadReadingMode,
  loadThreadChoices,
  type PersistErrorHandler,
  type SettingsPort,
} from "./settings.js";

/**
 * The slice of `chrome.storage.local` this package uses — declared
 * structurally so tests can pass a fake without a `chrome` global.
 */
export interface StorageLocal {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

/**
 * Adapt `chrome.storage.local` to the {@link SettingsPort} shape.
 *
 * `get` returns Chrome's keyed object; a missing key comes back
 * absent from that object, which the port surfaces as `undefined` —
 * the "fresh profile" signal `loadReadingMode` expects.
 */
export function chromeSettingsPort(local: StorageLocal): SettingsPort {
  return {
    async get(key) {
      const stored = await local.get(key);
      return stored[key];
    },
    async set(key, value) {
      await local.set({ [key]: value });
    },
  };
}

/**
 * The ports {@link prepareReadingPorts} builds: the plain reading
 * ports plus a `persist()` on the thread store, so a caller can flush
 * a remembered click to storage (tests and the content script's
 * shutdown path).
 */
export interface PreparedReadingPorts extends ReadingPorts {
  readonly threads: ReadingPorts["threads"] & { persist(): Promise<void> };
}

/**
 * Build the {@link ReadingPorts} for one conversation: mode and
 * thread memory loaded from storage, sender lookup injected.
 *
 * @param document - the page, scanned for thread ids up front so the
 *   thread store can be pre-loaded (reads are then synchronous).
 * @param port - storage.
 * @param contact - the sender lookup (§7.2 pins).
 * @param onPersistError - called if a thread-choice write fails; the
 *   click still holds for this page load (§7.5).
 */
export async function prepareReadingPorts(
  document: Document,
  port: SettingsPort,
  contact: (senderAddress: string) => ContactState | null,
  onPersistError: PersistErrorHandler = () => {},
): Promise<PreparedReadingPorts> {
  const mode = await loadReadingMode(port);
  const threadIds: string[] = [];
  for (const root of document.querySelectorAll(GMAIL_SELECTORS.messageRoot)) {
    const threadId = threadIdOf(root);
    if (threadId !== null) {
      threadIds.push(threadId);
    }
  }
  const choices = await loadThreadChoices(port, threadIds);
  return {
    mode,
    threads: cachedThreadStore(port, choices, onPersistError),
    contact,
  };
}

/**
 * Run the reading pipeline over every message in the conversation.
 *
 * @param document - the page (or a fixture of it).
 * @param ports - prepared by {@link prepareReadingPorts}.
 * @param onDecrypt - the decrypt path the banners and the
 *   auto-decrypt mode hand the ciphertext block to (§3: it mounts
 *   the frame; plaintext never comes back this way). The message
 *   root rides along so the caller can mount the frame into the
 *   message it belongs to.
 * @returns one outcome per message root, in document order.
 */
export function scanConversation(
  document: Document,
  ports: ReadingPorts,
  onDecrypt: (
    block: { text: string; format: "openpgp" | "gossip" },
    threadId: string | null,
    messageRoot: Element,
  ) => void,
): MessageOutcome[] {
  // One message's failure is not caught here on purpose: a missing
  // body is a DOM shift, and the pipeline's contract (§7.5) is to
  // throw an error naming the selector. Swallowing it would render
  // the drifted message as "nothing to do" — the silent failure the
  // canary exists to prevent.
  const outcomes: MessageOutcome[] = [];
  for (const root of document.querySelectorAll(GMAIL_SELECTORS.messageRoot)) {
    outcomes.push(
      readMessage(root, ports, (block, threadId) => onDecrypt(block, threadId, root)),
    );
  }
  return outcomes;
}

/**
 * The background-side fold of a frame status into the index
 * (SPEC.md §3, §8; issue #9).
 *
 * The frame is where plaintext exists, so the frame is where the
 * entry is built and sealed (§8); this module is where those sealed
 * bytes finally reach the store — and where every "there is nothing
 * to store" case is decided *without* plaintext ever being involved:
 *
 * - a status with no `indexed` field carried nothing (the index is
 *   off or locked at the frame, or the message had no thread id);
 * - a status that did not render has no entry — bytes riding along
 *   on a failure are a protocol anomaly, and the safe direction is
 *   to write nothing, never an entry for a message that failed;
 * - a status that arrives after `lock` stores nothing: the key is
 *   gone, the plaintext died with the frame, and §8's honest answer
 *   is "rendered but not indexed";
 * - a message with no thread id cannot be linked back to (§8), so it
 *   is not written.
 *
 * Everything else goes through `service.index`, which re-opens the
 * bytes under the store's own key before the port sees them — a
 * refusal there (wrong key, wrong thread, forbidden body) propagates
 * and is never swallowed into a record the user believes is stored.
 *
 * The `chrome.runtime` port that will carry statuses from the
 * content script to this background context is #10's wiring; the
 * fold itself is here, testable without a browser.
 */

import type { SearchIndexMode } from "@gossip/core";

import type { DecryptStatus } from "../gmail/frame.js";
import type { IndexService } from "./service.js";

/** What the fold needs: the service plus the facts about the mount. */
export interface IndexStatusContext {
  /** The background's index — the only thing allowed to write it. */
  readonly service: Pick<IndexService, "unlocked" | "index">;
  /**
   * The thread the frame was mounted for — the same value the
   * request carried inward — or `null` when the page exposed none.
   */
  readonly threadId: string | null;
  /** The §5 Search level as it stands when the status arrives. */
  readonly level: SearchIndexMode;
}

/**
 * Hand a frame status's sealed entry to the index service.
 *
 * @returns `true` when sealed bytes were handed to the service (the
 *   service itself then decides whether they are written — `off`
 *   writes nothing). `false` when there was nothing to store.
 * @throws whatever `service.index` throws: a refusal that should
 *   have stored (verification, storage) surfaces here; it is never
 *   caught and turned into a silent skip.
 */
export async function indexFrameStatus(
  status: DecryptStatus,
  context: IndexStatusContext,
): Promise<boolean> {
  if (status.indexed === undefined) return false;
  if (status.status !== "rendered") return false;
  // Locked = the key is gone (§8). There is nothing to open the
  // bytes with and no plaintext left to seal again — skipping is the
  // spec's answer for this race, not a swallowed failure: the
  // service would refuse, and it would be right to.
  if (!context.service.unlocked) return false;
  if (context.threadId === null || context.threadId === "") return false;
  await context.service.index({
    sealed: status.indexed,
    threadId: context.threadId,
    level: context.level,
  });
  return true;
}

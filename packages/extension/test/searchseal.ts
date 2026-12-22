/**
 * A frame stand-in for the index tests (SPEC.md §8).
 *
 * Production seals index entries inside the sandboxed frame, where
 * plaintext exists, under a key the background arms it with. These
 * tests drive `addSealed` / `service.index` with the same bytes a
 * real frame produces: the entry goes through core's public
 * `sealIndexEntry`, the salt comes from the store's own header
 * record, and the key is derived from the passphrase that opened the
 * store — so nothing here can agree with the store by accident.
 *
 * Test-only, and deliberately so: production never re-derives from
 * the passphrase (the background holds the derived key), and this
 * helper reads the header straight off the port the way an attacker
 * with the passphrase but not the key would — which is exactly the
 * capability the tests need.
 */

import {
  bodyForLevel,
  decodeIndexHeader,
  deriveIndexKey,
  sealIndexEntry,
  type SearchIndexMode,
} from "@gossip/core";

import { INDEX_HEADER_KEY, type IndexStorePort } from "../src/search/store";

/** What the frame seals for one message — the split's output (§7.6). */
export interface SealableEntry {
  readonly threadId: string;
  readonly subject: string;
  readonly body: string;
  /** Epoch milliseconds — the expiry stamp baked into the entry. */
  readonly indexedAt: number;
}

export interface FrameSealer {
  /**
   * Seal one entry the way the frame does at `level`: the §5 level
   * is applied *before* the seal (`subjects` → `body: null` inside
   * the ciphertext, `off` is not this function's decision — the
   * frame builds nothing at all and so never calls the store).
   */
  seal(entry: SealableEntry, level?: SearchIndexMode): Uint8Array;
}

/**
 * Build a sealer for a store that already exists (header written).
 *
 * @param port - the store's port; its header supplies salt and cost.
 * @param passphrase - the passphrase the store was opened under;
 *   a different one yields a key that opens nothing (the negative
 *   case some tests want on purpose).
 * @throws {Error} When no header record exists yet — the store must
 *   be created first, exactly as production creates it on first open.
 */
export async function sealerFor(
  port: IndexStorePort,
  passphrase: string,
): Promise<FrameSealer> {
  const stored = await port.get(INDEX_HEADER_KEY);
  if (typeof stored !== "string") {
    throw new Error(
      "gossip test helper: no index header to seal under — open the store first",
    );
  }
  const header = decodeIndexHeader(stored);
  const key = await deriveIndexKey(passphrase, header);
  return {
    seal: (entry, level = "full") =>
      sealIndexEntry(key, header.salt, {
        v: 1,
        threadId: entry.threadId,
        subject: entry.subject,
        body: bodyForLevel(level, entry.body),
        indexedAt: entry.indexedAt,
      }),
  };
}

/**
 * The background-side index service (SPEC.md §8; issue #9).
 *
 * The store and the adapter say *how* records are kept; this says
 * *when the index is available at all*. It is the piece the
 * background worker will hold (MV3's worker owns the
 * extension-origin IndexedDB — a content script's IndexedDB would
 * be gmail.com's, which is exactly where the raw store must never
 * live), and its single rule is fail-closed:
 *
 * - **Locked by default.** Until `unlock` succeeds, every operation
 *   refuses: there is no implicit passphrase, no empty store
 *   pretending to work, no auto-unlock on first use.
 * - **Unlock is all-or-nothing.** A failed unlock (wrong
 *   passphrase — the probe refuses it) leaves the service *locked*,
 *   never half-open with a key that cannot read what it writes.
 * - **Lock zeroes and stays locked.** Re-unlocking re-derives; the
 *   data lives in the store, not in the service.
 * - **A message that cannot link back is not indexed.** §8 results
 *   link to the Gmail thread; an entry with no thread id would be a
 *   hit the user cannot open, so it is skipped rather than stored.
 * - **The service never sees plaintext.** The frame splits, applies
 *   the level, and seals (§8); `index` receives those sealed bytes
 *   and only decides *whether* they are written — `off` writes
 *   nothing, a missing thread id writes nothing, and `store.addSealed`
 *   re-opens the bytes under the service's own key before the port
 *   ever sees them.
 */

import { CryptoError, type Argon2idParams, type SearchIndexMode } from "@gossip/core";

import {
  openSearchIndex,
  type IndexStorePort,
  type SearchIndex,
  type SearchIndexResult,
} from "./store.js";

/** What the fill path hands the service for one decrypted message. */
export interface IndexRequest {
  /** The entry as the frame sealed it: `[GSIX][version][nonce][ct+tag]`. */
  readonly sealed: Uint8Array;
  /** Gmail's thread id; `null` when the page did not expose one — not indexed. */
  readonly threadId: string | null;
  /** The §5 Search level current when the status arrived. */
  readonly level: SearchIndexMode;
}

/** What a search costs: the query, the clock, the expiry window. */
export interface ServiceSearchRequest {
  readonly query: string;
  readonly now: number;
  readonly autoExpireDays: number | null;
}

/** The background's handle on the index. */
export interface IndexService {
  /** Whether the index key is currently held. */
  readonly unlocked: boolean;
  /**
   * Derive and verify the key (the probe decides); refuses on
   * failure. `params` sets the cost for a *new* store only — stored
   * parameters win on re-open (§5.1's rule), and
   * `validateArgon2id` bounds the value.
   */
  unlock(
    passphrase: string,
    options?: { readonly params?: Argon2idParams },
  ): Promise<void>;
  /** Zero the key; every later operation refuses until unlock. */
  lock(): void;
  /** Store one frame-sealed entry; no-op at `off` or without a thread. */
  index(request: IndexRequest): Promise<void>;
  /** Search the unlocked index; newest first. */
  search(request: ServiceSearchRequest): Promise<readonly SearchIndexResult[]>;
  /** Delete expired entries; returns how many went. */
  expire(now: number, autoExpireDays: number | null): Promise<number>;
  /** Delete every entry (§5's "wipe the index" next to a burn). */
  wipe(): Promise<void>;
}

/**
 * Create a service over a store port — locked until `unlock`.
 *
 * @param port - where records live (IndexedDB in production).
 */
export function createIndexService(port: IndexStorePort): IndexService {
  let index: SearchIndex | null = null;

  const requireUnlocked = (): SearchIndex => {
    if (index === null) {
      throw new CryptoError("gossip: search index is locked");
    }
    return index;
  };

  return {
    get unlocked(): boolean {
      return index !== null;
    },

    unlock: async (passphrase, options) => {
      // Replace whatever key is held: re-unlocking is a deliberate
      // act, and the old key must not outlive it.
      index?.close();
      index = null;
      // A failed open (wrong passphrase — the probe refuses) must
      // leave the service locked, not holding a key that cannot
      // read what it writes.
      const opened = await openSearchIndex(port, passphrase, options);
      index = opened;
    },

    lock: () => {
      index?.close();
      index = null;
    },

    index: async (request) => {
      const active = requireUnlocked();
      // No thread id = no link back = no usable hit (§8). Skipping
      // writes nothing bad; storing would write a dead-end record.
      if (request.threadId === null || request.threadId === "") return;
      // Off means no write at all — the frame sealed nothing when it
      // was armed with `off`, but the setting can change between the
      // decrypt and this write, and the later setting wins.
      if (request.level === "off") return;
      // The bytes arrive sealed; `addSealed` opens them under this
      // service's key and checks them against the thread and level
      // before the port sees anything.
      await active.addSealed({
        threadId: request.threadId,
        sealed: request.sealed,
        level: request.level,
      });
    },

    search: async (request) => {
      const active = requireUnlocked();
      return active.search(request);
    },

    expire: async (now, autoExpireDays) => {
      const active = requireUnlocked();
      return active.expire(now, autoExpireDays);
    },

    wipe: async () => {
      const active = requireUnlocked();
      await active.wipe();
    },
  };
}

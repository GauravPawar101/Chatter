/**
 * The search index store (SPEC.md §8; issue #9 deliverables 1–3).
 *
 * Everything above the sealed-blob format: a small async key/value
 * port (IndexedDB in production, an in-memory fake in tests) holding
 * one header record and one sealed blob per thread. The rules this
 * module exists to enforce:
 *
 * - **Nothing unread, and nothing unsealed, is ever written.** The
 *   frame seals entries where plaintext exists (§8); `addSealed`
 *   opens what it is given with the store's own key *before* the
 *   port sees it — bytes that will not open, were sealed for a
 *   different thread, or carry a body at the subjects-only level
 *   are refused at the door, so a record that would fail later
 *   surfaces now, at the write.
 * - **Off means nothing happens.** At `off` the store writes no
 *   entry at all; there is no "written but disabled" state to be
 *   found later.
 * - **Present-but-unreadable is refused.** A header that is not
 *   text, or an entry that is not sealed bytes, is `CryptoError` —
 *   the store never substitutes defaults for corrupted records (§5's
 *   rule, applied to its own storage).
 * - **Wrong passphrase fails loudly, once.** `search` opens every
 *   blob it reads; the first blob that does not open throws
 *   `CryptoError` rather than returning a partial result set that
 *   would look like "no matches".
 *
 * One entry per thread: re-indexing a message replaces its thread's
 * entry, so the store cannot grow duplicates as mail is re-read.
 */

import {
  CryptoError,
  VerificationError,
  type Argon2idParams,
  decodeIndexHeader,
  deriveIndexKey,
  encodeIndexHeader,
  indexEntryExpired,
  newIndexHeader,
  openIndexEntry,
  sealIndexEntry,
  type IndexHeader,
  type SearchIndexMode,
} from "@gossip/core";

/** The header record's key. Not indexed data — the KDF input (§8). */
export const INDEX_HEADER_KEY = "gossip.search.header" as const;

/**
 * The verification probe: one blob sealed under the store's key when
 * the store is created (and *before* the header, so a header without
 * a probe means tampering).
 *
 * Argon2id always produces a key — even for the wrong passphrase —
 * so nothing at derive-time can tell "wrong password" from "right
 * password". Without a probe, opening an existing store with a typo
 * would happily *write* new entries under the wrong key: sealed
 * records the real passphrase can never open, i.e. silent data loss.
 * The probe makes `openSearchIndex` fail first, loudly, on the very
 * blob that proves the passphrase (§8: wrong passphrase and tampered
 * give the same answer).
 */
export const INDEX_PROBE_KEY = "gossip.search.probe" as const;

/** Prefix for sealed entry records. */
export const ENTRY_KEY_PREFIX = "gossip.search.entry." as const;

/** The async port the store sits on — IndexedDB in production. */
export interface IndexStorePort {
  /** Read a key; absent keys come back as undefined. */
  get(key: string): Promise<unknown>;
  /** Write a key. */
  set(key: string, value: unknown): Promise<void>;
  /** Delete a key (absent keys are a no-op). */
  remove(key: string): Promise<void>;
  /** Every key currently present. */
  keys(): Promise<readonly string[]>;
}

/** One search hit, ready for the side panel to link back (§8). */
export interface SearchIndexResult {
  readonly threadId: string;
  readonly subject: string;
  /** `null` at the subjects-only level. */
  readonly body: string | null;
  readonly indexedAt: number;
}

/** What `addSealed` is given: the frame's sealed entry and its context. */
export interface IndexSealedInput {
  /** The thread this entry links back to — and is stored under. */
  readonly threadId: string;
  /** The entry as the frame sealed it: `[GSIX][version][nonce][ct+tag]`. */
  readonly sealed: Uint8Array;
  readonly level: SearchIndexMode;
}

/** Options for one `search` call. */
export interface SearchQuery {
  readonly query: string;
  readonly now: number;
  /** The §5 Search setting; `null` (never) keeps everything. */
  readonly autoExpireDays: number | null;
}

/** An open index; `close()` drops the derived key. */
export interface SearchIndex {
  /**
   * Verify and store one frame-sealed entry at the given level.
   *
   * @throws {ParseError} When the bytes are not an entry this format
   *   recognizes.
   * @throws {CryptoError} When the bytes do not open under this
   *   store's key (wrong key or tampered — one answer, §8).
   * @throws {VerificationError} When the entry opens but is not the
   *   entry this write claims: sealed for a different thread, or
   *   carrying a body the subjects-only level forbids.
   */
  addSealed(input: IndexSealedInput): Promise<void>;
  /** Case-insensitive substring search over subject and body. */
  search(options: SearchQuery): Promise<readonly SearchIndexResult[]>;
  /** Delete expired entries; returns how many went. */
  expire(now: number, autoExpireDays: number | null): Promise<number>;
  /** Delete every sealed entry; the header stays (§8). */
  wipe(): Promise<void>;
  /** Zero the derived key; every later operation throws. */
  close(): void;
}

/** The probe record — a valid entry nobody can search for (§8). */
const PROBE_ENTRY = Object.freeze({
  v: 1 as const,
  threadId: "__gossip_probe__",
  subject: "",
  body: null,
  indexedAt: 0,
});

/**
 * Open (or initialize) the index under a passphrase.
 *
 * A fresh port gets a fresh probe *then* header — random salt,
 * default Argon2id cost — so the passphrase is provable before any
 * entry exists. An existing store is verified against its probe
 * before this function returns: Argon2id yields a key for any
 * passphrase, so without the probe a typo would let `add` seal
 * records the real passphrase can never open.
 *
 * @throws {CryptoError} When a stored header is present but not
 *   text this build can use, when the probe is missing (header
 *   without proof — tampering), or when the probe does not open
 *   (wrong passphrase or tampered — one answer, §8).
 * @throws {ParseError} When the stored header document is malformed.
 */
export async function openSearchIndex(
  port: IndexStorePort,
  passphrase: string,
  options?: {
    /**
     * Argon2id cost for a *new* store's header; ignored when a
     * header already exists (its stored parameters win — a store
     * sealed under one cost opens under any later setting, §5.1's
     * rule). Defaults to the `balanced` preset; `validateArgon2id`
     * bounds whatever is passed.
     */
    readonly params?: Argon2idParams;
  },
): Promise<SearchIndex> {
  const stored = await port.get(INDEX_HEADER_KEY);
  let header: IndexHeader;
  if (stored === undefined) {
    header = newIndexHeader(options?.params);
    // Probe first: if the process dies between the two writes, the
    // next open sees no header, treats the store as fresh, and
    // overwrites both — a header without a probe never survives to
    // be trusted. One derivation serves both writes and stays as
    // the live key (Argon2id is deliberately expensive; run it once).
    const key = await deriveIndexKey(passphrase, header);
    try {
      await port.set(
        INDEX_PROBE_KEY,
        sealIndexEntry(key, header.salt, PROBE_ENTRY),
      );
      await port.set(INDEX_HEADER_KEY, encodeIndexHeader(header));
    } catch (error) {
      key.fill(0);
      throw error;
    }
    return buildIndex(port, header, key);
  }
  if (typeof stored !== "string") {
    throw new CryptoError(
      `gossip: stored index header must be text, got ${JSON.stringify(stored)}`,
    );
  }
  header = decodeIndexHeader(stored);
  const key = await deriveIndexKey(passphrase, header);
  // Prove the passphrase before a single write can go wrong: the
  // probe is the one record whose opening says whether this key is
  // the store's key. Wrong passphrase and tampered probe are the
  // same failure, by design (§8).
  const probe = await port.get(INDEX_PROBE_KEY);
  if (!(probe instanceof Uint8Array)) {
    throw new CryptoError(
      "gossip: index header exists without its verification probe — " +
        "wrong passphrase cannot be ruled out, refusing to use it",
    );
  }
  try {
    openIndexEntry(key, header.salt, probe);
  } catch {
    throw new CryptoError(
      "gossip: index did not open (wrong passphrase or tampered)",
    );
  }
  return buildIndex(port, header, key);
}

function buildIndex(
  port: IndexStorePort,
  header: IndexHeader,
  key: Uint8Array,
): SearchIndex {
  let closed = false;

  const requireOpen = (): void => {
    if (closed) {
      throw new CryptoError("gossip: search index is closed");
    }
  };

  const entryKeys = async (): Promise<readonly string[]> => {
    const all = await port.keys();
    return all.filter((candidate) => candidate.startsWith(ENTRY_KEY_PREFIX));
  };

  /** Read one sealed blob and open it — refusing anything else. */
  const openAt = async (entryKey: string): Promise<ReturnType<typeof openIndexEntry>> => {
    const storedBlob = await port.get(entryKey);
    if (storedBlob === undefined) {
      throw new CryptoError("gossip: index entry vanished while reading");
    }
    if (!(storedBlob instanceof Uint8Array)) {
      // Present but not sealed bytes: corruption, not absence (§5).
      throw new CryptoError(
        `gossip: index entry is not sealed bytes, got ${typeof storedBlob}`,
      );
    }
    return openIndexEntry(key, header.salt, storedBlob);
  };

  return {
    addSealed: async (input) => {
      requireOpen();
      // Off means nothing is written — no record to find later (§8).
      if (input.level === "off") return;
      // Verify before the port sees it: the bytes must open under
      // this store's key, or a misrouted or foreign-sealed blob would
      // be discovered later — by a search that throws mid-scan, after
      // the user believes the message is indexed.
      const entry = openIndexEntry(key, header.salt, input.sealed);
      // ...and they must be the entry this write claims: sealed for
      // the thread the record is stored under (a hit links back to
      // the thread it was filed under, §8), with no body at the
      // subjects-only level — the frame strips it before sealing, so
      // a body here means the caller's level and the bytes disagree,
      // and the store refuses rather than storing what settings say
      // must not exist.
      if (entry.threadId !== input.threadId) {
        throw new VerificationError(
          `gossip: sealed index entry is for thread ` +
            `${JSON.stringify(entry.threadId)}, not ` +
            `${JSON.stringify(input.threadId)}`,
        );
      }
      if (input.level === "subjects" && entry.body !== null) {
        throw new VerificationError(
          "gossip: sealed index entry carries a body the " +
            "subjects-only level forbids",
        );
      }
      // One entry per thread: re-reading a message replaces, never
      // duplicates (§8 fills-as-you-read would otherwise grow). The
      // bytes are written exactly as the frame sealed them — this
      // function never re-seals, it only decides whether they belong.
      await port.set(ENTRY_KEY_PREFIX + input.threadId, input.sealed);
    },

    search: async (options) => {
      requireOpen();
      const needle = options.query.trim().toLowerCase();
      if (needle === "") return [];
      const results: SearchIndexResult[] = [];
      for (const entryKey of await entryKeys()) {
        const entry = await openAt(entryKey);
        if (indexEntryExpired(entry, options.now, options.autoExpireDays)) {
          continue;
        }
        const subject = entry.subject.toLowerCase();
        const body = entry.body === null ? "" : entry.body.toLowerCase();
        if (subject.includes(needle) || body.includes(needle)) {
          results.push({
            threadId: entry.threadId,
            subject: entry.subject,
            body: entry.body,
            indexedAt: entry.indexedAt,
          });
        }
      }
      // Newest first — the side panel shows recent mail on top.
      results.sort((a, b) => b.indexedAt - a.indexedAt);
      return results;
    },

    expire: async (now, autoExpireDays) => {
      requireOpen();
      if (autoExpireDays === null) return 0;
      let removed = 0;
      for (const entryKey of await entryKeys()) {
        const entry = await openAt(entryKey);
        if (indexEntryExpired(entry, now, autoExpireDays)) {
          await port.remove(entryKey);
          removed += 1;
        }
      }
      return removed;
    },

    wipe: async () => {
      requireOpen();
      // Entries only: the header is the KDF input, not indexed data,
      // so the same passphrase still governs whatever comes next.
      for (const entryKey of await entryKeys()) {
        await port.remove(entryKey);
      }
    },

    close: () => {
      key.fill(0);
      closed = true;
    },
  };
}

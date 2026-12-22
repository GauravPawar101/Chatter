/**
 * The search index store (SPEC.md §8; issue #9 deliverables 1–3),
 * driven over an in-memory port — the same shape the IndexedDB
 * adapter will implement.
 *
 * What is asserted hardest:
 *
 * - **The judging property at store level**: after real `addSealed`
 *   calls (bytes sealed the way the frame seals them), every value
 *   sitting in the raw port is either the header document or sealed
 *   bytes — the phrases in the messages appear nowhere, at any
 *   level.
 * - **Verify before the port sees it**: the store re-opens what it
 *   is given under its own key and checks it against the thread and
 *   level, so bytes that will not open, belong to another thread, or
 *   carry a forbidden body are refused *at the write* — not first
 *   discovered by a search that throws mid-scan.
 * - **The wrong-passphrase data-loss guard**: Argon2id yields a key
 *   for *any* passphrase, so an existing store must be verified
 *   against its probe before a record can ever be sealed the real
 *   passphrase cannot open.
 * - **No partial results**: one corrupted entry makes `search`
 *   throw, never return the matches it could open — a partial list
 *   reads as "these are all the hits".
 * - **Off and subjects-only are physical**: `off` writes nothing;
 *   `subjects` stores `body: null`, so the body is absent from the
 *   raw store rather than present and merely unsearched.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  ParseError,
  VerificationError,
  argon2idPreset,
  decodeIndexHeader,
  deriveIndexKey,
  encodeIndexHeader,
  openIndexEntry,
  type Argon2idParams,
  type SearchIndexMode,
} from "@gossip/core";

import {
  ENTRY_KEY_PREFIX,
  INDEX_HEADER_KEY,
  INDEX_PROBE_KEY,
  openSearchIndex,
  type IndexSealedInput,
  type IndexStorePort,
  type SearchIndex,
} from "../src/search/store";
import { sealerFor, type SealableEntry } from "./searchseal";

const PASSPHRASE = "correct horse battery staple";
/** Cheap-but-valid cost so the suite does not run balanced Argon2id per test. */
const FAST: Argon2idParams = argon2idPreset("fast");

const DAY_MS = 86_400_000;
/** A fixed "now" so expiry tests read in days, not epochs. */
const NOW = 1_766_000_000_000;

function fakePort(initial: Record<string, unknown> = {}): {
  port: IndexStorePort;
  read(key: string): unknown;
  keys(): readonly string[];
} {
  const store = new Map<string, unknown>(Object.entries(initial));
  return {
    port: {
      get: async (key) => store.get(key),
      set: async (key, value) => {
        store.set(key, value);
      },
      remove: async (key) => {
        store.delete(key);
      },
      keys: async () => [...store.keys()],
    },
    read: (key) => store.get(key),
    keys: () => [...store.keys()],
  };
}

function entryKeys(storage: ReturnType<typeof fakePort>): readonly string[] {
  return storage.keys().filter((key) => key.startsWith(ENTRY_KEY_PREFIX));
}

/** One message as the frame hands it over: split output plus level. */
interface TestMessage {
  readonly threadId: string;
  readonly subject: string;
  readonly body: string;
  /** Epoch milliseconds — the expiry stamp (§8). */
  readonly indexedAt: number;
  readonly level: SearchIndexMode;
}

/**
 * What the tests drive: the open store plus the frame-side seal that
 * feeds it — the §8 fill path in its two halves. `add` seals the way
 * the frame seals and writes through `addSealed` (what production
 * does across the frame boundary); `seal` and `addSealed` stay
 * exposed for the tests that pull the halves apart to prove the
 * store's verify-before-store refusals.
 */
interface OpenedStore {
  seal(entry: SealableEntry, level?: SearchIndexMode): Uint8Array;
  add(message: TestMessage): Promise<void>;
  addSealed(input: IndexSealedInput): Promise<void>;
  search: SearchIndex["search"];
  expire: SearchIndex["expire"];
  wipe: SearchIndex["wipe"];
  close(): void;
}

/**
 * Open a store with the fast preset, plus the sealer that feeds it.
 * The sealer re-derives from the stored header under the same
 * passphrase, so the bytes it produces are exactly what a frame
 * armed with that store's key would hand over — and, under another
 * passphrase, exactly what a foreign store's frame would.
 */
async function fresh(
  port: IndexStorePort,
  passphrase = PASSPHRASE,
): Promise<OpenedStore> {
  const index = await openSearchIndex(port, passphrase, { params: FAST });
  const { seal } = await sealerFor(port, passphrase);
  return {
    seal,
    add: (message) =>
      index.addSealed({
        threadId: message.threadId,
        sealed: seal(message, message.level),
        level: message.level,
      }),
    addSealed: (input) => index.addSealed(input),
    search: (options) => index.search(options),
    expire: (now, autoExpireDays) => index.expire(now, autoExpireDays),
    wipe: () => index.wipe(),
    close: () => index.close(),
  };
}

function message(
  threadId: string,
  subject: string,
  body: string,
  indexedAt: number,
  level: SearchIndexMode = "full",
): TestMessage {
  return { threadId, subject, body, level, indexedAt };
}

describe("opening a store (§8)", () => {
  it("a fresh port gets a probe, then a decodable header", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    expect(storage.read(INDEX_PROBE_KEY)).toBeInstanceOf(Uint8Array);
    const headerText = storage.read(INDEX_HEADER_KEY);
    expect(typeof headerText).toBe("string");
    const header = decodeIndexHeader(String(headerText));
    expect(header.salt).toHaveLength(16);
    index.close();
  });

  it("the default cost preset is balanced when none is given", async () => {
    // One deliberately slow open, pinning the product default.
    const storage = fakePort();
    const index = await openSearchIndex(storage.port, PASSPHRASE);
    const header = decodeIndexHeader(String(storage.read(INDEX_HEADER_KEY)));
    expect(header.params).toEqual(argon2idPreset("balanced"));
    index.close();
  });

  it("a second open reuses the same header (same salt, same store)", async () => {
    const storage = fakePort();
    const first = await fresh(storage.port);
    const headerBefore = storage.read(INDEX_HEADER_KEY);
    first.close();
    const second = await fresh(storage.port);
    expect(storage.read(INDEX_HEADER_KEY)).toBe(headerBefore);
    second.close();
  });

  it("the wrong passphrase on an EXISTING store refuses at open — no write can mis-seal", async () => {
    const storage = fakePort();
    const good = await fresh(storage.port);
    await good.add(message("t1", "Subject", "Body", 1));
    good.close();

    // Argon2id produces a key for any passphrase; without the probe
    // this open would succeed and `add` would seal under the wrong
    // key — records the real passphrase can never open.
    await expect(fresh(storage.port, "typo passphrase")).rejects.toThrow(
      CryptoError,
    );
    await expect(fresh(storage.port, "typo passphrase")).rejects.toThrow(
      /wrong passphrase or tampered/,
    );
    // And nothing was written by the failed attempts.
    expect(entryKeys(storage)).toHaveLength(1);
  });

  it("a header without its probe is refused — tampering, not a fresh store", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    index.close();
    await storage.port.remove(INDEX_PROBE_KEY);
    await expect(fresh(storage.port)).rejects.toThrow(CryptoError);
    await expect(fresh(storage.port)).rejects.toThrow(/probe/);
  });

  it("a probe that is not sealed bytes is refused", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    index.close();
    await storage.port.set(INDEX_PROBE_KEY, "not bytes");
    await expect(fresh(storage.port)).rejects.toThrow(CryptoError);
  });

  it("a header that is not text is refused (CryptoError), malformed text ParseError", async () => {
    const notText = fakePort({ [INDEX_HEADER_KEY]: { v: 1 } });
    await expect(fresh(notText.port)).rejects.toThrow(CryptoError);

    const malformed = fakePort({ [INDEX_HEADER_KEY]: "{not json" });
    await expect(fresh(malformed.port)).rejects.toThrow(ParseError);
  });
});

describe("add → search (§8)", () => {
  it("finds a message by subject and by body, case-insensitively", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Quarterly layoff plan", "Budget: 12%", 100));

    const bySubject = await index.search({
      query: "LAYOFF",
      now: 200,
      autoExpireDays: null,
    });
    expect(bySubject).toHaveLength(1);
    expect(bySubject[0]).toEqual({
      threadId: "t1",
      subject: "Quarterly layoff plan",
      body: "Budget: 12%",
      indexedAt: 100,
    });

    const byBody = await index.search({
      query: "budget",
      now: 200,
      autoExpireDays: null,
    });
    expect(byBody).toHaveLength(1);
    expect(byBody[0]?.threadId).toBe("t1");
    index.close();
  });

  it("an empty or non-matching query returns nothing", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Subject", "Body", 100));
    for (const query of ["", "   ", "no such text anywhere"]) {
      expect(
        await index.search({ query, now: 200, autoExpireDays: null }),
      ).toEqual([]);
    }
    index.close();
  });

  it("re-indexing a thread replaces its entry — never duplicates", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "First subject", "Body", 100));
    await index.add(message("t1", "Second subject", "Body", 200));
    expect(entryKeys(storage)).toEqual([ENTRY_KEY_PREFIX + "t1"]);
    const hits = await index.search({
      query: "subject",
      now: 300,
      autoExpireDays: null,
    });
    expect(hits).toHaveLength(1);
    expect(hits[0]?.subject).toBe("Second subject");
    index.close();
  });

  it("results come back newest first", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("old", "Same words", "b", 100));
    await index.add(message("new", "Same words", "b", 300));
    await index.add(message("mid", "Same words", "b", 200));
    const hits = await index.search({
      query: "same",
      now: 400,
      autoExpireDays: null,
    });
    expect(hits.map((hit) => hit.threadId)).toEqual(["new", "mid", "old"]);
    index.close();
  });

  it("search touches only entry records — probe and header stay untouched", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Subject", "Body", 1));
    await index.search({ query: "subject", now: 2, autoExpireDays: null });
    expect(storage.read(INDEX_PROBE_KEY)).toBeInstanceOf(Uint8Array);
    expect(typeof storage.read(INDEX_HEADER_KEY)).toBe("string");
    index.close();
  });
});

describe("levels are physical (§8)", () => {
  it("off writes nothing at all", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Subject", "Body", 1, "off"));
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });

  it("off refuses even perfectly sealed bytes — no record to find later", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    // The frame builds nothing at `off`, but the level can change
    // between the seal and the write: the store must refuse valid
    // bytes too, not just fail to produce them upstream.
    const sealed = index.seal(message("t1", "Subject", "Body", 1));
    await index.addSealed({ threadId: "t1", sealed, level: "off" });
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });

  it("subjects-only stores body: null and cannot match body text", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(
      message("t1", "Lunch tomorrow?", "Meet at the usual place", 100, "subjects"),
    );

    const hits = await index.search({
      query: "lunch",
      now: 200,
      autoExpireDays: null,
    });
    expect(hits[0]?.body).toBeNull();
    // The body term finds nothing — because no body was written,
    // not because search skipped it.
    expect(
      await index.search({ query: "usual place", now: 200, autoExpireDays: null }),
    ).toEqual([]);
    index.close();
  });
});

describe("verify-before-store: the port only ever sees bytes that belong (§8)", () => {
  it("an entry sealed for a different thread is refused — nothing written", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    // Right key, right format, wrong thread: a hit stored under t1
    // would link a user to someone else's thread (§8 links back to
    // the thread the record is filed under).
    const sealed = index.seal(message("someone-elses-thread", "Subject", "Body", 1));
    await expect(
      index.addSealed({ threadId: "t1", sealed, level: "full" }),
    ).rejects.toThrow(VerificationError);
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });

  it("bytes sealed under another passphrase's key are refused — nothing written", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    // Same shape, wrong key: the exact answer a tampered or foreign
    // record gives — CryptoError, one answer for all of them (§8).
    const foreign = await sealerFor(storage.port, "some other passphrase");
    const sealed = foreign.seal(message("t1", "Subject", "Body", 1));
    await expect(
      index.addSealed({ threadId: "t1", sealed, level: "full" }),
    ).rejects.toThrow(CryptoError);
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });

  it("bytes that are not an entry at all are refused (ParseError) — nothing written", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await expect(
      index.addSealed({
        threadId: "t1",
        sealed: Uint8Array.of(0x47, 0x53, 0x01),
        level: "full",
      }),
    ).rejects.toThrow(ParseError);
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });

  it("an entry carrying a body the subjects-only level forbids is refused", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    // Sealed as `full` (body inside the ciphertext) but handed over
    // as `subjects`: the caller's level and the bytes disagree, and
    // the store refuses rather than writing what settings forbid —
    // the frame strips the body *before* the seal, so a body here
    // means something upstream went wrong.
    const sealed = index.seal(message("t1", "Subject", "secret body", 1), "full");
    await expect(
      index.addSealed({ threadId: "t1", sealed, level: "subjects" }),
    ).rejects.toThrow(VerificationError);
    expect(entryKeys(storage)).toEqual([]);
    index.close();
  });
});

describe("the judging property: raw port values hold no plaintext (§8)", () => {
  it("after real adds, no message phrase appears in any stored value", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(
      message(
        "thread-layoff-42",
        "Quarterly layoff plan — do not forward",
        "The merge closes Friday at 12%. Budget numbers attached.",
        100,
        "full",
      ),
    );
    await index.add(
      message("thread-lunch", "Lunch tomorrow?", "Meet at the usual place", 50, "subjects"),
    );
    index.close();

    const phrases = [
      "layoff",
      "do not forward",
      "Budget numbers",
      "12%",
      "usual place",
      "Lunch tomorrow",
      "thread-layoff-42",
      "thread-lunch",
    ];
    const encoder = new TextEncoder();
    for (const key of storage.keys()) {
      const value = storage.read(key);
      if (typeof value === "string") {
        // Only the header document is text — it is salt + cost.
        for (const phrase of phrases) {
          expect(value).not.toContain(phrase);
        }
      } else if (value instanceof Uint8Array) {
        const hex = [...value].map((b) => b.toString(16).padStart(2, "0")).join("");
        for (const phrase of phrases) {
          const phraseHex = [...encoder.encode(phrase)]
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
          expect(hex).not.toContain(phraseHex);
        }
      } else {
        throw new Error(`unexpected stored value of type ${typeof value} at ${key}`);
      }
    }
  });
});

describe("corruption fails loudly, never partially (§8, §5)", () => {
  it("one unreadable entry makes search throw — no partial results", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("good1", "Alpha subject", "a", 100));
    await index.add(message("good2", "Beta subject", "b", 200));
    await index.add(message("bad", "Gamma subject", "c", 300));
    // Corrupt exactly one stored blob (flip a byte mid-ciphertext).
    const badKey = ENTRY_KEY_PREFIX + "bad";
    const blob = storage.read(badKey) as Uint8Array;
    const corrupted = Uint8Array.from(blob);
    const at = Math.floor(corrupted.length / 2);
    corrupted[at] = (corrupted[at]! ^ 0x01) as number;
    await storage.port.set(badKey, corrupted);

    // The matches it *could* open must not come back as if complete.
    await expect(
      index.search({ query: "subject", now: 400, autoExpireDays: null }),
    ).rejects.toThrow(CryptoError);
    index.close();
  });

  it("an entry value that is not sealed bytes is refused (CryptoError)", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Subject", "Body", 1));
    await storage.port.set(ENTRY_KEY_PREFIX + "t1", { not: "bytes" });
    await expect(
      index.search({ query: "subject", now: 2, autoExpireDays: null }),
    ).rejects.toThrow(CryptoError);
    index.close();
  });

  it("operations after close throw — the key is gone", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("t1", "Subject", "Body", 1));
    index.close();
    await expect(index.add(message("t2", "S", "B", 2))).rejects.toThrow(
      /closed/,
    );
    await expect(
      index.search({ query: "s", now: 3, autoExpireDays: null }),
    ).rejects.toThrow(/closed/);
    await expect(index.expire(3, 30)).rejects.toThrow(/closed/);
    await expect(index.wipe()).rejects.toThrow(/closed/);
  });
});

describe("expiry (§8, §5 Search settings)", () => {
  it("search skips expired entries before expire() runs", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("fresh", "Same words", "b", NOW - 12 * 3_600_000));
    await index.add(message("stale", "Same words", "b", NOW - 2 * DAY_MS));

    // One-day window: the 12-hour-old entry survives, the 2-day-old
    // one is skipped — without anything having been deleted yet.
    const hits = await index.search({
      query: "same",
      now: NOW,
      autoExpireDays: 1,
    });
    expect(hits.map((hit) => hit.threadId)).toEqual(["fresh"]);

    // No window: both come back.
    const all = await index.search({
      query: "same",
      now: NOW,
      autoExpireDays: null,
    });
    expect(all).toHaveLength(2);
    index.close();
  });

  it("expire() deletes expired entries and reports the count", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("a", "Alpha", "b", NOW - 10 * DAY_MS));
    await index.add(message("b", "Beta", "b", NOW - 12 * 3_600_000));
    const removed = await index.expire(NOW, 7);
    expect(removed).toBe(1);
    expect(entryKeys(storage)).toEqual([ENTRY_KEY_PREFIX + "b"]);
    index.close();
  });

  it("autoExpireDays null never deletes, and the header/probe survive expiry", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("a", "Alpha", "b", 1));
    expect(await index.expire(10 ** 15, null)).toBe(0);
    expect(entryKeys(storage)).toHaveLength(1);
    expect(storage.read(INDEX_PROBE_KEY)).toBeInstanceOf(Uint8Array);
    expect(typeof storage.read(INDEX_HEADER_KEY)).toBe("string");
    index.close();
  });
});

describe("wipe (§8, #9 deliverable 3)", () => {
  it("deletes every entry and keeps the header and probe", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    await index.add(message("a", "Alpha", "b", 1));
    await index.add(message("b", "Beta", "b", 2));
    await index.wipe();

    expect(entryKeys(storage)).toEqual([]);
    // The header is the KDF input, not indexed data: the same
    // passphrase still governs the empty store.
    expect(typeof storage.read(INDEX_HEADER_KEY)).toBe("string");
    expect(storage.read(INDEX_PROBE_KEY)).toBeInstanceOf(Uint8Array);

    // The store still works — and finds nothing old.
    await index.add(message("c", "Gamma", "b", 3));
    expect(
      await index.search({ query: "alpha", now: 4, autoExpireDays: null }),
    ).toEqual([]);
    index.close();
  });

  it("a wiped store still opens under the same passphrase", async () => {
    const storage = fakePort();
    const first = await fresh(storage.port);
    await first.add(message("a", "Alpha", "b", 1));
    await first.wipe();
    first.close();

    const second = await fresh(storage.port);
    expect(
      await second.search({ query: "anything", now: 2, autoExpireDays: null }),
    ).toEqual([]);
    second.close();
  });
});

describe("properties (fast-check)", () => {
  it("arbitrary messages round-trip through add and search", async () => {
    const storage = fakePort();
    const index = await fresh(storage.port);
    // Thread ids are numbered per run so two runs can never collide
    // into a replacement; subjects are prefixed so they are never
    // blank (a blank subject trims to an empty query — no matches by
    // definition, which would make the property vacuous).
    let run = 0;
    await fc.assert(
      fc.asyncProperty(
        fc.string({ maxLength: 60 }),
        fc.string({ maxLength: 120 }),
        fc.integer({ min: 1, max: 10 ** 9 }),
        async (subjectRaw, body, indexedAt) => {
          run += 1;
          const subject = `s${subjectRaw}`;
          const threadId = `thread-${run}`;
          await index.add({ threadId, subject, body, level: "full", indexedAt });
          const hits = await index.search({
            query: subject,
            now: 10 ** 12,
            autoExpireDays: null,
          });
          expect(
            hits.some((hit) => hit.threadId === threadId && hit.subject === subject),
          ).toBe(true);
        },
      ),
      { numRuns: 15 },
    );
    index.close();
  });

  it("a fresh store's header always round-trips, and its probe opens", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ minLength: 1 }), async (passphrase) => {
        const storage = fakePort();
        const index = await openSearchIndex(storage.port, passphrase, {
          params: FAST,
        });
        const headerText = String(storage.read(INDEX_HEADER_KEY));
        const decoded = decodeIndexHeader(headerText);
        expect(encodeIndexHeader(decoded)).toBe(headerText);

        // The probe opens under the key this passphrase derives —
        // the exact check that guards every later open.
        const key = await deriveIndexKey(passphrase, decoded);
        const probe = storage.read(INDEX_PROBE_KEY);
        expect(probe).toBeInstanceOf(Uint8Array);
        const entry = openIndexEntry(key, decoded.salt, probe as Uint8Array);
        expect(entry.threadId).toBe("__gossip_probe__");
        index.close();
      }),
      { numRuns: 5 },
    );
  });
});

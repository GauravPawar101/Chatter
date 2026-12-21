/**
 * The encrypted-at-rest search index (SPEC.md §8; issue #9).
 *
 * The milestone's judging test is blunt and lives here in its core
 * form: seal an entry whose subject, body, and thread id are
 * distinctive phrases, then go looking for those phrases **in the
 * raw sealed bytes** — the IDB record the store will persist is
 * exactly these bytes, so "no plaintext in the raw store" reduces to
 * "no plaintext in the blob".
 *
 * Also pinned: the error lanes (malformed → ParseError, won't-open →
 * CryptoError with wrong passphrase / wrong store / tampering all
 * giving the *same* answer), the domain separation that keeps the
 * index key unrelated to the vault's for the same passphrase, the
 * expiry boundary, and three properties — round-trip over arbitrary
 * entries, only the two typed errors escaping `openIndexEntry` for
 * arbitrary bytes, and *no* single-byte mutation ever opening.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  INDEX_KEY_LENGTH,
  INDEX_MAGIC,
  INDEX_NONCE_LENGTH,
  INDEX_SALT_LENGTH,
  INDEX_VERSION,
  ParseError,
  bodyForLevel,
  decodeIndexHeader,
  deriveIndexKey,
  encodeIndexHeader,
  indexEntryExpired,
  newIndexHeader,
  openIndexEntry,
  sealIndexEntry,
  type IndexEntry,
} from "../src/index";
import { deriveVaultKeyAsync } from "../src/passphrase";
import { utf8ToBytes } from "../src/bytes";

/** A full-body entry with distinctive phrases for the leak checks. */
const LEAKY_ENTRY: IndexEntry = Object.freeze({
  v: 1,
  threadId: "thread-layoff-plan-42",
  subject: "Quarterly layoff plan — do not forward",
  body: "The merge closes Friday at 12%. Budget numbers attached.",
  indexedAt: 1_766_000_000_000,
});

const SUBJECTS_ENTRY: IndexEntry = Object.freeze({
  v: 1,
  threadId: "thread-subjects-only",
  subject: "Lunch tomorrow?",
  body: null,
  indexedAt: 1_766_000_000_001,
});

function fixture(): { key: Uint8Array; salt: Uint8Array } {
  const header = newIndexHeader();
  // The tests derive synchronously enough for their purposes by
  // pre-computing once per call site via the async API below.
  return { key: new Uint8Array(INDEX_KEY_LENGTH), salt: header.salt };
}

async function keyedFixture(): Promise<{
  key: Uint8Array;
  salt: Uint8Array;
  header: ReturnType<typeof newIndexHeader>;
}> {
  const header = newIndexHeader();
  const key = await deriveIndexKey("correct horse battery staple", header);
  return { key, salt: header.salt, header };
}

describe("seal → open round-trip (§8)", () => {
  it("opens a full-body entry exactly as sealed", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);
    expect(openIndexEntry(key, salt, blob)).toEqual(LEAKY_ENTRY);
  });

  it("opens a subjects-only entry with body null", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, SUBJECTS_ENTRY);
    const opened = openIndexEntry(key, salt, blob);
    expect(opened).toEqual(SUBJECTS_ENTRY);
    expect(opened.body).toBeNull();
  });

  it("the blob is `[magic][version][nonce][ciphertext+tag]`", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);
    expect(blob.subarray(0, INDEX_MAGIC.length)).toEqual(INDEX_MAGIC);
    expect(blob[INDEX_MAGIC.length]).toBe(INDEX_VERSION);
    // Prefix + nonce + the JSON payload + a 16-byte AEAD tag.
    const payloadBytes = utf8ToBytes(JSON.stringify(LEAKY_ENTRY)).length;
    expect(blob.length).toBe(
      INDEX_MAGIC.length + 1 + INDEX_NONCE_LENGTH + payloadBytes + 16,
    );
  });

  it("two seals of the same entry differ (fresh nonce per seal)", async () => {
    const { key, salt } = await keyedFixture();
    const first = sealIndexEntry(key, salt, LEAKY_ENTRY);
    const second = sealIndexEntry(key, salt, LEAKY_ENTRY);
    expect(first).not.toEqual(second);
    expect(openIndexEntry(key, salt, first)).toEqual(LEAKY_ENTRY);
    expect(openIndexEntry(key, salt, second)).toEqual(LEAKY_ENTRY);
  });
});

/** Byte-subsequence search — `Uint8Array.includes` for ranges. */
function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let start = 0; start <= haystack.length - needle.length; start += 1) {
    for (let i = 0; i < needle.length; i += 1) {
      if (haystack[start + i] !== needle[i]) continue outer;
    }
    return true;
  }
  return false;
}

describe("the judging property: no plaintext in the raw store bytes (§8)", () => {
  it("the raw sealed blob contains none of the entry's phrases", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);
    // UTF-8 bytes of every phrase and fragment, at any offset: the
    // store persists exactly this Uint8Array, so a contiguous copy
    // of any of them in here would be plaintext in the raw IDB.
    const phrases = [
      LEAKY_ENTRY.subject,
      LEAKY_ENTRY.body!,
      LEAKY_ENTRY.threadId,
      "layoff",
      "Budget numbers",
      "12%",
    ];
    for (const phrase of phrases) {
      expect(containsBytes(blob, utf8ToBytes(phrase))).toBe(false);
    }
    // Nor as hex: hex is position-aligned, so a hex-encoded phrase
    // anywhere in a hex-encoded blob shows up as a substring — a
    // store that had hex-encoded the entry would be caught here.
    const hex = [...blob].map((b) => b.toString(16).padStart(2, "0")).join("");
    for (const phrase of phrases) {
      const phraseHex = [...utf8ToBytes(phrase)]
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      expect(hex).not.toContain(phraseHex);
    }
  });
});

describe("error lanes (§5.1 rules applied to the index)", () => {
  it("the wrong passphrase does not open — CryptoError", async () => {
    const header = newIndexHeader();
    const goodKey = await deriveIndexKey("correct horse battery staple", header);
    const badKey = await deriveIndexKey("battery staple correct horse", header);
    const blob = sealIndexEntry(goodKey, header.salt, LEAKY_ENTRY);
    expect(() => openIndexEntry(badKey, header.salt, blob)).toThrow(CryptoError);
  });

  it("an entry moved to another store does not open — CryptoError", async () => {
    const a = await keyedFixture();
    const b = await keyedFixture();
    const blob = sealIndexEntry(a.key, a.salt, LEAKY_ENTRY);
    // Same key material, different store's salt in the AAD: the tag
    // must refuse it — an attacker cannot graft entries between stores.
    expect(() => openIndexEntry(a.key, b.salt, blob)).toThrow(CryptoError);
  });

  it("a tampered byte does not open — CryptoError", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);
    const tampered = Uint8Array.from(blob);
    const at = Math.floor(tampered.length / 2);
    tampered[at] = (tampered[at]! ^ 0x01) as number;
    expect(() => openIndexEntry(key, salt, tampered)).toThrow(CryptoError);
  });

  it("wrong passphrase, tampering, and wrong store give the SAME error text", async () => {
    // Indistinguishable by design: the index must not become an
    // oracle for "was that the right password?".
    const header = newIndexHeader();
    const goodKey = await deriveIndexKey("right passphrase", header);
    const wrongKey = await deriveIndexKey("wrong passphrase", header);
    const blob = sealIndexEntry(goodKey, header.salt, LEAKY_ENTRY);
    const other = newIndexHeader();

    const textOf = (run: () => unknown): string => {
      try {
        run();
      } catch (error) {
        return (error as Error).message;
      }
      throw new Error("expected a throw");
    };
    const wrongPassphrase = textOf(() => openIndexEntry(wrongKey, header.salt, blob));
    const tampered = textOf(() => {
      const copy = Uint8Array.from(blob);
      copy[copy.length - 1] = (copy[copy.length - 1]! ^ 0x80) as number;
      openIndexEntry(goodKey, header.salt, copy);
    });
    const wrongStore = textOf(() => openIndexEntry(goodKey, other.salt, blob));
    expect(wrongPassphrase).toBe(tampered);
    expect(tampered).toBe(wrongStore);
    expect(wrongPassphrase).toContain("did not open");
  });

  it("truncated, wrong magic, and wrong version are ParseError — not CryptoError", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);

    expect(() => openIndexEntry(key, salt, blob.subarray(0, 10))).toThrow(ParseError);

    const wrongMagic = Uint8Array.from(blob);
    wrongMagic[0] = 0x47 ^ 0xff;
    expect(() => openIndexEntry(key, salt, wrongMagic)).toThrow(ParseError);

    const wrongVersion = Uint8Array.from(blob);
    wrongVersion[INDEX_MAGIC.length] = 99;
    expect(() => openIndexEntry(key, salt, wrongVersion)).toThrow(ParseError);

    // The lane test: each of those is ParseError, and NOT CryptoError.
    for (const bad of [
      blob.subarray(0, 10),
      wrongMagic,
      wrongVersion,
    ]) {
      let caught: unknown = null;
      try {
        openIndexEntry(key, salt, bad);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ParseError);
      expect(caught).not.toBeInstanceOf(CryptoError);
    }
  });

  it("wrong key/salt shapes are CryptoError at both seal and open", async () => {
    const { key, salt } = await keyedFixture();
    const shortKey = new Uint8Array(16);
    expect(() => sealIndexEntry(shortKey, salt, LEAKY_ENTRY)).toThrow(CryptoError);
    expect(() => openIndexEntry(shortKey, salt, new Uint8Array(64))).toThrow(
      CryptoError,
    );
    const shortSalt = new Uint8Array(4);
    expect(() => sealIndexEntry(key, shortSalt, LEAKY_ENTRY)).toThrow(CryptoError);
    expect(() => openIndexEntry(key, shortSalt, new Uint8Array(64))).toThrow(
      CryptoError,
    );
  });

  it("refuses to seal a document it would refuse to read (§5's export rule)", () => {
    const { key, salt } = fixture();
    const badEntries: unknown[] = [
      { ...LEAKY_ENTRY, threadId: "" },
      { ...LEAKY_ENTRY, v: 2 },
      { ...LEAKY_ENTRY, indexedAt: -1 },
      { ...LEAKY_ENTRY, indexedAt: 1.5 },
      { ...LEAKY_ENTRY, body: 42 },
      { ...LEAKY_ENTRY, subject: 42 },
      null,
      [],
    ];
    for (const bad of badEntries) {
      expect(() => sealIndexEntry(key, salt, bad as IndexEntry)).toThrow(ParseError);
    }
  });
});

describe("the header (§8)", () => {
  it("newIndexHeader has a 16-byte salt and valid parameters", () => {
    const header = newIndexHeader();
    expect(header.v).toBe(1);
    expect(header.salt).toHaveLength(INDEX_SALT_LENGTH);
    expect(header.params.iterations).toBeGreaterThan(0);
    const second = newIndexHeader();
    expect(second.salt).not.toEqual(header.salt); // fresh randomness
  });

  it("encode → decode round-trips exactly", () => {
    const header = newIndexHeader();
    const decoded = decodeIndexHeader(encodeIndexHeader(header));
    expect(decoded.v).toBe(header.v);
    expect(decoded.params).toEqual(header.params);
    expect(decoded.salt).toEqual(header.salt);
  });

  it("rejects documents that are not headers this build recognizes (ParseError)", () => {
    const cases = [
      "{not json",
      JSON.stringify(null),
      JSON.stringify([]),
      JSON.stringify({ v: 2, params: newIndexHeader().params, salt: "aa" }),
      JSON.stringify({ v: 1, params: null, salt: "aa" }),
      JSON.stringify({ v: 1, params: newIndexHeader().params, salt: "zz" }),
      JSON.stringify({ v: 1, params: newIndexHeader().params, salt: 42 }),
      // Valid JSON, out-of-range cost: malformed *document*, so
      // ParseError — never CryptoError leaking across the lane.
      JSON.stringify({
        v: 1,
        params: { iterations: 0, memoryKiB: 8, parallelism: 1 },
        salt: "00".repeat(INDEX_SALT_LENGTH),
      }),
    ];
    for (const text of cases) {
      expect(() => decodeIndexHeader(text)).toThrow(ParseError);
    }
  });

  it("deriveIndexKey is domain-separated from the vault's key (§5.1)", async () => {
    const header = newIndexHeader();
    const indexKey = await deriveIndexKey("shared passphrase", header);
    const vaultKey = await deriveVaultKeyAsync(
      "shared passphrase",
      header.salt,
      header.params,
    );
    // Same passphrase, same salt, same cost — and still unrelated
    // keys: the personalization context guarantees it.
    expect(indexKey).toHaveLength(INDEX_KEY_LENGTH);
    expect(vaultKey).toHaveLength(INDEX_KEY_LENGTH);
    expect(indexKey).not.toEqual(vaultKey);
  });

  it("the same passphrase on the same header derives the same key", async () => {
    const header = newIndexHeader();
    const first = await deriveIndexKey("same", header);
    const second = await deriveIndexKey("same", header);
    expect(first).toEqual(second);
    const other = await deriveIndexKey("different", header);
    expect(first).not.toEqual(other);
  });
});

describe("expiry and levels (§8, §5 Search settings)", () => {
  const entryAt = (indexedAt: number): IndexEntry => ({
    v: 1,
    threadId: "t",
    subject: "s",
    body: null,
    indexedAt,
  });

  it("autoExpireDays null never expires anything", () => {
    expect(indexEntryExpired(entryAt(0), Date.now(), null)).toBe(false);
  });

  it("expires exactly at the window boundary and beyond", () => {
    const now = 1_766_000_000_000;
    const oneDayMs = 86_400_000;
    // Inside the window: kept. At the boundary and past it: expired.
    expect(indexEntryExpired(entryAt(now - 29 * oneDayMs), now, 30)).toBe(false);
    expect(indexEntryExpired(entryAt(now - 30 * oneDayMs), now, 30)).toBe(true);
    expect(indexEntryExpired(entryAt(now - 31 * oneDayMs), now, 30)).toBe(true);
    // A future stamp (clock skew) is not "expired" into deletion.
    expect(indexEntryExpired(entryAt(now + oneDayMs), now, 30)).toBe(false);
  });

  it("bodyForLevel keeps bodies only at full — subjects stores physically have none", () => {
    const body = "the actual message body";
    expect(bodyForLevel("full", body)).toBe(body);
    expect(bodyForLevel("subjects", body)).toBeNull();
    expect(bodyForLevel("off", body)).toBeNull();
  });
});

describe("properties (fast-check)", () => {
  const entryArbitrary = fc.record({
    v: fc.constant(1 as const),
    threadId: fc.string({ minLength: 1 }),
    subject: fc.string(),
    body: fc.option(fc.string(), { nil: null }),
    indexedAt: fc.integer({ min: 0, max: 10 ** 15 }),
  });

  it("arbitrary valid entries round-trip through seal and open", async () => {
    const { key, salt } = await keyedFixture();
    await fc.assert(
      fc.asyncProperty(entryArbitrary, async (entry) => {
        const blob = sealIndexEntry(key, salt, entry);
        expect(openIndexEntry(key, salt, blob)).toEqual(entry);
      }),
      { numRuns: 25 },
    );
  });

  it("only ParseError or CryptoError ever escape openIndexEntry", async () => {
    const { key, salt } = await keyedFixture();
    await fc.assert(
      fc.asyncProperty(fc.uint8Array(), async (bytes) => {
        try {
          openIndexEntry(key, salt, bytes);
        } catch (error) {
          // Either lane, never anything else: a TypeError or
          // RangeError from deep inside would be a bug by definition.
          const typed =
            error instanceof ParseError || error instanceof CryptoError;
          expect(typed).toBe(true);
          expect((error as Error).message).toContain("gossip:");
        }
      }),
      { numRuns: 200 },
    );
  });

  it("no single-byte mutation of a sealed blob ever opens", async () => {
    const { key, salt } = await keyedFixture();
    const blob = sealIndexEntry(key, salt, LEAKY_ENTRY);
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 0, max: blob.length - 1 }),
        fc.integer({ min: 1, max: 255 }),
        async (index, delta) => {
          const mutated = Uint8Array.from(blob);
          mutated[index] = (mutated[index]! + delta) & 0xff;
          expect(() => openIndexEntry(key, salt, mutated)).toThrow();
        },
      ),
      { numRuns: 100 },
    );
  });
});

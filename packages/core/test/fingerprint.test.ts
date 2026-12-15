/**
 * Contact fingerprints, word rendering, and the QR payload (SPEC.md §7.3).
 *
 * The words are what two users compare out of band, so they are held to
 * three standards. **Correctness of the rendering**: the wordlist is
 * fixed data — exactly 256 entries, sorted, unique — and a known-answer
 * test pins the fingerprint *and* its exact word string for a fixed
 * contact, so reordering or renaming a word (which would silently
 * change every existing user's fingerprint) fails the suite. **The
 * right inputs go in**: the fingerprint must move when the address or
 * identity key moves and must *not* move when the KEM or PGP keys
 * rotate under that identity — the property that lets `verified`
 * survive a rotation while the words stay comparable. **Failure is
 * typed**: a malformed scan is `ParseError`, a well-formed scan of the
 * wrong person is a boolean `false`, and no fuzzed string produces
 * anything else.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  FINGERPRINT_LENGTH,
  FINGERPRINT_QR_PREFIX,
  FINGERPRINT_WORDLIST_SIZE,
  FINGERPRINT_WORDS,
  ParseError,
  byteForWord,
  contactFingerprint,
  contactFingerprintWords,
  fingerprintMatches,
  fingerprintQrPayload,
  fingerprintWords,
  formatFingerprintWords,
  generateIdentity,
  generateKemKeyPair,
  parseFingerprintQr,
  wordForByte,
  wordsFingerprint,
  type Contact,
} from "../src/index";

const IDENTITY = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x42));
const OTHER_IDENTITY = generateIdentity(
  "ml-dsa-65",
  new Uint8Array(32).fill(0x11),
);
const KEM = generateKemKeyPair(1);

const PGP =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGVsbG8sIHRoaXMgaXMgc3ludGhldGlj\n-----END PGP PUBLIC KEY BLOCK-----\n";

function bundleContact(overrides: Partial<Contact> = {}): Contact {
  return {
    address: "alice@example.com",
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: IDENTITY.publicKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    },
    pgpPublicKey: null,
    verified: false,
    source: "invite",
    ...overrides,
  };
}

function pgpContact(overrides: Partial<Contact> = {}): Contact {
  return {
    address: "alice@example.com",
    bundle: null,
    pgpPublicKey: PGP,
    verified: false,
    source: "pgp",
    ...overrides,
  };
}

describe("the wordlist is fixed data", () => {
  it("has exactly 256 unique, sorted, lowercase words", () => {
    expect(FINGERPRINT_WORDS.length).toBe(256);
    expect(FINGERPRINT_WORDLIST_SIZE).toBe(256);
    expect(new Set(FINGERPRINT_WORDS).size).toBe(256);
    // Sortedness is what makes the byte↔word mapping total: an edit
    // that duplicates or reorders a word changes someone's fingerprint
    // rendering, which is exactly what must never happen (SPEC §7.3).
    for (let i = 1; i < FINGERPRINT_WORDS.length; i++) {
      const previous = FINGERPRINT_WORDS[i - 1];
      const current = FINGERPRINT_WORDS[i];
      if (previous === undefined || current === undefined) {
        throw new Error(`wordlist index ${i} out of range`);
      }
      expect(previous < current).toBe(true);
    }
    for (const word of FINGERPRINT_WORDS) {
      expect(word).toMatch(/^[a-z]+$/);
    }
    // Anchors: the first and last entries are part of the contract too.
    expect(FINGERPRINT_WORDS[0]).toBe("acid");
    expect(FINGERPRINT_WORDS[255]).toBe("zone");
  });

  it("maps every byte to a word and back", () => {
    for (let byte = 0; byte <= 255; byte++) {
      const word = wordForByte(byte);
      expect(byteForWord(word)).toBe(byte);
    }
    // Out-of-range is a caller bug, typed as RangeError — not a
    // silent `undefined` that would render as the string
    // "undefined" in front of a user.
    expect(() => wordForByte(-1)).toThrow(RangeError);
    expect(() => wordForByte(256)).toThrow(RangeError);
    expect(() => wordForByte(1.5)).toThrow(RangeError);
    // Words outside the list are not a crash — they are "no match".
    expect(byteForWord("not-a-word")).toBe(-1);
    expect(byteForWord(undefined)).toBe(-1);
    expect(byteForWord(42)).toBe(-1);
  });
});

describe("contactFingerprint", () => {
  // Known answer: a fixed identity seed and address. This pins the
  // domain separator, the mode byte, the length prefixes, and the
  // truncation at once — if any of them changes, the number changes,
  // and so does the exact word string below (which also pins the
  // wordlist itself).
  it("matches the known-answer vector for a fixed contact", () => {
    const fingerprint = contactFingerprint(bundleContact());
    expect(Array.from(fingerprint).map((b) => b.toString(16).padStart(2, "0")).join(""))
      .toBe("00fa22b6dc4ded0b6a32b983ea4611e6");
    expect(formatFingerprintWords(fingerprintWords(fingerprint))).toBe(
      "acid yolk coral raft twig goat well bamboo jigsaw elm reef magnet wagon garden berry vessel",
    );
  });

  it("is 16 bytes and deterministic", () => {
    const first = contactFingerprint(bundleContact());
    const second = contactFingerprint(bundleContact());
    expect(first.length).toBe(FINGERPRINT_LENGTH);
    expect(Array.from(first)).toEqual(Array.from(second));
  });

  it("moves when the address or the identity key moves", () => {
    const base = contactFingerprint(bundleContact());
    expect(Array.from(contactFingerprint(bundleContact({ address: "bob@example.com" })))).not.toEqual(
      Array.from(base),
    );
    expect(
      Array.from(
        contactFingerprint(
          bundleContact({
            bundle: {
              identityAlgorithm: "ml-dsa-65",
              identityPublicKey: OTHER_IDENTITY.publicKey,
              kemId: 1,
              kemPublicKey: KEM.publicKey,
            },
          }),
        ),
      ),
    ).not.toEqual(Array.from(base));
  });

  it("does NOT move when the encryption keys rotate under the identity", () => {
    // The whole point (SPEC §7.3): a KEM rotation accepted under the
    // pinned identity signature (§7.2) must leave the words the user
    // compared intact — they answer *who*, not *which key today*.
    const base = contactFingerprint(bundleContact());
    const rotatedKem = contactFingerprint(
      bundleContact({
        bundle: {
          identityAlgorithm: "ml-dsa-65",
          identityPublicKey: IDENTITY.publicKey,
          kemId: 1,
          kemPublicKey: generateKemKeyPair(1).publicKey,
        },
      }),
    );
    expect(Array.from(rotatedKem)).toEqual(Array.from(base));

    // A PGP block arriving alongside the bundle is not the identity
    // either: mode 0 hashes the identity key only.
    const withPgp = contactFingerprint(bundleContact({ pgpPublicKey: PGP }));
    expect(Array.from(withPgp)).toEqual(Array.from(base));
  });

  it("fingerprints a PGP-only contact under a different mode", () => {
    const pgp = contactFingerprint(pgpContact());
    const bundle = contactFingerprint(bundleContact());
    expect(pgp.length).toBe(FINGERPRINT_LENGTH);
    // Same address, same "identity" in both cases — but mode 0 vs
    // mode 1 means a PGP-only pin can never collide with a bundle pin
    // for the same mailbox.
    expect(Array.from(pgp)).not.toEqual(Array.from(bundle));
    // And it tracks the PGP key, which for this contact *is* the
    // identity being compared.
    const otherPgp = contactFingerprint(pgpContact({ pgpPublicKey: `${PGP}x` }));
    expect(Array.from(otherPgp)).not.toEqual(Array.from(pgp));
    expect(Array.from(contactFingerprint(pgpContact({ address: "bob@example.com" })))).not.toEqual(
      Array.from(pgp),
    );
  });

  it("refuses contacts it cannot fingerprint, with ParseError", () => {
    expect(() => contactFingerprint(null as never)).toThrow(ParseError);
    expect(() => contactFingerprint({} as never)).toThrow(ParseError);
    expect(() => contactFingerprint(bundleContact({ address: 42 as never }))).toThrow(
      ParseError,
    );
    // Neither key material: there is nothing to bind, and inventing a
    // default would produce an authoritative-looking number.
    expect(() =>
      contactFingerprint({ ...bundleContact(), bundle: null, pgpPublicKey: null }),
    ).toThrow(ParseError);
    expect(() =>
      contactFingerprint({ ...bundleContact(), bundle: null, pgpPublicKey: "" }),
    ).toThrow(ParseError);
  });
});

describe("fingerprint words", () => {
  it("renders 16 words that all decode back to the same bytes", () => {
    const fingerprint = contactFingerprint(bundleContact());
    const words = fingerprintWords(fingerprint);
    expect(words.length).toBe(16);
    for (const word of words) {
      expect(FINGERPRINT_WORDS).toContain(word);
    }
    expect(Array.from(wordsFingerprint(words))).toEqual(Array.from(fingerprint));
    expect(formatFingerprintWords(words)).toBe(words.join(" "));
    expect(formatFingerprintWords(words)).not.toMatch(/\s{2}/);
    expect(formatFingerprintWords(words)).not.toMatch(/ $/);
    expect(contactFingerprintWords(bundleContact())).toEqual(words);
  });

  it("round-trips arbitrary 16-byte fingerprints", async () => {
    await fc.assert(
      fc.property(fc.uint8Array({ minLength: 16, maxLength: 16 }), (bytes) => {
        const words = fingerprintWords(bytes);
        expect(words.length).toBe(16);
        expect(Array.from(wordsFingerprint(words))).toEqual(Array.from(bytes));
      }),
    );
  });

  it("refuses a fingerprint that is not 16 bytes", () => {
    expect(() => fingerprintWords(new Uint8Array(15))).toThrow(ParseError);
    expect(() => fingerprintWords(new Uint8Array(17))).toThrow(ParseError);
    expect(() => fingerprintWords("nope" as never)).toThrow(ParseError);
  });

  it("refuses word lists that do not decode, with ParseError", () => {
    const words = fingerprintWords(contactFingerprint(bundleContact()));
    expect(() => wordsFingerprint(words.slice(0, 15))).toThrow(/15 fingerprint words/);
    expect(() => wordsFingerprint([...words.slice(0, 15), "notaword"])).toThrow(
      /not a fingerprint word/,
    );
    expect(() => wordsFingerprint([...words.slice(0, 15), "Acid"])).toThrow(ParseError);
    expect(() => wordsFingerprint([...words.slice(0, 15), 7 as never])).toThrow(
      ParseError,
    );
    expect(() => wordsFingerprint("acid" as never)).toThrow(ParseError);
  });
});

describe("the QR payload", () => {
  it("carries prefix, canonical address, and the words", () => {
    const payload = fingerprintQrPayload(bundleContact());
    expect(payload.startsWith(`${FINGERPRINT_QR_PREFIX}|alice@example.com|`)).toBe(true);
    const words = formatFingerprintWords(contactFingerprintWords(bundleContact()));
    expect(payload).toBe(`${FINGERPRINT_QR_PREFIX}|alice@example.com|${words}`);

    // One line, no armor — this is what goes into a QR matrix.
    expect(payload).not.toContain("\n");
    expect(payload.length).toBeLessThan(300);
  });

  it("parses back to the address and words it carried", () => {
    const payload = fingerprintQrPayload(bundleContact());
    const scanned = parseFingerprintQr(payload);
    expect(scanned.address).toBe("alice@example.com");
    expect([...scanned.words]).toEqual(contactFingerprintWords(bundleContact()));
    // And the round trip says "yes, this is the same person".
    expect(fingerprintMatches(bundleContact(), scanned)).toBe(true);
  });

  it("says no — without throwing — for another person's scan", () => {
    // The scan itself succeeded: someone else's QR decoded fine. That
    // is a mismatch, not a parse failure (SPEC §7.3), and conflating
    // the two would show "corrupt code" when the truth is "wrong
    // person".
    const theirs = parseFingerprintQr(fingerprintQrPayload(pgpContact()));
    expect(theirs.address).toBe("alice@example.com");
    expect(fingerprintMatches(bundleContact(), theirs)).toBe(false);

    const bob = bundleContact({ address: "bob@example.com" });
    expect(fingerprintMatches(bob, parseFingerprintQr(fingerprintQrPayload(bundleContact())))).toBe(
      false,
    );

    // Right address, wrong words: also a plain false.
    const wrongWords = {
      address: "alice@example.com",
      words: contactFingerprintWords(pgpContact()),
    };
    expect(fingerprintMatches(bundleContact(), wrongWords)).toBe(false);
    // Right words, wrong address — the address in the payload is what
    // makes this distinguishable from a mere word mismatch.
    const wrongAddress = {
      address: "bob@example.com",
      words: contactFingerprintWords(bundleContact()),
    };
    expect(fingerprintMatches(bundleContact(), wrongAddress)).toBe(false);
  });

  it("rejects malformed payloads with ParseError", () => {
    const words = formatFingerprintWords(contactFingerprintWords(bundleContact()));
    const good = `${FINGERPRINT_QR_PREFIX}|alice@example.com|${words}`;

    expect(() => parseFingerprintQr(good.replace("GOSSIPFP1", "GOSSIPFP2"))).toThrow(
      /not a fingerprint payload/,
    );
    expect(() => parseFingerprintQr("GOSSIPFP1|alice@example.com")).toThrow(
      /expected 3/,
    );
    expect(() => parseFingerprintQr(`${good}|extra`)).toThrow(/expected 3/);
    expect(() => parseFingerprintQr("")).toThrow(ParseError);
    expect(() => parseFingerprintQr(42 as never)).toThrow(ParseError);

    // A valid-but-not-canonical address is refused, not repaired —
    // same rule as the invite, so one mailbox cannot be two people.
    expect(() =>
      parseFingerprintQr(`${FINGERPRINT_QR_PREFIX}|Alice@example.com|${words}`),
    ).toThrow(/not canonical/);
    expect(() =>
      parseFingerprintQr(`${FINGERPRINT_QR_PREFIX}|not-an-address|${words}`),
    ).toThrow(ParseError);

    // Word-count and word-identity failures are structural too: a scan
    // that cannot be decoded cannot be compared.
    expect(() =>
      parseFingerprintQr(`${FINGERPRINT_QR_PREFIX}|alice@example.com|${words.split(" ").slice(0, 15).join(" ")}`),
    ).toThrow(/15 words/);
    expect(() =>
      parseFingerprintQr(
        `${FINGERPRINT_QR_PREFIX}|alice@example.com|${words.replace(/^acid/, "notaword")}`,
      ),
    ).toThrow(/not a fingerprint word/);
    expect(() =>
      parseFingerprintQr(
        `${FINGERPRINT_QR_PREFIX}|alice@example.com|${words.replace(" ", "  ")}`,
      ),
    ).toThrow(ParseError);
  });

  it("only ever answers with ParseError", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 300 }), async (text) => {
        try {
          parseFingerprintQr(text);
        } catch (error) {
          expect(error).toBeInstanceOf(ParseError);
        }
      }),
    );
  });

  it("refuses a contact it cannot fingerprint when matching", () => {
    const scanned = parseFingerprintQr(fingerprintQrPayload(bundleContact()));
    expect(() => fingerprintMatches({} as never, scanned)).toThrow(ParseError);
    expect(() => fingerprintMatches(bundleContact(), null as never)).toThrow(
      ParseError,
    );
  });
});

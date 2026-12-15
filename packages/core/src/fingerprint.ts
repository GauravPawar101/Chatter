/**
 * Contact fingerprints, their word rendering, and the QR payload
 * (SPEC.md §7.3).
 *
 * Verification needs something the user can *compare*: short enough to
 * read aloud, exact enough that a different key cannot pass. The
 * fingerprint is that number — `SHA-256` over a domain-separated
 * binding of the address and the contact's *identity* key, truncated
 * to 128 bits — and words and QR are its two renderings: one to read,
 * one to scan.
 *
 * It covers the address and the identity key only, deliberately: the
 * KEM and PGP encryption keys rotate under the pinned identity
 * signature (SPEC.md §7.2), and `verified` survives such a rotation, so
 * the words a user compared must survive it too. They answer *who is
 * this*, not *which key encrypts today* — an identity-key change moves
 * the fingerprint, which is exactly the event that resets `verified`.
 *
 * ```text
 * fingerprint = SHA-256("GossipFingerprintV1" ‖ mode ‖ address ‖ key material)[0..16]
 * mode 0 (bundle)  : key material = identity public key
 * mode 1 (pgp-only): key material = armored PGP public key
 *
 * words     = 16 × wordlist[fingerprint byte]        (8 bits per word)
 * QR payload = "GOSSIPFP1|" canonical address "|" words joined by single spaces
 * ```
 *
 * The QR carries the address as well as the words on purpose: a scan
 * can then tell "a different person's fingerprint" apart from "the
 * right person with the wrong words", which comparing words alone
 * cannot. The fingerprint is public data — safe to display, scan, and
 * read aloud — and authenticates nothing on its own: it is what the
 * *user* compares out of band, which is what turns TOFU into
 * verification.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { canonicalizeAddress } from "./address.js";
import { ParseError } from "./errors.js";
import { FINGERPRINT_WORDS, byteForWord, wordForByte } from "./wordlist.js";
import { utf8ToBytes } from "./bytes.js";
import type { Contact } from "./pinning.js";

/** Domain separator, hashed first so no other digest can collide with it. */
const FINGERPRINT_CONTEXT = utf8ToBytes("GossipFingerprintV1");

/** Mode byte: the contact has a Gossip bundle (SPEC.md §7.3). */
const MODE_BUNDLE = 0;

/** Mode byte: the contact is PGP-only (SPEC.md §7.3). */
const MODE_PGP = 1;

/** Fingerprint length in bytes — 128 bits. */
export const FINGERPRINT_LENGTH = 16;

/** Words per fingerprint — one word per byte. */
export const FINGERPRINT_WORD_COUNT = FINGERPRINT_LENGTH;

/** Version prefix of the QR payload; a different one is not scannable. */
export const FINGERPRINT_QR_PREFIX = "GOSSIPFP1";

/**
 * The contact's fingerprint: 16 bytes binding address + identity key.
 *
 * @param contact - a pin (SPEC.md §7.2).
 * @returns the fingerprint bytes.
 * @throws {ParseError} If the contact is not a pin-shaped object — a
 *   missing address or a pin with neither bundle nor PGP key cannot be
 *   fingerprinted, and guessing which one was meant would produce a
 *   number that looks authoritative and is not.
 */
export function contactFingerprint(contact: Contact): Uint8Array {
  if (contact === null || typeof contact !== "object") {
    throw new ParseError("gossip/core: contactFingerprint needs a contact");
  }
  if (typeof contact.address !== "string") {
    throw new ParseError("gossip/core: the contact has no address");
  }
  const address = canonicalizeAddress(contact.address);

  let mode: number;
  let material: Uint8Array;
  const bundle = contact.bundle;
  if (bundle) {
    if (!(bundle.identityPublicKey instanceof Uint8Array)) {
      throw new ParseError(
        "gossip/core: the contact's identity public key must be bytes",
      );
    }
    mode = MODE_BUNDLE;
    // Only the identity key: this is the key whose change resets
    // `verified`, and the one a user compares words against.
    material = bundle.identityPublicKey;
  } else if (typeof contact.pgpPublicKey === "string" && contact.pgpPublicKey !== "") {
    mode = MODE_PGP;
    material = utf8ToBytes(contact.pgpPublicKey);
  } else {
    throw new ParseError(
      "gossip/core: the contact has neither a Gossip bundle nor a PGP key",
    );
  }

  const addressBytes = utf8ToBytes(address);
  const input = new Uint8Array(
    FINGERPRINT_CONTEXT.length + 1 + 4 + addressBytes.length + 4 + material.length,
  );
  let offset = 0;
  input.set(FINGERPRINT_CONTEXT, offset);
  offset += FINGERPRINT_CONTEXT.length;
  input[offset] = mode;
  offset += 1;
  input[offset] = (addressBytes.length >>> 24) & 0xff;
  input[offset + 1] = (addressBytes.length >>> 16) & 0xff;
  input[offset + 2] = (addressBytes.length >>> 8) & 0xff;
  input[offset + 3] = addressBytes.length & 0xff;
  offset += 4;
  input.set(addressBytes, offset);
  offset += addressBytes.length;
  input[offset] = (material.length >>> 24) & 0xff;
  input[offset + 1] = (material.length >>> 16) & 0xff;
  input[offset + 2] = (material.length >>> 8) & 0xff;
  input[offset + 3] = material.length & 0xff;
  offset += 4;
  input.set(material, offset);

  // Truncated to 128 bits: enough that no two real fingerprints
  // collide by accident, short enough to read aloud twice.
  return sha256(input).slice(0, FINGERPRINT_LENGTH);
}

/**
 * Render a fingerprint as 16 words, one per byte (SPEC.md §7.3).
 *
 * @param fingerprint - exactly {@link FINGERPRINT_LENGTH} bytes.
 * @returns the words in fingerprint order.
 * @throws {ParseError} If the fingerprint is not 16 bytes — a
 *   different length is a different object, and padding or truncating
 *   it here would render a number that was never computed.
 */
export function fingerprintWords(fingerprint: Uint8Array): string[] {
  if (!(fingerprint instanceof Uint8Array)) {
    throw new ParseError("gossip/core: the fingerprint must be bytes");
  }
  if (fingerprint.length !== FINGERPRINT_LENGTH) {
    throw new ParseError(
      `gossip/core: fingerprint is ${fingerprint.length} bytes; ` +
        `expected ${FINGERPRINT_LENGTH}`,
    );
  }
  const words: string[] = [];
  for (const byte of fingerprint) {
    words.push(wordForByte(byte));
  }
  return words;
}

/**
 * Read 16 words back into fingerprint bytes — the inverse of
 * {@link fingerprintWords}.
 *
 * @throws {ParseError} On the wrong number of words, a word that is
 *   not in the list, or a non-string entry: a scan that decoded to the
 *   wrong bytes must fail loudly rather than compare as "different".
 */
export function wordsFingerprint(words: readonly string[]): Uint8Array {
  if (!Array.isArray(words)) {
    throw new ParseError("gossip/core: fingerprint words must be a list");
  }
  if (words.length !== FINGERPRINT_WORD_COUNT) {
    throw new ParseError(
      `gossip/core: got ${words.length} fingerprint words; ` +
        `expected ${FINGERPRINT_WORD_COUNT}`,
    );
  }
  const out = new Uint8Array(FINGERPRINT_LENGTH);
  for (let i = 0; i < words.length; i++) {
    const word: unknown = words[i];
    const byte = byteForWord(word);
    if (byte < 0) {
      throw new ParseError(
        `gossip/core: ${JSON.stringify(String(word))} is not a fingerprint word`,
      );
    }
    out[i] = byte;
  }
  return out;
}

/** The contact's fingerprint as 16 words — what the user reads aloud. */
export function contactFingerprintWords(contact: Contact): string[] {
  return fingerprintWords(contactFingerprint(contact));
}

/**
 * The canonical word string: single spaces, no trailing space.
 *
 * This is what two people actually compare when they read the words
 * out loud, so it is a function rather than a `join` at every call site
 * — one definition of "the same words".
 */
export function formatFingerprintWords(words: readonly string[]): string {
  return words.join(" ");
}

/**
 * Build the QR payload for a contact (SPEC.md §7.3).
 *
 * @throws {ParseError} If the contact cannot be fingerprinted.
 */
export function fingerprintQrPayload(contact: Contact): string {
  const address = canonicalizeAddress(contact.address);
  const words = formatFingerprintWords(contactFingerprintWords(contact));
  return `${FINGERPRINT_QR_PREFIX}|${address}|${words}`;
}

/** What a scanned QR payload decoded to: whose it is, and the words. */
export interface ScannedFingerprint {
  /** The canonical address the payload claims (SPEC.md §4.1). */
  readonly address: string;
  /** The 16 words, in fingerprint order. */
  readonly words: readonly string[];
}

/**
 * Parse a scanned QR payload.
 *
 * @param text - the scanned line.
 * @returns the address and words it carried.
 * @throws {ParseError} On a wrong prefix, wrong field count, a
 *   non-canonical address, or words that do not decode — every way a
 *   scan can fail is structural, so the fuzzer's contract holds: only
 *   `ParseError` escapes.
 */
export function parseFingerprintQr(text: string): ScannedFingerprint {
  if (typeof text !== "string") {
    throw new ParseError("gossip/core: the scanned payload must be a string");
  }
  const fields = text.split("|");
  if (fields.length !== 3) {
    throw new ParseError(
      `gossip/core: fingerprint payload has ${fields.length} fields; expected 3`,
    );
  }
  const [prefix, address, wordText] = fields;
  if (prefix !== FINGERPRINT_QR_PREFIX) {
    throw new ParseError(
      `gossip/core: not a fingerprint payload (got ${JSON.stringify(prefix)})`,
    );
  }
  if (typeof address !== "string" || typeof wordText !== "string") {
    throw new ParseError("gossip/core: malformed fingerprint payload");
  }
  // Canonical on the wire, same rule as the invite (SPEC.md §4.1, §7.1).
  const canonical = canonicalizeAddress(address);
  if (canonical !== address) {
    throw new ParseError(
      `gossip/core: fingerprint payload address ${JSON.stringify(address)} ` +
        `is not canonical; expected ${JSON.stringify(canonical)}`,
    );
  }
  const words = wordText.split(" ");
  if (words.length !== FINGERPRINT_WORD_COUNT || wordText.includes("  ")) {
    throw new ParseError(
      `gossip/core: fingerprint payload carries ${words.length} words; ` +
        `expected ${FINGERPRINT_WORD_COUNT}`,
    );
  }
  // Decodes the whole set — an unknown word is a structural failure
  // here, because a payload that cannot be decoded cannot be compared.
  wordsFingerprint(words);
  return { address, words };
}

/**
 * Whether the scanned payload describes *this* contact (SPEC.md §7.3).
 *
 * Comparison, not parsing: this returns a boolean. A malformed payload
 * is the parser's business (`parseFingerprintQr` throws `ParseError`);
 * a well-formed payload for someone else is simply `false` — the scan
 * succeeded, the people do not match, and the UI must show that as a
 * mismatch rather than as an error.
 *
 * @throws {ParseError} Only if the *contact* cannot be fingerprinted.
 */
export function fingerprintMatches(
  contact: Contact,
  scanned: ScannedFingerprint,
): boolean {
  if (scanned === null || typeof scanned !== "object") {
    throw new ParseError("gossip/core: fingerprintMatches needs a scanned payload");
  }
  const expected = contactFingerprint(contact);
  const actual = wordsFingerprint(scanned.words);
  const addressMatches = canonicalizeAddress(contact.address) === scanned.address;
  if (!addressMatches) {
    return false;
  }
  if (expected.length !== actual.length) {
    return false;
  }
  for (let i = 0; i < expected.length; i++) {
    if (expected[i] !== actual[i]) {
      return false;
    }
  }
  return true;
}

/** How many words exist in the list — re-exported for the UI's progress hint. */
export const FINGERPRINT_WORDLIST_SIZE = FINGERPRINT_WORDS.length;

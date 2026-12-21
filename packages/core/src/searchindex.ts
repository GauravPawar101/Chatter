/**
 * The encrypted-at-rest local search index (SPEC.md §8).
 *
 * Gmail's DOM only exposes messages you open, so the index fills as
 * you read; every record it keeps is sealed *before* it reaches
 * IndexedDB. The security property the milestone is judged on is
 * blunt: **open the IDB store raw and there is no plaintext in it**
 * — subjects, bodies, and thread ids live only inside AEAD
 * ciphertext, so stealing the database file yields nothing without
 * the passphrase.
 *
 * Shape, mirroring the vault (§5.1) rather than inventing a second
 * pattern:
 *
 * - **A header record** holds a fresh random salt and the Argon2id
 *   cost parameters. The key is derived per open with
 *   {@link deriveIndexKey}, which passes a fixed personalization
 *   context — domain separation, so the same passphrase with the
 *   same salt can never produce the vault's key and vice versa.
 * - **One sealed blob per entry**: `[magic "GSIX"][version][nonce]
 *   [ciphertext+tag]`, XChaCha20-Poly1305 with the store's salt
 *   bound in as associated data. Moving an entry from one store to
 *   another fails the tag check; so does editing, truncating, or
 *   reordering anything inside.
 * - **Errors stay in their lanes**: a blob this format does not
 *   recognize is `ParseError`; a blob that is well-formed but does
 *   not open — wrong passphrase, wrong store, tampered bytes — is
 *   `CryptoError`, deliberately the same answer for all three so
 *   the index never becomes an oracle for "was that the right
 *   password?".
 *
 * Expiry is a pure predicate over the entry's `indexedAt` stamp: the
 * store decides when to delete, this module decides what counts as
 * expired.
 */

import { XCHACHA20_POLY1305 } from "./aead.js";
import { concatBytes, hexToBytes, toHex, utf8ToBytes } from "./bytes.js";
import { CryptoError, ParseError } from "./errors.js";
import {
  DEFAULT_ARGON2ID_PRESET,
  argon2idPreset,
  deriveVaultKeyAsync,
  validateArgon2id,
  type Argon2idParams,
} from "./passphrase.js";
import { systemRandom } from "./random.js";
import type { SearchIndexMode } from "./pagesettings.js";

/** Container magic: `GSIX`. */
export const INDEX_MAGIC = Uint8Array.of(0x47, 0x53, 0x49, 0x58);

/** Entry format version. */
export const INDEX_VERSION = 1;

/** Argon2id salt bytes for an index store. */
export const INDEX_SALT_LENGTH = 16;

/** XChaCha20 nonce bytes. */
export const INDEX_NONCE_LENGTH = 24;

/** Derived key bytes (XChaCha20-Poly1305's key size). */
export const INDEX_KEY_LENGTH = 32;

/**
 * Argon2id personalization for index keys — the domain-separation
 * string. The vault derives with its own context; the same
 * passphrase therefore yields unrelated keys for the two stores.
 */
const INDEX_KEY_CONTEXT = utf8ToBytes("gossip.search-index.v1");

/** Associated data fixed into every entry's tag. */
const INDEX_ENTRY_AAD = utf8ToBytes("gossip.search-index.entry.v1");

/** Bytes of `[magic][version]` that precede each sealed entry. */
const ENTRY_PREFIX_LENGTH = INDEX_MAGIC.length + 1;

/** One index record, in the clear *before* sealing and after opening. */
export interface IndexEntry {
  readonly v: typeof INDEX_VERSION;
  /** The Gmail thread this entry links back to (§8). */
  readonly threadId: string;
  /** The message subject — indexed at every level. */
  readonly subject: string;
  /** The message body; `null` at the subjects-only level (§8). */
  readonly body: string | null;
  /** When this entry was indexed, epoch milliseconds (expiry, §8). */
  readonly indexedAt: number;
}

/** The store's header: what to derive the key from. */
export interface IndexHeader {
  readonly v: typeof INDEX_VERSION;
  readonly params: Argon2idParams;
  readonly salt: Uint8Array;
}

/**
 * A fresh header with a random salt and the default cost preset.
 *
 * @param params - cost parameters; defaults to the `balanced` preset.
 */
export function newIndexHeader(params?: Argon2idParams): IndexHeader {
  const chosen = params ?? argon2idPreset(DEFAULT_ARGON2ID_PRESET);
  validateArgon2id(chosen);
  return Object.freeze({
    v: INDEX_VERSION,
    params: chosen,
    salt: systemRandom.bytes(INDEX_SALT_LENGTH),
  });
}

/**
 * Encode the header for storage (JSON; salt as hex).
 *
 * The header is not secret — it is the *input* to the KDF — so
 * encoding it in the clear is correct: an attacker with the header
 * still has to run Argon2id over a guessed passphrase.
 */
export function encodeIndexHeader(header: IndexHeader): string {
  validateIndexHeader(header);
  return JSON.stringify({
    v: header.v,
    params: header.params,
    salt: toHex(header.salt),
  });
}

/**
 * Decode a stored header.
 *
 * @throws {ParseError} When the text is not a header this build
 *   recognizes — never a best-effort parse with substituted values.
 */
export function decodeIndexHeader(text: string): IndexHeader {
  if (typeof text !== "string") {
    throw new ParseError("gossip: index header must be text");
  }
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch {
    throw new ParseError("gossip: index header is not JSON");
  }
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new ParseError("gossip: index header must be an object");
  }
  const record = document as Record<string, unknown>;
  if (record.v !== INDEX_VERSION) {
    throw new ParseError(
      `gossip: unsupported index header version ${JSON.stringify(record.v)}`,
    );
  }
  const params = record.params;
  if (params === null || typeof params !== "object" || Array.isArray(params)) {
    throw new ParseError("gossip: index header needs Argon2id parameters");
  }
  if (typeof record.salt !== "string" || !/^[0-9a-f]+$/.test(record.salt)) {
    throw new ParseError("gossip: index header salt must be hex");
  }
  const salt = hexToBytes(record.salt);
  const header: IndexHeader = {
    v: INDEX_VERSION,
    params: params as Argon2idParams,
    salt,
  };
  // validateArgon2id throws CryptoError for cost values outside the
  // accepted range; a *malformed document* is ParseError's job, so
  // translate here rather than let the class leak across lanes.
  try {
    validateArgon2id(header.params);
  } catch {
    throw new ParseError("gossip: index header has invalid Argon2id parameters");
  }
  return Object.freeze(header);
}

function validateIndexHeader(header: IndexHeader): void {
  if (header.v !== INDEX_VERSION) {
    throw new ParseError(`gossip: unsupported index header version ${header.v}`);
  }
  if (!(header.salt instanceof Uint8Array) || header.salt.length !== INDEX_SALT_LENGTH) {
    throw new ParseError(
      `gossip: index salt must be ${INDEX_SALT_LENGTH} bytes`,
    );
  }
  validateArgon2id(header.params);
}

/**
 * Derive the store's entry key from the passphrase.
 *
 * Argon2id with the store's salt and cost parameters, personalized
 * with {@link INDEX_KEY_CONTEXT} — the vault's key can never equal
 * this one for the same passphrase and salt.
 *
 * @returns A 32-byte key; the caller wipes it when done (§5.1
 *   convention: derived keys do not outlive their use).
 * @throws {CryptoError} On a bad passphrase or parameters.
 */
export async function deriveIndexKey(
  passphrase: string,
  header: IndexHeader,
): Promise<Uint8Array> {
  validateIndexHeader(header);
  return deriveVaultKeyAsync(
    passphrase,
    header.salt,
    header.params,
    INDEX_KEY_LENGTH,
    { context: INDEX_KEY_CONTEXT },
  );
}

/**
 * Seal one entry for storage.
 *
 * @param key - from {@link deriveIndexKey}.
 * @param salt - the header's salt; bound into the tag so an entry
 *   cannot be moved between stores.
 * @param entry - the record to seal.
 * @returns `[magic][version][nonce][ciphertext+tag]`.
 * @throws {ParseError} When the entry is not a well-formed record —
 *   this build never seals a document it would refuse to read (§5's
 *   export rule, applied here).
 * @throws {CryptoError} When the key or salt is the wrong shape.
 */
export function sealIndexEntry(
  key: Uint8Array,
  salt: Uint8Array,
  entry: IndexEntry,
): Uint8Array {
  assertEntry(entry);
  assertKeyAndSalt(key, salt);
  const nonce = systemRandom.bytes(INDEX_NONCE_LENGTH);
  const plaintext = utf8ToBytes(JSON.stringify(entry));
  const aad = concatBytes(INDEX_ENTRY_AAD, salt);
  const ciphertext = XCHACHA20_POLY1305.seal(key, nonce, aad, plaintext);
  return concatBytes(INDEX_MAGIC, Uint8Array.of(INDEX_VERSION), nonce, ciphertext);
}

/**
 * Open a sealed entry.
 *
 * @throws {ParseError} When the blob is not an entry this format
 *   recognizes (wrong magic, version, or length).
 * @throws {CryptoError} When the blob is well-formed but does not
 *   open — wrong key, wrong store's salt, or tampered bytes,
 *   deliberately indistinguishable (§5.1's rule, applied to the
 *   index).
 */
export function openIndexEntry(
  key: Uint8Array,
  salt: Uint8Array,
  blob: Uint8Array,
): IndexEntry {
  assertKeyAndSalt(key, salt);
  if (!(blob instanceof Uint8Array) || blob.length <= ENTRY_PREFIX_LENGTH + INDEX_NONCE_LENGTH) {
    throw new ParseError("gossip: index entry is truncated");
  }
  for (let i = 0; i < INDEX_MAGIC.length; i += 1) {
    if (blob[i] !== INDEX_MAGIC[i]) {
      throw new ParseError("gossip: index entry has the wrong magic");
    }
  }
  const version = blob[INDEX_MAGIC.length];
  if (version !== INDEX_VERSION) {
    throw new ParseError(`gossip: unsupported index entry version ${String(version)}`);
  }
  const nonceStart = ENTRY_PREFIX_LENGTH;
  const nonce = blob.subarray(nonceStart, nonceStart + INDEX_NONCE_LENGTH);
  const ciphertext = blob.subarray(nonceStart + INDEX_NONCE_LENGTH);
  const aad = concatBytes(INDEX_ENTRY_AAD, salt);
  let plaintext: Uint8Array;
  try {
    plaintext = XCHACHA20_POLY1305.open(key, nonce, aad, ciphertext);
  } catch {
    // Wrong passphrase-derived key, another store's salt, or an
    // edited byte: one answer, no distinctions (§8 / §5.1).
    throw new CryptoError("gossip: index entry did not open");
  }
  let document: unknown;
  try {
    document = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new ParseError("gossip: index entry payload is not JSON");
  }
  return assertEntry(document);
}

/**
 * Is this entry past its auto-expiry window (§8)?
 *
 * @param entry - the stored record.
 * @param now - epoch milliseconds.
 * @param autoExpireDays - the §5 Search setting; `null` (never)
 *   expires nothing.
 */
export function indexEntryExpired(
  entry: IndexEntry,
  now: number,
  autoExpireDays: number | null,
): boolean {
  if (autoExpireDays === null) {
    return false;
  }
  const windowMs = autoExpireDays * 86_400_000;
  return entry.indexedAt <= now - windowMs;
}

/**
 * The body an entry should carry at a given level (§8): full text at
 * `full`, `null` at `subjects` — so a subjects-only store physically
 * contains no body to leak, rather than containing one it promises
 * not to search.
 */
export function bodyForLevel(
  level: SearchIndexMode,
  body: string,
): string | null {
  return level === "full" ? body : null;
}

function assertKeyAndSalt(key: Uint8Array, salt: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== INDEX_KEY_LENGTH) {
    throw new CryptoError(
      `gossip: index key must be ${INDEX_KEY_LENGTH} bytes`,
    );
  }
  if (!(salt instanceof Uint8Array) || salt.length !== INDEX_SALT_LENGTH) {
    throw new CryptoError(
      `gossip: index salt must be ${INDEX_SALT_LENGTH} bytes`,
    );
  }
}

/** Validate-and-return an entry, or `ParseError` — never partial. */
function assertEntry(entry: unknown): IndexEntry {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    throw new ParseError("gossip: index entry must be an object");
  }
  const record = entry as Record<string, unknown>;
  // A function declaration (not an arrow) so each failed check is a
  // real never-returning call and the guards below narrow.
  function fail(why: string): never {
    throw new ParseError(`gossip: index entry ${why}`);
  }
  if (record.v !== INDEX_VERSION) fail(`has version ${JSON.stringify(record.v)}`);
  if (typeof record.threadId !== "string" || record.threadId === "") {
    fail("needs a threadId");
  }
  if (typeof record.subject !== "string") fail("needs a subject");
  if (record.body !== null && typeof record.body !== "string") {
    fail("body must be a string or null");
  }
  if (
    typeof record.indexedAt !== "number" ||
    !Number.isSafeInteger(record.indexedAt) ||
    record.indexedAt < 0
  ) {
    fail("needs a non-negative integer indexedAt");
  }
  return Object.freeze({
    v: INDEX_VERSION,
    threadId: record.threadId,
    subject: record.subject,
    body: record.body,
    indexedAt: record.indexedAt,
  });
}

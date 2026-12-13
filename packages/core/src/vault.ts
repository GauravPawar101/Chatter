/**
 * The encrypted-at-rest vault (SPEC.md §5 "Lock and storage", §6; issues #3
 * and #11).
 *
 * Every private key Gossip holds lives in here: sealed under a key derived
 * from the user's passphrase with Argon2id, so an attacker with the storage
 * blob has the memory-hard problem and nothing else.
 *
 * ## Why the header is clear
 *
 * The Argon2id cost parameters, salt, and AEAD nonce travel *in the header*,
 * in the clear, and the header is bound as the AEAD's associated data. Two
 * consequences, both deliberate:
 *
 * - A vault sealed under `paranoid` still opens after the user switches to
 *   `fast`, because the opener reads the cost from the header instead of
 *   assuming the current setting.
 * - Editing the header invalidates the authentication tag, so nobody can
 *   quietly downgrade a vault's cost parameters — and because the parameters
 *   feed the key derivation, even a *valid* edit derives a different key and
 *   fails to open.
 *
 * ## Error contract
 *
 * - Malformed header, malformed records → {@link ParseError}.
 * - Wrong passphrase, tampered ciphertext → {@link CryptoError}, indistin-
 *   guishable from each other on purpose: the opener must not become an
 *   oracle for which part of a blob an attacker got right.
 *
 * Records are decoded only *after* the AEAD check passes, so the record
 * parser only ever sees bytes this code sealed itself.
 */

import { utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalizeAddress, MAX_ADDRESS_LENGTH } from "./address.js";
import { XCHACHA20_POLY1305 } from "./aead.js";
import {
  Reader,
  concatBytes,
  constantTimeEqual,
  u16be,
  u32be,
} from "./bytes.js";
import { ParseError } from "./errors.js";
import {
  DEFAULT_ARGON2ID_PRESET,
  VAULT_SALT_LENGTH,
  argon2idPreset,
  deriveVaultKeyAsync,
  presetFromId,
  presetToId,
  validateArgon2id,
  type Argon2idParams,
} from "./passphrase.js";
import { systemRandom } from "./random.js";
import { wipedVaultAt } from "./wipe.js";

/** Container magic: `GSKV`. */
export const VAULT_MAGIC = Uint8Array.of(0x47, 0x53, 0x4b, 0x56);

/** Format version written by this build and the only one it will read. */
export const VAULT_VERSION = 1;

/** XChaCha20-Poly1305 nonce length. */
export const VAULT_NONCE_LENGTH = 24;

/**
 * Clear header length: magic(4) + version(1) + presetId(1) + memoryKiB(4) +
 * iterations(4) + parallelism(1) + salt(16) + nonce(24) = 55 bytes.
 */
export const VAULT_HEADER_LENGTH = 55;

/** Largest number of key records one vault may hold. */
export const MAX_VAULT_RECORDS = 4096;

/** Longest record id, in UTF-8 bytes (fingerprints are 40–128 hex chars). */
export const MAX_RECORD_ID_LENGTH = 1024;

/** Longest secret, in bytes (an armored private key is tens of KiB). */
export const MAX_SECRET_LENGTH = 1024 * 1024;

/** What a record is for. */
export type VaultRecordKind = "identity" | "encryption";

/**
 * One private key held in the vault.
 *
 * The retention fields exist because of issue #11: after rotation the old
 * record is **kept** (`retiredAt` set, `burnAt` null) so mail already in
 * flight still decrypts. `burnAt` is only ever set by an explicit user
 * choice to destroy.
 */
export interface VaultRecord {
  /** Stable id — an OpenPGP fingerprint or a public-key hex digest. */
  readonly id: string;
  readonly kind: VaultRecordKind;
  /** Canonical address bound to an identity record, or null. */
  readonly address: string | null;
  /** Creation time, epoch milliseconds. */
  readonly createdAt: number;
  /** When the record was superseded by a rotation, or null while active. */
  readonly retiredAt: number | null;
  /** When the user chose to destroy this record, or null to keep it. */
  readonly burnAt: number | null;
  /**
   * The private key material itself.
   *
   * Empty **if and only if** the record is burned (`burnAt` set): the burn
   * keeps a tombstone so the UI can say "burned at T", while the key
   * material it held is gone. `sealVault` refuses every other combination.
   */
  readonly secret: Uint8Array;
}

/** What {@link openVault} returns. */
export interface OpenedVault {
  readonly records: readonly VaultRecord[];
  /** The cost parameters read from the header, not the current setting. */
  readonly params: Argon2idParams;
}

/** The clear header of a sealed vault. */
export interface VaultHeader {
  readonly version: number;
  readonly params: Argon2idParams;
  readonly salt: Uint8Array;
  readonly nonce: Uint8Array;
}

const KIND_TO_ID: Readonly<Record<VaultRecordKind, number>> = Object.freeze({
  identity: 0,
  encryption: 1,
});

/**
 * Timestamps are stored as 64-bit big-endian milliseconds; `0` encodes
 * `null`. Epoch zero therefore cannot be stored as a real event time — a
 * record retired "at null" would be indistinguishable from one never
 * retired — so it is rejected here rather than sealed into a vault that
 * could not be opened again.
 */
function encodeTimestamp(value: number | null, label: string): Uint8Array {
  if (value === null) return concatBytes(u32be(0), u32be(0));
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new ParseError(
      `${label} must be a positive integer (0 is reserved for "absent"), got ${value}`,
    );
  }
  const high = Math.floor(value / 0x1_0000_0000);
  const low = value - high * 0x1_0000_0000;
  return concatBytes(u32be(high), u32be(low));
}

function decodeTimestamp(reader: Reader, label: string): number | null {
  const high = reader.u32(label);
  const low = reader.u32(label);
  const value = high * 0x1_0000_0000 + low;
  if (!Number.isSafeInteger(value)) {
    throw new ParseError(`${label} is not a representable timestamp`);
  }
  return value === 0 ? null : value;
}

function encodeRecord(record: VaultRecord): Uint8Array {
  if (typeof record.id !== "string" || record.id.length === 0) {
    throw new ParseError("vault record id must be a non-empty string");
  }
  const idBytes = utf8ToBytes(record.id);
  if (idBytes.length > MAX_RECORD_ID_LENGTH) {
    throw new ParseError(
      `vault record id exceeds ${MAX_RECORD_ID_LENGTH} bytes`,
    );
  }

  const kindId = KIND_TO_ID[record.kind];
  if (kindId === undefined) {
    throw new ParseError(`unknown vault record kind ${String(record.kind)}`);
  }

  let addressBytes: Uint8Array;
  if (record.address === null) {
    addressBytes = u16be(0);
  } else {
    // The stored address is the identity binding input, so it must already
    // be canonical: sealing `John@Gmail.com` would pin a spelling rather
    // than a mailbox.
    if (canonicalizeAddress(record.address) !== record.address) {
      throw new ParseError(
        `vault record address is not canonical: ${JSON.stringify(record.address)}`,
      );
    }
    const encoded = utf8ToBytes(record.address);
    if (encoded.length > MAX_ADDRESS_LENGTH) {
      throw new ParseError(`vault record address exceeds ${MAX_ADDRESS_LENGTH} bytes`);
    }
    addressBytes = concatBytes(u16be(encoded.length), encoded);
  }

  if (!(record.secret instanceof Uint8Array)) {
    throw new ParseError("vault record secret must be a Uint8Array");
  }
  const burned = record.burnAt !== null;
  if (record.secret.length === 0 && !burned) {
    throw new ParseError("record secret is empty");
  }
  if (record.secret.length > 0 && burned) {
    // The burn's whole point is that the material cannot come back; a
    // burned record that still carries a secret means the invariant was
    // broken somewhere upstream, so refuse to seal it.
    throw new ParseError("burned record still holds secret material");
  }
  if (record.secret.length > MAX_SECRET_LENGTH) {
    throw new ParseError(`vault record secret exceeds ${MAX_SECRET_LENGTH} bytes`);
  }

  return concatBytes(
    u16be(idBytes.length),
    idBytes,
    Uint8Array.of(kindId),
    addressBytes,
    encodeTimestamp(record.createdAt, "record createdAt"),
    encodeTimestamp(record.retiredAt, "record retiredAt"),
    encodeTimestamp(record.burnAt, "record burnAt"),
    u32be(record.secret.length),
    record.secret,
  );
}

function decodeText(bytes: Uint8Array, label: string): string {
  try {
    // `fatal` so invalid UTF-8 raises instead of quietly corrupting an id.
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (cause) {
    throw new ParseError(`${label} is not valid UTF-8`, { cause });
  }
}

function decodeRecord(reader: Reader): VaultRecord {
  const id = decodeText(reader.take(reader.u16("record id length"), "record id"), "record id");
  const kindId = reader.u8("record kind");
  const kind =
    kindId === 0 ? "identity" : kindId === 1 ? "encryption" : null;
  if (kind === null) {
    throw new ParseError(`unknown vault record kind id ${kindId}`);
  }

  const addressLength = reader.u16("record address length");
  const address =
    addressLength === 0
      ? null
      : decodeText(reader.take(addressLength, "record address"), "record address");

  const createdAt = decodeTimestamp(reader, "record createdAt");
  const retiredAt = decodeTimestamp(reader, "record retiredAt");
  const burnAt = decodeTimestamp(reader, "record burnAt");
  if (createdAt === null) {
    throw new ParseError("record createdAt must be set");
  }

  const secret = reader.take(reader.u32("record secret length"), "record secret");
  if (secret.length === 0 && burnAt === null) {
    throw new ParseError("record secret is empty");
  }
  if (secret.length > 0 && burnAt !== null) {
    throw new ParseError("burned record still holds secret material");
  }

  return {
    id,
    kind,
    address,
    createdAt,
    retiredAt,
    burnAt,
    secret: new Uint8Array(secret),
  };
}

function encodeRecords(records: readonly VaultRecord[]): Uint8Array {
  if (records.length > MAX_VAULT_RECORDS) {
    throw new ParseError(`vault holds at most ${MAX_VAULT_RECORDS} records`);
  }
  const chunks: Uint8Array[] = [u16be(records.length)];
  for (const record of records) chunks.push(encodeRecord(record));
  return concatBytes(...chunks);
}

function decodeRecords(plaintext: Uint8Array): VaultRecord[] {
  const reader = new Reader(plaintext);
  const count = reader.u16("record count");
  if (count > MAX_VAULT_RECORDS) {
    throw new ParseError(`vault claims ${count} records, max ${MAX_VAULT_RECORDS}`);
  }
  const records: VaultRecord[] = [];
  for (let index = 0; index < count; index += 1) {
    records.push(decodeRecord(reader));
  }
  reader.expectEnd("vault records");
  return records;
}

function buildHeader(
  params: Argon2idParams,
  salt: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  return concatBytes(
    VAULT_MAGIC,
    Uint8Array.of(VAULT_VERSION, presetToId(params.preset)),
    u32be(params.memoryKiB),
    u32be(params.iterations),
    Uint8Array.of(params.parallelism),
    salt,
    nonce,
  );
}

/**
 * Read a vault's clear header without opening it.
 *
 * For the UI ("this backup uses Paranoid") and for restore previews. It
 * authenticates nothing: the header is only trustworthy once {@link openVault}
 * has checked it as associated data.
 *
 * @throws {ParseError} If the blob is not a vault of a version this build
 *   reads, or its KDF parameters are outside the permitted range.
 */
export function readVaultHeader(blob: Uint8Array): VaultHeader {
  if (!(blob instanceof Uint8Array)) {
    throw new ParseError("vault blob must be a Uint8Array");
  }
  const reader = new Reader(blob);
  const magic = reader.take(VAULT_MAGIC.length, "vault magic");
  if (!constantTimeEqual(magic, VAULT_MAGIC)) {
    throw new ParseError("not a Gossip vault (bad magic)");
  }
  const version = reader.u8("vault version");
  if (version !== VAULT_VERSION) {
    throw new ParseError(`unsupported vault version ${version}`);
  }

  const preset = presetFromId(reader.u8("vault KDF preset"));
  const params: Argon2idParams = {
    preset,
    memoryKiB: reader.u32("vault KDF memory"),
    iterations: reader.u32("vault KDF iterations"),
    parallelism: reader.u8("vault KDF parallelism"),
  };
  try {
    validateArgon2id(params);
  } catch (cause) {
    // Out-of-range cost parameters mean the header is malformed, not that a
    // cryptographic operation failed — and checking them here is also what
    // bounds the derivation below.
    throw new ParseError("vault header has invalid KDF parameters", { cause });
  }

  const salt = reader.take(VAULT_SALT_LENGTH, "vault salt");
  const nonce = reader.take(VAULT_NONCE_LENGTH, "vault nonce");
  if (reader.remaining < XCHACHA20_POLY1305.tagLength) {
    throw new ParseError("vault ciphertext is truncated");
  }

  return { version, params, salt, nonce };
}

/**
 * Seal records under a passphrase.
 *
 * A fresh salt and nonce are generated on every seal, so re-sealing the same
 * records never reuses a nonce and two vaults of identical content are not
 * visibly identical.
 *
 * @throws {CryptoError} On an empty passphrase or out-of-range cost
 *   parameters.
 * @throws {ParseError} If a record is malformed (non-canonical address,
 *   empty secret, out-of-range timestamp).
 */
export async function sealVault(
  records: readonly VaultRecord[],
  options: {
    readonly passphrase: string;
    /** Cost parameters; defaults to the `balanced` preset. */
    readonly params?: Argon2idParams;
  },
): Promise<Uint8Array> {
  const params = options.params ?? argon2idPreset(DEFAULT_ARGON2ID_PRESET);
  validateArgon2id(params);
  const encoded = encodeRecords(records);

  const salt = systemRandom.bytes(VAULT_SALT_LENGTH);
  const nonce = systemRandom.bytes(VAULT_NONCE_LENGTH);
  const header = buildHeader(params, salt, nonce);

  const key = await deriveVaultKeyAsync(options.passphrase, salt, params);
  try {
    const ciphertext = XCHACHA20_POLY1305.seal(key, nonce, header, encoded);
    return concatBytes(header, ciphertext);
  } finally {
    // The derived key has no further use; drop it rather than leave it on
    // the heap for the garbage collector to find later.
    key.fill(0);
  }
}

/**
 * Open a vault with a passphrase.
 *
 * The cost parameters come from the header, so a vault sealed under one
 * preset opens under any later setting.
 *
 * @throws {ParseError} If the blob is malformed.
 * @throws {CryptoError} If the passphrase is wrong or the blob was tampered
 *   with — deliberately the same error for both.
 */
export async function openVault(
  blob: Uint8Array,
  passphrase: string,
): Promise<OpenedVault> {
  // Checked first so a wiped vault fails with the restore hint instead of
  // "bad magic" — there is deliberately nothing to derive from here.
  const wipedAt = wipedVaultAt(blob);
  if (wipedAt !== null) {
    throw new ParseError(
      `vault has been wiped (at ${wipedAt}); restore from a backup file to continue`,
    );
  }
  const header = readVaultHeader(blob);
  const key = await deriveVaultKeyAsync(passphrase, header.salt, header.params);

  let plaintext: Uint8Array;
  try {
    const headerBytes = blob.subarray(0, VAULT_HEADER_LENGTH);
    plaintext = XCHACHA20_POLY1305.open(
      key,
      header.nonce,
      headerBytes,
      blob.subarray(VAULT_HEADER_LENGTH),
    );
  } finally {
    key.fill(0);
  }

  return { records: decodeRecords(plaintext), params: header.params };
}

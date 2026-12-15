/**
 * Classical key import (SPEC.md §4.3; issue #4, second table row).
 *
 * The import table's second row brings existing X25519 and Ed25519 keys into
 * Gossip for exactly two jobs: the classical half of a hybrid KEM (SPEC.md
 * §2, fed to `kemKeyPairFromComponents`) and the optional Ed25519
 * co-signature (fed to `cosign`). Four formats show up in the wild, and each
 * is parsed the way its own specification defines it:
 *
 * - **raw** — 32 bytes (RFC 7748 scalar or RFC 8032 seed). Thirty-two bytes
 *   do not say which curve, so the algorithm is always explicit, exactly like
 *   the parameter set in `importMlKem`.
 * - **PKCS#8** — RFC 8410 defines both keys with no options, so the DER is
 *   matched against the two fixed header prefixes rather than re-parsed: a
 *   wrong length, a foreign OID, or the attribute-carrying variant from
 *   RFC 8410 §10.3 is rejected instead of being reinterpreted.
 * - **OpenSSH** — `openssh-key-v1` files, armored or binary, unencrypted
 *   only. Every internal agreement is verified (checkints, header against
 *   embedded public key, embedded public key against the stored one and
 *   against the derived one, the comment consumed exactly, sequential
 *   padding to the 8-byte boundary — empty when already aligned, as real
 *   `ssh-keygen` output is), because a file that disagrees with itself is
 *   not a key. The secret key is read in the SSH-agent form PROTOCOL.key
 *   specifies — 64 bytes, seed ‖ public key — not in a shape guessed from
 *   other formats. Encrypted files are refused with the `ssh-keygen -p`
 *   command that converts them.
 * - **age** — an X25519 identity in BIP-173 bech32, as the bare string or a
 *   whole identity file (comment lines ignored, exactly one key per input).
 *
 * What this file guarantees:
 *
 * - **The capability table is checked before the input is read.** OpenSSH
 *   cannot write X25519 keys (`ssh-keygen -t x25519` reports "unknown key
 *   type") and an age identity is X25519 by definition (age spec, "The
 *   X25519 recipient type"), so asking for the other algorithm is
 *   `CryptoError` — an unsupported capability, like naming an unregistered
 *   algorithm in `importMlKem` (SPEC.md §4.2).
 * - **Everything about the input is `ParseError`.** A wrong shape, a bad
 *   checksum, a mismatched OID, a file that contradicts itself: input
 *   problems, typed, with no library exception leaking through.
 * - **Import and generation are the same key.** The public key always comes
 *   from the library's `getPublicKey`, so an imported key behaves exactly as
 *   generation from the same bytes would — the tests run RFC 7748, RFC 8032,
 *   RFC 8410, and the age specification's own identity/recipient pair
 *   through this importer.
 */

import { ed25519, x25519 } from "@noble/curves/ed25519.js";

import { Reader, constantTimeEqual, hexToBytes, utf8ToBytes } from "./bytes.js";
import { base64Decode } from "./base64.js";
import { CryptoError, ParseError } from "./errors.js";

/** Algorithms this import accepts: a hybrid's classical half or a co-signature. */
export type ClassicalAlgorithm = "x25519" | "ed25519";

/** The four formats of the import table's second row (SPEC.md §4). */
export type ClassicalKeyFormat = "raw" | "pkcs8" | "openssh" | "age";

/** An imported classical key pair; both keys are 32 bytes (RFC 7748 / RFC 8032). */
export interface ClassicalKeyPair {
  readonly algorithm: ClassicalAlgorithm;
  /** The 32-byte scalar (X25519) or seed (Ed25519). Always a copy. */
  readonly secretKey: Uint8Array;
  /** Derived by the library from `secretKey`, never taken from the input. */
  readonly publicKey: Uint8Array;
}

/** RFC 7748 scalars and RFC 8032 seeds are both 32 bytes. */
const KEY_LENGTH = 32;

/**
 * Which algorithms each format can physically carry. This is the format's
 * limit, not a policy: OpenSSH cannot write X25519 keys and an age identity
 * is X25519 by definition.
 */
const FORMAT_ALGORITHMS: Readonly<
  Record<ClassicalKeyFormat, readonly ClassicalAlgorithm[]>
> = {
  raw: ["x25519", "ed25519"],
  pkcs8: ["x25519", "ed25519"],
  openssh: ["ed25519"],
  age: ["x25519"],
};

/** What each algorithm's raw (unencoded) secret key looks like. */
const RAW_SHAPES: Readonly<Record<ClassicalAlgorithm, string>> = Object.freeze({
  x25519: "a 32-byte RFC 7748 secret key",
  ed25519: "a 32-byte RFC 8032 seed or a 64-byte seed || public key",
});

/**
 * RFC 8410's two PKCS#8 encodings, byte for byte: `SEQUENCE { INTEGER 0,
 * AlgorithmIdentifier (OID 1.3.101.112 Ed25519 or 1.3.101.110 X25519),
 * OCTET STRING { OCTET STRING (32-byte key) } }`. RFC 8410 defines these
 * keys with no options, so the whole 16-byte header is a constant and any
 * deviation is rejected rather than re-parsed into something else.
 */
const PKCS8_PREFIX: Readonly<Record<ClassicalAlgorithm, Uint8Array>> =
  Object.freeze({
    ed25519: hexToBytes("302e020100300506032b657004220420"),
    x25519: hexToBytes("302e020100300506032b656e04220420"),
  });

/** RFC 8410 SubjectPublicKeyInfo headers for the same two keys (44 bytes total). */
const SPKI_PREFIX: Readonly<Record<ClassicalAlgorithm, Uint8Array>> =
  Object.freeze({
    ed25519: hexToBytes("302a300506032b6570032100"),
    x25519: hexToBytes("302a300506032b656e032100"),
  });

/** RFC 8410's PKCS#8 form is a 16-byte header plus the 32-byte key. */
const PKCS8_LENGTH = 48;

const PEM_BEGIN = utf8ToBytes("-----BEGIN ");
const OPENSSH_MAGIC = utf8ToBytes("openssh-key-v1\u0000");
const SSH_ED25519 = utf8ToBytes("ssh-ed25519");
const NONE = utf8ToBytes("none");

const PKCS8_ARMOR = "PRIVATE KEY";
const PUBLIC_KEY_ARMOR = "PUBLIC KEY";
const ENCRYPTED_ARMOR = "ENCRYPTED PRIVATE KEY";
const OPENSSH_ARMOR = "OPENSSH PRIVATE KEY";

const PUBLIC_KEY_MESSAGE =
  "this is a public key (SPKI); this import takes private keys — " +
  "a contact's public key is imported from their PGP key (SPEC.md §4)";
const ENCRYPTED_PKCS8_MESSAGE =
  "encrypted PKCS#8 keys are not supported; decrypt the key first " +
  "(e.g. openssl pkey -in key.pem -out plain.pem)";

/** BIP-173 bech32 charset and checksum generator values. */
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATORS = [
  0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3,
];

/**
 * Bech32 human-readable part of an age identity. The visible prefix is this
 * HRP plus bech32's `1` separator: `AGE-SECRET-KEY-1…`.
 */
const AGE_SECRET_HRP = "age-secret-key-";

/** BIP-173 caps a bech32 string at 90 characters. */
const BECH32_MAX_LENGTH = 90;

/**
 * Import a classical key pair from one of the import table's four formats
 * (SPEC.md §4.3).
 *
 * @param algorithm - Always explicit: raw bytes cannot say which curve they
 *   belong to, and the formats that can say are cross-checked against it.
 * @param format - Which encoding `input` uses.
 * @param input - The key material. Text formats (PEM armor, age identities)
 *   are ASCII bytes.
 * @returns The key pair; the public key is always derived by the library, so
 *   import and generation from the same bytes agree.
 * @throws {CryptoError} If the algorithm or format is not offered, or the
 *   format cannot carry the algorithm (the capability table).
 * @throws {ParseError} If `input` is not bytes or does not parse as the
 *   named format carrying the named algorithm.
 */
export function importClassicalKeyPair(
  algorithm: ClassicalAlgorithm,
  format: ClassicalKeyFormat,
  input: Uint8Array,
): ClassicalKeyPair {
  if (algorithm !== "x25519" && algorithm !== "ed25519") {
    throw new CryptoError(`unsupported classical algorithm ${String(algorithm)}`);
  }
  const algorithms = FORMAT_ALGORITHMS[format];
  if (algorithms === undefined) {
    throw new CryptoError(`unsupported classical key format ${String(format)}`);
  }
  if (!algorithms.includes(algorithm)) {
    throw new CryptoError(
      `${format} keys carry ${algorithms.join(" or ")} only, not ${algorithm}`,
    );
  }
  if (!(input instanceof Uint8Array)) {
    throw new ParseError(
      `${format} key input must be a Uint8Array, got ${typeof input}`,
    );
  }
  switch (format) {
    case "raw":
      return importRaw(algorithm, input);
    case "pkcs8":
      return importPkcs8(algorithm, input);
    case "openssh":
      return importOpenssh(algorithm, input);
    case "age":
      return importAge(algorithm, input);
    default:
      // Unreachable: the capability table only admits the four formats.
      throw new CryptoError(`unsupported classical key format ${String(format)}`);
  }
}

/** Derive a public key through the library — the one door for both curves. */
function publicKeyFor(
  algorithm: ClassicalAlgorithm,
  secretKey: Uint8Array,
): Uint8Array {
  return algorithm === "x25519"
    ? x25519.getPublicKey(secretKey)
    : ed25519.getPublicKey(secretKey);
}

// ---------------------------------------------------------------------------
// raw
// ---------------------------------------------------------------------------

function importRaw(
  algorithm: ClassicalAlgorithm,
  input: Uint8Array,
): ClassicalKeyPair {
  if (input.length === KEY_LENGTH) {
    const secretKey = input.slice();
    return { algorithm, secretKey, publicKey: publicKeyFor(algorithm, secretKey) };
  }
  // Some libraries export an Ed25519 secret key as the RFC 8032 seed
  // followed by the public key (tweetnacl, libsodium). The embedded public
  // key must match the seed: 64 bytes that disagree with each other are not
  // a key, and accepting them silently would import a key that cannot sign.
  if (algorithm === "ed25519" && input.length === KEY_LENGTH * 2) {
    const secretKey = input.slice(0, KEY_LENGTH);
    const embedded = input.subarray(KEY_LENGTH);
    const publicKey = ed25519.getPublicKey(secretKey);
    if (!constantTimeEqual(embedded, publicKey)) {
      throw new ParseError(
        "64-byte Ed25519 key: the embedded public key does not match the seed",
      );
    }
    return { algorithm, secretKey, publicKey };
  }
  throw new ParseError(
    `${algorithm} raw key must be ${RAW_SHAPES[algorithm]}, got ${input.length} bytes`,
  );
}

// ---------------------------------------------------------------------------
// PKCS#8 / PEM
// ---------------------------------------------------------------------------

function importPkcs8(
  algorithm: ClassicalAlgorithm,
  input: Uint8Array,
): ClassicalKeyPair {
  const der = pkcs8Der(input);

  if (hasPrefix(der, SPKI_PREFIX.ed25519) || hasPrefix(der, SPKI_PREFIX.x25519)) {
    throw new ParseError(PUBLIC_KEY_MESSAGE);
  }
  if (der.length !== PKCS8_LENGTH) {
    throw new ParseError(
      `an RFC 8410 PKCS#8 key is ${PKCS8_LENGTH} bytes, got ${der.length}`,
    );
  }
  if (!hasPrefix(der, PKCS8_PREFIX[algorithm])) {
    const other: ClassicalAlgorithm = algorithm === "ed25519" ? "x25519" : "ed25519";
    if (hasPrefix(der, PKCS8_PREFIX[other])) {
      throw new ParseError(
        `the PKCS#8 key is ${other} but ${algorithm} was requested`,
      );
    }
    throw new ParseError("not an RFC 8410 Ed25519 or X25519 PKCS#8 key");
  }
  const secretKey = der.slice(PKCS8_PREFIX[algorithm].length);
  return { algorithm, secretKey, publicKey: publicKeyFor(algorithm, secretKey) };
}

/** Resolve input to DER bytes, rejecting every PEM label but `PRIVATE KEY`. */
function pkcs8Der(input: Uint8Array): Uint8Array {
  if (looksPem(input)) {
    const block = pemBlock(input);
    switch (block.label) {
      case PKCS8_ARMOR:
        return block.der;
      case PUBLIC_KEY_ARMOR:
        throw new ParseError(PUBLIC_KEY_MESSAGE);
      case ENCRYPTED_ARMOR:
        throw new ParseError(ENCRYPTED_PKCS8_MESSAGE);
      case OPENSSH_ARMOR:
        throw new ParseError('this is an OpenSSH key; import it with format "openssh"');
      default:
        throw new ParseError(`unsupported PEM label ${JSON.stringify(block.label)}`);
    }
  }
  if (input.length !== PKCS8_LENGTH && containsBytes(input, PEM_BEGIN)) {
    throw new ParseError(
      "data before the PEM block: a PEM key must start with -----BEGIN",
    );
  }
  return input;
}

// ---------------------------------------------------------------------------
// OpenSSH (openssh-key-v1, unencrypted only)
// ---------------------------------------------------------------------------

function importOpenssh(
  algorithm: ClassicalAlgorithm,
  input: Uint8Array,
): ClassicalKeyPair {
  const blob = opensshBlob(input);
  if (blob.length < OPENSSH_MAGIC.length) {
    throw new ParseError("not an OpenSSH key file: missing the openssh-key-v1 magic");
  }
  const reader = new Reader(blob);
  if (!asciiEquals(reader.take(OPENSSH_MAGIC.length, "OpenSSH magic"), OPENSSH_MAGIC)) {
    throw new ParseError("not an OpenSSH key file: missing the openssh-key-v1 magic");
  }

  const cipher = takeString(reader, "cipher name");
  if (!asciiEquals(cipher, NONE)) {
    throw new ParseError(
      `encrypted OpenSSH keys are not supported (cipher ${JSON.stringify(
        messageText(cipher),
      )}); convert the key with: ssh-keygen -p -f <file> -N ""`,
    );
  }
  const kdf = takeString(reader, "KDF name");
  if (!asciiEquals(kdf, NONE)) {
    throw new ParseError(
      `encrypted OpenSSH keys are not supported (KDF ${JSON.stringify(
        messageText(kdf),
      )})`,
    );
  }
  if (takeString(reader, "KDF options").length !== 0) {
    throw new ParseError('OpenSSH key file has KDF options but cipher "none"');
  }
  const keyCount = reader.u32("key count");
  if (keyCount !== 1) {
    throw new ParseError(
      `multi-key OpenSSH files are not supported (the file holds ${keyCount} keys)`,
    );
  }

  const headerPublicKey = parseSshPublicKey(
    takeString(reader, "public key"),
    "file header",
  );

  const privateBlob = takeString(reader, "private key");
  reader.expectEnd("OpenSSH key file");

  const privateReader = new Reader(privateBlob);
  const firstCheckint = privateReader.u32("checkint");
  const secondCheckint = privateReader.u32("checkint");
  if (firstCheckint !== secondCheckint) {
    throw new ParseError(
      "OpenSSH checkints do not match: the file is corrupted or was tampered with",
    );
  }
  const innerType = takeString(privateReader, "key type");
  if (!asciiEquals(innerType, SSH_ED25519)) {
    throw new ParseError(
      `unsupported OpenSSH key type ${JSON.stringify(messageText(innerType))} ` +
        "in the private key (this import offers ssh-ed25519 only)",
    );
  }
  const embeddedPublicKey = takeFixed(privateReader, KEY_LENGTH, "public key");
  // The secret key is the SSH-agent form (PROTOCOL.key §3, "the same rules
  // as used for SSH agent"): 64 bytes — the nacl secret key, which is the
  // 32-byte seed followed by the public key that seed derives. Real
  // `ssh-keygen` output is exercised against this in
  // packages/openpgp/test/classical-interop.test.ts.
  const storedKey = takeFixed(privateReader, KEY_LENGTH * 2, "secret key");
  // The comment (`ssh-keygen -C`) follows the private key. It is not key
  // material, but it is part of the section and must be consumed exactly.
  takeString(privateReader, "comment");

  // PROTOCOL.key §3: the section is padded with the bytes 1, 2, 3, … up to
  // a multiple of the cipher block size — 8 for cipher "none". The padding
  // is empty when the section already lands on the boundary, which is what
  // ssh-keygen writes when the comment's length lines up.
  if (privateBlob.length % 8 !== 0) {
    throw new ParseError(
      `OpenSSH private key is ${privateBlob.length} bytes, not on the 8-byte boundary`,
    );
  }
  const padLength = privateReader.remaining;
  if (padLength > 7) {
    throw new ParseError(
      `OpenSSH private key has ${padLength} padding byte(s), expected 0 to 7`,
    );
  }
  for (let i = 0; i < padLength; i++) {
    if (privateReader.u8("padding") !== i + 1) {
      throw new ParseError(
        `invalid OpenSSH padding at offset ${i}: expected byte ${i + 1}`,
      );
    }
  }
  privateReader.expectEnd("OpenSSH private key");

  const secretKey = storedKey.slice(0, KEY_LENGTH);
  const storedPublicKey = storedKey.subarray(KEY_LENGTH);
  if (!constantTimeEqual(headerPublicKey, embeddedPublicKey)) {
    throw new ParseError(
      "the public key in the OpenSSH file header does not match the one stored " +
        "with the private key",
    );
  }
  if (!constantTimeEqual(storedPublicKey, embeddedPublicKey)) {
    throw new ParseError(
      "the public key stored beside the OpenSSH secret key does not match the " +
        "rest of the file",
    );
  }
  const publicKey = ed25519.getPublicKey(secretKey);
  if (!constantTimeEqual(publicKey, embeddedPublicKey)) {
    throw new ParseError(
      "the OpenSSH private key does not match its public key: the file is " +
        "corrupted or was tampered with",
    );
  }
  return { algorithm, secretKey, publicKey };
}

/** Resolve input to the binary `openssh-key-v1` blob, armored or raw. */
function opensshBlob(input: Uint8Array): Uint8Array {
  if (looksPem(input)) {
    const block = pemBlock(input);
    if (block.label !== OPENSSH_ARMOR) {
      if (block.label === PKCS8_ARMOR) {
        throw new ParseError('this is a PKCS#8 key; import it with format "pkcs8"');
      }
      if (block.label === PUBLIC_KEY_ARMOR) {
        throw new ParseError(PUBLIC_KEY_MESSAGE);
      }
      if (block.label === ENCRYPTED_ARMOR) {
        throw new ParseError(ENCRYPTED_PKCS8_MESSAGE);
      }
      throw new ParseError(`unsupported PEM label ${JSON.stringify(block.label)}`);
    }
    return block.der;
  }
  // A binary file wins over any marker bytes that happen to appear inside
  // its key material; only a non-binary input is judged by the marker.
  if (matchesAt(input, 0, OPENSSH_MAGIC)) return input;
  if (containsBytes(input, PEM_BEGIN)) {
    throw new ParseError(
      "data before the PEM block: a PEM key must start with -----BEGIN",
    );
  }
  return input;
}

/** Parse one `ssh-ed25519` public key blob (type string + 32-byte key). */
function parseSshPublicKey(blob: Uint8Array, where: string): Uint8Array {
  const reader = new Reader(blob);
  const type = takeString(reader, "key type");
  if (!asciiEquals(type, SSH_ED25519)) {
    throw new ParseError(
      `unsupported OpenSSH key type ${JSON.stringify(messageText(type))} in the ` +
        `${where} (this import offers ssh-ed25519 only)`,
    );
  }
  const key = takeFixed(reader, KEY_LENGTH, "public key");
  reader.expectEnd(`public key in the ${where}`);
  return key;
}

// ---------------------------------------------------------------------------
// age (BIP-173 bech32)
// ---------------------------------------------------------------------------

function importAge(
  algorithm: ClassicalAlgorithm,
  input: Uint8Array,
): ClassicalKeyPair {
  const text = asciiString(input, "age identity");
  const keys: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    // Identity files carry `# created:` / `# public key:` comment lines.
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    keys.push(trimmed);
  }
  if (keys.length !== 1) {
    throw new ParseError(`expected exactly one age identity, found ${keys.length}`);
  }
  const secretKey = bech32Decode(keys[0]!, AGE_SECRET_HRP);
  if (secretKey.length !== KEY_LENGTH) {
    throw new ParseError(
      `an age identity must decode to ${KEY_LENGTH} bytes, got ${secretKey.length}`,
    );
  }
  return { algorithm, secretKey, publicKey: publicKeyFor(algorithm, secretKey) };
}

/**
 * Decode a bech32 string (BIP-173) to bytes, strictly.
 *
 * Case, charset, separator, checksum, and canonical padding are all checked:
 * a bech32 string that fails any of them is a mistyped or corrupted key, and
 * two strings that decode to the same bytes are a malleability, not a
 * convenience.
 *
 * @throws {ParseError} On any deviation.
 */
function bech32Decode(text: string, expectedHrp: string): Uint8Array {
  if (text.length > BECH32_MAX_LENGTH) {
    throw new ParseError(
      `bech32 string is ${text.length} characters; BIP-173 allows at most ${BECH32_MAX_LENGTH}`,
    );
  }
  const lower = text.toLowerCase();
  if (text !== lower && text !== text.toUpperCase()) {
    throw new ParseError(
      "bech32 strings must be all-lowercase or all-uppercase (BIP-173), not mixed case",
    );
  }
  // The separator is the *last* `1`: the bech32 charset has no `1`, so the
  // data part cannot contain one and the split is unambiguous.
  const separator = lower.lastIndexOf("1");
  if (separator < 1) {
    throw new ParseError("bech32 string has no 1 separator");
  }
  const hrp = lower.slice(0, separator);
  if (hrp !== expectedHrp) {
    throw new ParseError(
      `not an age identity: expected bech32 HRP ${JSON.stringify(expectedHrp)} ` +
        `(a key starting with "AGE-SECRET-KEY-1"), got ${JSON.stringify(hrp)}`,
    );
  }
  const data = lower.slice(separator + 1);
  if (data.length < 7) {
    throw new ParseError(
      `bech32 data is ${data.length} characters; a checksum alone needs 6`,
    );
  }
  const words: number[] = [];
  for (const char of data) {
    const value = BECH32_CHARSET.indexOf(char);
    if (value < 0) {
      throw new ParseError(`invalid bech32 character ${JSON.stringify(char)}`);
    }
    words.push(value);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...words]) !== 1) {
    throw new ParseError("bech32 checksum failed: the key is mistyped or corrupted");
  }
  return convertBits(words.slice(0, words.length - 6));
}

/** BIP-173 checksum: `polymod(hrp-expansion ++ data) == 1` for a valid string. */
function bech32Polymod(values: readonly number[]): number {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) {
      if (((top >>> i) & 1) !== 0) checksum ^= BECH32_GENERATORS[i]!;
    }
  }
  return checksum >>> 0;
}

/** BIP-173 HRP expansion: high bits, a 0 separator, low bits. */
function bech32HrpExpand(hrp: string): number[] {
  const values: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    values.push(hrp.charCodeAt(i) >>> 5);
  }
  values.push(0);
  for (let i = 0; i < hrp.length; i++) {
    values.push(hrp.charCodeAt(i) & 31);
  }
  return values;
}

/**
 * Convert 5-bit bech32 words to bytes, rejecting non-canonical padding.
 *
 * A 32-byte payload occupies 52 words (260 bits), so the last word carries
 * four padding bits; if any of them is set, two different strings decode to
 * the same key. The accumulator is masked to 16 bits each step because a
 * 260-bit shift would overflow a JavaScript number.
 */
function convertBits(words: readonly number[]): Uint8Array {
  let accumulator = 0;
  let bits = 0;
  const out: number[] = [];
  for (const word of words) {
    accumulator = ((accumulator << 5) | word) & 0xffff;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((accumulator >>> bits) & 0xff);
    }
  }
  if (bits > 0 && (accumulator & ((1 << bits) - 1)) !== 0) {
    throw new ParseError("non-canonical bech32 padding bits");
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// Shared byte and PEM helpers
// ---------------------------------------------------------------------------

interface PemBlock {
  readonly label: string;
  readonly der: Uint8Array;
}

/**
 * One strict PEM block: the whole input, whitespace aside, must be
 * `-----BEGIN <label>-----`, a canonical base64 body, `-----END <label>-----`.
 * Base64 itself is delegated to the strict RFC 4648 decoder.
 */
const PEM_BLOCK =
  /^\s*-----BEGIN ([A-Za-z0-9 ]+)-----\r?\n([\s\S]*?)\r?\n-----END ([A-Za-z0-9 ]+)-----\s*$/;

function pemBlock(input: Uint8Array): PemBlock {
  const match = PEM_BLOCK.exec(asciiString(input, "PEM input"));
  if (match === null) {
    throw new ParseError(
      "malformed PEM block: expected -----BEGIN <LABEL>-----, a base64 body, " +
        "and -----END <LABEL>----- with nothing else",
    );
  }
  const beginLabel = match[1];
  const body = match[2];
  const endLabel = match[3];
  if (beginLabel === undefined || body === undefined || endLabel === undefined) {
    // Unreachable given the pattern above; typed rather than assumed.
    throw new ParseError("malformed PEM block");
  }
  if (beginLabel !== endLabel) {
    throw new ParseError(
      `PEM block opens with ${JSON.stringify(beginLabel)} and closes with ` +
        JSON.stringify(endLabel),
    );
  }
  return { label: beginLabel, der: base64Decode(body) };
}

/** Whether the input is PEM armor (leading whitespace allowed). */
function looksPem(input: Uint8Array): boolean {
  let index = 0;
  while (index < input.length && isAsciiSpace(input[index]!)) index++;
  return matchesAt(input, index, PEM_BEGIN);
}

function isAsciiSpace(byte: number): boolean {
  return byte === 0x20 || byte === 0x09 || byte === 0x0d || byte === 0x0a;
}

function matchesAt(
  bytes: Uint8Array,
  offset: number,
  needle: Uint8Array,
): boolean {
  if (offset < 0 || offset + needle.length > bytes.length) return false;
  for (let i = 0; i < needle.length; i++) {
    if (bytes[offset + i] !== needle[i]) return false;
  }
  return true;
}

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    if (matchesAt(haystack, i, needle)) return true;
  }
  return false;
}

function hasPrefix(bytes: Uint8Array, prefix: Uint8Array): boolean {
  return matchesAt(bytes, 0, prefix);
}

function asciiEquals(bytes: Uint8Array, expected: Uint8Array): boolean {
  if (bytes.length !== expected.length) return false;
  for (let i = 0; i < expected.length; i++) {
    if (bytes[i] !== expected[i]) return false;
  }
  return true;
}

/** Decode ASCII bytes to a string; anything outside 7-bit ASCII is input. */
function asciiString(bytes: Uint8Array, what: string): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i]!;
    if (byte > 0x7f) {
      throw new ParseError(`${what} contains a non-ASCII byte at offset ${i}`);
    }
    out += String.fromCharCode(byte);
  }
  return out;
}

/**
 * Decode bytes *for an error message only*: printable ASCII passes through,
 * anything else becomes `?`, and the result is capped. Never throws — an
 * error path must not be able to raise a second error.
 */
function messageText(bytes: Uint8Array): string {
  let out = "";
  const limit = Math.min(bytes.length, 64);
  for (let i = 0; i < limit; i++) {
    const byte = bytes[i]!;
    out += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : "?";
  }
  if (bytes.length > limit) out += "...";
  return out;
}

/** Read a length-prefixed string from a reader (bounds checked by `take`). */
function takeString(reader: Reader, label: string): Uint8Array {
  const length = reader.u32(`${label} length`);
  return reader.take(length, label);
}

/** Read a length-prefixed field that must be exactly `length` bytes. */
function takeFixed(reader: Reader, length: number, label: string): Uint8Array {
  const declared = reader.u32(`${label} length`);
  if (declared !== length) {
    throw new ParseError(`${label} must be ${length} bytes, got ${declared}`);
  }
  return reader.take(length, label);
}

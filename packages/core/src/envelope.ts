/**
 * The Gossip wire format: sign-then-encrypt, key-committed, context-bound.
 *
 * ## Layout
 *
 * ```text
 * envelope := header | recipientKeys | nonce | commitTags | keyWraps | ciphertext | crc24
 * header   := "GSP1" | version | kem | sig | aead | kdf | pad | flags | senderId | count
 * ```
 *
 * `header | recipientKeys | nonce` is called the *base*: it carries no secret,
 * and every derivation below is domain-separated over it. `commitTags` and
 * `keyWraps` are appended after the base so that the wrap AAD can be a plain
 * prefix of the envelope — putting them inside the base would make each wrap
 * authenticate itself, which is circular.
 *
 * ## Order of operations (SPEC.md §2, "always on")
 *
 * 1. **Encapsulate** one hybrid KEM ciphertext per recipient.
 * 2. **Derive per-recipient material** from the shared secret. The first
 *    `keyLength` bytes encrypt a random message key; the last 64 become a
 *    commitment key whose MAC is published as `commitTag`. That tag is the
 *    *key commitment*: an envelope names exactly one key it will open for, and
 *    the wrong key sees a mismatch before it attempts any decryption.
 * 3. **Sign** `base || context || len(m) || pad(m)` with ML-DSA — the
 *    signature covers the plaintext, not the ciphertext, which is what
 *    "sign-then-encrypt" means and why only the recipient can check it.
 * 4. **Encrypt** `len(m) || pad(m) || sig [|| cosig]` under the message key
 *    with `base || commitTags || keyWraps || context` as AEAD input.
 *
 * Every layer binds the one above it, so a header field, a recipient list, a
 * nonce, a commitment, or a wrap that is swapped, dropped, or reordered fails
 * closed rather than decrypting to something plausible.
 *
 * ## Context
 *
 * `context` is caller-supplied (a thread id, a subject hash) and is bound into
 * both the signature and the AEAD. It defaults to empty. It is *always*
 * bound — there is no mode in which it is ignored — which is what
 * "context binding, not configurable" means: the choice of context is the
 * caller's, the act of binding it is not.
 */

import { sha512 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

import { aeadFor } from "./aead.js";
import {
  Reader,
  concatBytes,
  constantTimeEqual,
  crc24Bytes,
  u32be,
} from "./bytes.js";
import { CryptoError, ParseError, VerificationError } from "./errors.js";
import { kemCipherTextLength, kemDecapsulate, kemFor, kemGetPublicKey, kemPublicKeyLength } from "./kem.js";
import { kdfFor } from "./kdf.js";
import { padLength, pad as padMessage, unpad } from "./pad.js";
import { systemRandom, type RandomSource } from "./random.js";
import {
  cosign,
  sigFor,
  signatureLength,
  signMessage,
  verifyCosign,
  verifyMessage,
} from "./sign.js";
import { DEFAULT_SUITE, findSuite, knownIds, type Suite } from "./suites.js";

/** File magic: ASCII `GSP1`. */
export const MAGIC = Uint8Array.of(0x47, 0x53, 0x50, 0x31);

/** Envelope version understood by this build. */
export const VERSION = 1;

/** Flag bit: the message carries an Ed25519 co-signature. */
export const FLAG_COSIGN = 1;

/** Flags this build knows about; anything else is rejected. */
const KNOWN_FLAGS = FLAG_COSIGN;

/** Hard cap on recipients in one envelope. Bounds every per-record allocation. */
export const MAX_RECIPIENTS = 16;

/** Hard cap on plaintext size. */
export const MAX_MESSAGE = 16 * 1024 * 1024;

/** Bytes of a recipient's key identifier. */
export const KEY_ID_LENGTH = 8;

/** Bytes of the sender identifier in the header. */
export const SENDER_ID_LENGTH = 32;

/** Bytes of a published key-commitment tag. */
export const COMMIT_TAG_LENGTH = 32;

/** Bytes of the trailing CRC-24. */
export const CRC_LENGTH = 3;

/** Bytes in the fixed header prefix. */
export const HEADER_LENGTH = 44;

const DOMAIN_SENDER_ID = utf8ToBytes("GossipSenderIdV1");
const DOMAIN_KEY_ID = utf8ToBytes("GossipKeyIdV1");
const DOMAIN_SIGN = utf8ToBytes("GossipSignV1");
const DOMAIN_WRAP = utf8ToBytes("GossipKeyWrapV1");
const DOMAIN_COMMIT = utf8ToBytes("GossipKeyCommitV1");

const EMPTY = new Uint8Array(0);

/** Bytes of key material derived per recipient: key || nonce || commitment key. */
function materialLength(
  keyLength: number,
  nonceLength: number,
): number {
  return keyLength + nonceLength + 64;
}

/**
 * Stable 32-byte sender identifier.
 *
 * SHA-512 is used regardless of suite so a sender's identity does not change
 * when they switch suites. Only the first 32 bytes are kept; the identifier is
 * a lookup handle, not a security parameter.
 */
export function senderIdFor(identityPublicKey: Uint8Array): Uint8Array {
  return sha512(concatBytes(DOMAIN_SENDER_ID, identityPublicKey)).subarray(
    0,
    SENDER_ID_LENGTH,
  );
}

/** Stable 8-byte identifier for a recipient KEM public key. */
export function keyIdFor(kemPublicKey: Uint8Array): Uint8Array {
  return sha512(concatBytes(DOMAIN_KEY_ID, kemPublicKey)).subarray(
    0,
    KEY_ID_LENGTH,
  );
}

function requireKnownId(
  kind: "kem" | "sig" | "aead" | "kdf" | "pad",
  id: number,
): void {
  if (!knownIds(kind).includes(id)) {
    throw new ParseError(`unknown ${kind} component id ${id}`);
  }
}

/** One recipient's record, as views into the envelope. */
export interface ParsedRecipient {
  readonly keyId: Uint8Array;
  readonly cipherText: Uint8Array;
  readonly commitTag: Uint8Array;
  readonly wrap: Uint8Array;
}

/** Structurally valid envelope. All byte fields are views, not copies. */
export interface ParsedEnvelope {
  readonly suite: Suite;
  readonly flags: number;
  readonly senderId: Uint8Array;
  /** The 44-byte header prefix. */
  readonly header: Uint8Array;
  /** `header || recipientKeys || nonce` — the secret-free prefix of every derivation. */
  readonly base: Uint8Array;
  /** `base || commitTags || keyWraps` — the AEAD and signature input prefix. */
  readonly authenticated: Uint8Array;
  readonly nonce: Uint8Array;
  readonly recipients: readonly ParsedRecipient[];
  readonly ciphertext: Uint8Array;
}

/**
 * Parse and fully validate an envelope's outer structure.
 *
 * Every declared length is bounds-checked against the input before a slice is
 * taken, the suite combination must be registered, and trailing bytes are an
 * error. Throws only {@link ParseError} — this is the fuzz target, so any other
 * exception type escaping it is a bug.
 *
 * @throws {ParseError} On any structural violation.
 */
export function parseEnvelope(bytes: Uint8Array): ParsedEnvelope {
  if (!(bytes instanceof Uint8Array)) {
    throw new ParseError("envelope must be a Uint8Array");
  }

  const reader = new Reader(bytes);
  const header = reader.take(HEADER_LENGTH, "header");

  if (
    header[0] !== MAGIC[0] ||
    header[1] !== MAGIC[1] ||
    header[2] !== MAGIC[2] ||
    header[3] !== MAGIC[3]
  ) {
    throw new ParseError("not a Gossip envelope: magic mismatch");
  }
  const version = header[4]!;
  if (version !== VERSION) {
    throw new ParseError(`unsupported envelope version ${version}`);
  }

  const kemId = header[5]!;
  const sigId = header[6]!;
  const aeadId = header[7]!;
  const kdfId = header[8]!;
  const padId = header[9]!;
  requireKnownId("kem", kemId);
  requireKnownId("sig", sigId);
  requireKnownId("aead", aeadId);
  requireKnownId("kdf", kdfId);
  requireKnownId("pad", padId);

  const suite = findSuite({
    kem: kemId,
    sig: sigId,
    aead: aeadId,
    kdf: kdfId,
    pad: padId,
  });
  if (suite === undefined) {
    throw new ParseError(
      `suite combination kem=${kemId} sig=${sigId} aead=${aeadId} kdf=${kdfId} pad=${padId} is not a registered suite`,
    );
  }

  const flags = header[10]!;
  if ((flags & ~KNOWN_FLAGS) !== 0) {
    throw new ParseError(`unknown envelope flags 0x${flags.toString(16)}`);
  }

  const senderId = header.subarray(11, 11 + SENDER_ID_LENGTH);
  const recipientCount = header[HEADER_LENGTH - 1]!;
  if (recipientCount < 1) {
    throw new ParseError("envelope declares zero recipients");
  }
  if (recipientCount > MAX_RECIPIENTS) {
    throw new ParseError(
      `envelope declares ${recipientCount} recipients, the maximum is ${MAX_RECIPIENTS}`,
    );
  }

  const aead = aeadFor(aeadId);
  const recordLength = KEY_ID_LENGTH + kemCipherTextLength(kemId);

  const recipientKeys = reader.take(recipientCount * recordLength, "recipient keys");
  const nonce = reader.take(aead.nonceLength, "nonce");
  const baseLength =
    HEADER_LENGTH + recipientCount * recordLength + aead.nonceLength;

  const commitTags = reader.take(
    recipientCount * COMMIT_TAG_LENGTH,
    "key-commitment tags",
  );
  const wrapLength = aead.keyLength + aead.tagLength;
  const wraps = reader.take(recipientCount * wrapLength, "key wraps");
  const authenticatedLength =
    baseLength + recipientCount * (COMMIT_TAG_LENGTH + wrapLength);

  if (reader.remaining < aead.tagLength + CRC_LENGTH) {
    throw new ParseError(
      `truncated body: ${reader.remaining} byte(s) left, need at least ${aead.tagLength + CRC_LENGTH}`,
    );
  }
  const ciphertext = reader.take(reader.remaining - CRC_LENGTH, "ciphertext");
  const checksum = reader.take(CRC_LENGTH, "checksum");
  reader.expectEnd("envelope");

  const expectedChecksum = crc24Bytes(
    bytes.subarray(0, bytes.length - CRC_LENGTH),
  );
  if (!constantTimeEqual(expectedChecksum, checksum)) {
    throw new ParseError("envelope checksum mismatch");
  }

  const recipients: ParsedRecipient[] = [];
  for (let i = 0; i < recipientCount; i++) {
    const offset = i * recordLength;
    recipients.push({
      keyId: recipientKeys.subarray(offset, offset + KEY_ID_LENGTH),
      cipherText: recipientKeys.subarray(offset + KEY_ID_LENGTH, offset + recordLength),
      commitTag: commitTags.subarray(
        i * COMMIT_TAG_LENGTH,
        (i + 1) * COMMIT_TAG_LENGTH,
      ),
      wrap: wraps.subarray(i * wrapLength, (i + 1) * wrapLength),
    });
  }

  return {
    suite,
    flags,
    senderId,
    header,
    base: bytes.subarray(0, baseLength),
    authenticated: bytes.subarray(0, authenticatedLength),
    nonce,
    recipients,
    ciphertext,
  };
}

/** The decrypted-but-unauthenticated inner payload, parsed strictly. */
export interface ParsedInner {
  /** Exact plaintext length, before padding. */
  readonly messageLength: number;
  /** `messageLength` plus its bucket pad. */
  readonly padded: Uint8Array;
  readonly signature: Uint8Array;
  /** Ed25519 co-signature, or `null` when the flag is not set. */
  readonly cosignature: Uint8Array | null;
}

/**
 * Parse the structure of a decrypted message body.
 *
 * Separated from {@link decrypt} so the fuzzer can attack it directly: it is
 * the part that runs *after* authentication, where a length field is trusted
 * and a mistake would become an out-of-bounds read rather than a failed tag.
 *
 * @throws {ParseError} On any structural violation.
 */
export function parseInner(
  bytes: Uint8Array,
  suite: Suite,
  flags: number,
): ParsedInner {
  const reader = new Reader(bytes);

  const messageLength = reader.u32("message length");
  if (messageLength > MAX_MESSAGE) {
    throw new ParseError(
      `declared message length ${messageLength} exceeds the ${MAX_MESSAGE}-byte maximum`,
    );
  }
  const paddedLength = messageLength + padLength(messageLength, suite.pad);
  const padded = reader.take(paddedLength, "padded message");

  const sigLength = reader.u32("signature length");
  const expectedSigLength = signatureLength(suite.sig);
  if (sigLength !== expectedSigLength) {
    throw new ParseError(
      `signature length ${sigLength} does not match the ${expectedSigLength} bytes required by ${suite.name}`,
    );
  }
  const signature = reader.take(sigLength, "signature");

  let cosignature: Uint8Array | null = null;
  if ((flags & FLAG_COSIGN) !== 0) {
    const cosigLength = reader.u32("co-signature length");
    if (cosigLength !== 64) {
      throw new ParseError(`co-signature length ${cosigLength} is not 64`);
    }
    cosignature = reader.take(cosigLength, "co-signature");
  }

  reader.expectEnd("message body");
  return { messageLength, padded, signature, cosignature };
}

/** Inputs to {@link encrypt}. */
export interface EncryptParams {
  /** The sender's ML-DSA signing secret key (the suite's `sig` component). */
  readonly signingSecretKey: Uint8Array;
  /** Optional Ed25519 co-signing secret key; sets {@link FLAG_COSIGN}. */
  readonly cosignSecretKey?: Uint8Array;
  /** Suite to use; defaults to {@link DEFAULT_SUITE}. */
  readonly suite?: Suite;
  /** Context bound into both the signature and the AEAD; defaults to empty. */
  readonly context?: Uint8Array;
  /**
   * Randomness source. Tests set this to reproduce a known-answer vector;
   * leaving it unset uses the platform CSPRNG and must be the norm in production.
   */
  readonly random?: RandomSource;
}

/**
 * Encrypt `message` to every key in `recipientPublicKeys`.
 *
 * @throws {CryptoError} If an input is the wrong size or a limit is exceeded.
 */
export function encrypt(
  message: Uint8Array,
  recipientPublicKeys: readonly Uint8Array[],
  params: EncryptParams,
): Uint8Array {
  if (!(message instanceof Uint8Array)) {
    throw new CryptoError("message must be a Uint8Array");
  }
  if (message.length > MAX_MESSAGE) {
    throw new CryptoError(
      `message is ${message.length} bytes, the maximum is ${MAX_MESSAGE}`,
    );
  }
  if (recipientPublicKeys.length < 1) {
    throw new CryptoError("at least one recipient public key is required");
  }
  if (recipientPublicKeys.length > MAX_RECIPIENTS) {
    throw new CryptoError(
      `too many recipients: ${recipientPublicKeys.length}, the maximum is ${MAX_RECIPIENTS}`,
    );
  }

  const suite = params.suite ?? DEFAULT_SUITE;
  const kem = kemFor(suite.kem);
  const aead = aeadFor(suite.aead);
  const kdf = kdfFor(suite.kdf);
  const signer = sigFor(suite.sig);
  const random = params.random ?? systemRandom;
  const context = params.context ?? EMPTY;

  const expectedKeyLength = kemPublicKeyLength(suite.kem);
  for (let i = 0; i < recipientPublicKeys.length; i++) {
    const publicKey = recipientPublicKeys[i]!;
    if (publicKey.length !== expectedKeyLength) {
      throw new CryptoError(
        `recipient ${i} public key is ${publicKey.length} bytes, expected ${expectedKeyLength}`,
      );
    }
  }

  const signingPublicKey = signer.getPublicKey(params.signingSecretKey);
  const senderId = senderIdFor(signingPublicKey);
  const flags =
    params.cosignSecretKey === undefined ? 0 : FLAG_COSIGN;
  const recipientCount = recipientPublicKeys.length;
  const ctLength = kemCipherTextLength(suite.kem);
  const recordLength = KEY_ID_LENGTH + ctLength;

  const header = new Uint8Array(HEADER_LENGTH);
  header.set(MAGIC, 0);
  header[4] = VERSION;
  header[5] = suite.kem;
  header[6] = suite.sig;
  header[7] = suite.aead;
  header[8] = suite.kdf;
  header[9] = suite.pad;
  header[10] = flags;
  header.set(senderId, 11);
  header[HEADER_LENGTH - 1] = recipientCount;

  const recipientKeys = new Uint8Array(recipientCount * recordLength);
  const sharedSecrets: Uint8Array[] = [];
  for (let i = 0; i < recipientCount; i++) {
    const encapsulation = kem.encapsulate(recipientPublicKeys[i]!);
    const offset = i * recordLength;
    recipientKeys.set(keyIdFor(recipientPublicKeys[i]!), offset);
    recipientKeys.set(encapsulation.cipherText, offset + KEY_ID_LENGTH);
    sharedSecrets.push(encapsulation.sharedSecret);
  }

  const nonce = random.bytes(aead.nonceLength);
  const baseLength =
    HEADER_LENGTH + recipientCount * recordLength + aead.nonceLength;
  const base = new Uint8Array(baseLength);
  base.set(header, 0);
  base.set(recipientKeys, HEADER_LENGTH);
  base.set(nonce, HEADER_LENGTH + recipientCount * recordLength);

  const messageKey = random.bytes(aead.keyLength);
  const wrapLength = aead.keyLength + aead.tagLength;
  const commitTags = new Uint8Array(recipientCount * COMMIT_TAG_LENGTH);
  const wraps = new Uint8Array(recipientCount * wrapLength);
  const wrapInfo = concatBytes(DOMAIN_WRAP, base);

  for (let i = 0; i < recipientCount; i++) {
    const prk = kdf.extract(sharedSecrets[i]!, header);
    const material = kdf.expand(
      prk,
      wrapInfo,
      materialLength(aead.keyLength, aead.nonceLength),
    );
    const encKey = material.subarray(0, aead.keyLength);
    const wrapNonce = material.subarray(
      aead.keyLength,
      aead.keyLength + aead.nonceLength,
    );
    const commitKey = material.subarray(aead.keyLength + aead.nonceLength);
    const tag = kdf.mac(commitKey, concatBytes(DOMAIN_COMMIT, base));
    commitTags.set(tag.subarray(0, COMMIT_TAG_LENGTH), i * COMMIT_TAG_LENGTH);
    wraps.set(aead.seal(encKey, wrapNonce, base, messageKey), i * wrapLength);
    material.fill(0);
    prk.fill(0);
  }

  const authenticatedLength =
    baseLength + recipientCount * (COMMIT_TAG_LENGTH + wrapLength);
  const authenticated = new Uint8Array(authenticatedLength);
  authenticated.set(base, 0);
  authenticated.set(commitTags, baseLength);
  authenticated.set(wraps, baseLength + commitTags.length);

  const paddedMessage = padMessage(message, suite.pad);
  const signInput = concatBytes(
    DOMAIN_SIGN,
    authenticated,
    context,
    u32be(message.length),
    paddedMessage,
  );
  const signature = signMessage(
    suite.sig,
    signInput,
    params.signingSecretKey,
  );

  const innerParts: Uint8Array[] = [
    u32be(message.length),
    paddedMessage,
    u32be(signature.length),
    signature,
  ];
  if (params.cosignSecretKey !== undefined) {
    const signature2 = cosign(signInput, params.cosignSecretKey);
    innerParts.push(u32be(signature2.length), signature2);
  }
  const inner = concatBytes(...innerParts);

  const bodyAad = concatBytes(authenticated, context);
  const ciphertext = aead.seal(messageKey, nonce, bodyAad, inner);

  messageKey.fill(0);
  inner.fill(0);
  paddedMessage.fill(0);
  for (const secret of sharedSecrets) secret.fill(0);

  const envelope = new Uint8Array(
    authenticatedLength + ciphertext.length + CRC_LENGTH,
  );
  envelope.set(authenticated, 0);
  envelope.set(ciphertext, authenticatedLength);
  const bodyLength = authenticatedLength + ciphertext.length;
  envelope.set(crc24Bytes(envelope.subarray(0, bodyLength)), bodyLength);
  return envelope;
}

/** Inputs to {@link decrypt}. */
export interface DecryptOptions {
  /** The recipient's hybrid KEM secret key. */
  readonly recipientSecretKey: Uint8Array;
  /**
   * The sender's ML-DSA identity public key.
   *
   * Required: the envelope's `senderId` is checked against it before any key
   * material is derived, so a message cannot be opened while attributing it to
   * the wrong contact.
   */
  readonly senderPublicKey: Uint8Array;
  /** The sender's Ed25519 co-signing key; required when {@link FLAG_COSIGN} is set. */
  readonly senderCosignKey?: Uint8Array;
  /** Context bound at encryption time; must match or authentication fails. */
  readonly context?: Uint8Array;
}

/**
 * Decrypt and verify an envelope.
 *
 * Fails closed at every step: sender mismatch, no record for this key,
 * commitment mismatch, wrap authentication, body authentication, signature,
 * co-signature. There is no path that returns plaintext without all of them.
 *
 * @throws {ParseError} If the envelope is structurally malformed.
 * @throws {VerificationError} If the sender, key commitment, or signature does not check out.
 * @throws {CryptoError} If an authentication tag fails to verify.
 */
export function decrypt(
  envelope: Uint8Array,
  params: DecryptOptions,
): Uint8Array {
  const parsed = parseEnvelope(envelope);
  const { suite, flags } = parsed;
  const context = params.context ?? EMPTY;

  const expectedSenderId = senderIdFor(params.senderPublicKey);
  if (!constantTimeEqual(expectedSenderId, parsed.senderId)) {
    throw new VerificationError(
      "envelope sender does not match the supplied sender key",
    );
  }

  const aead = aeadFor(suite.aead);
  const kdf = kdfFor(suite.kdf);

  // Dispatches on the secret-key form: root seed or imported component blob
  // (SPEC.md §4.2) — both derive the byte-identical public key.
  const ourKeyId = keyIdFor(kemGetPublicKey(suite.kem, params.recipientSecretKey));
  const index = parsed.recipients.findIndex((recipient) =>
    constantTimeEqual(recipient.keyId, ourKeyId),
  );
  if (index < 0) {
    throw new VerificationError(
      "envelope has no key wrap addressed to this key",
    );
  }
  const recipient = parsed.recipients[index]!;

  const sharedSecret = kemDecapsulate(
    suite.kem,
    recipient.cipherText,
    params.recipientSecretKey,
  );
  const prk = kdf.extract(sharedSecret, parsed.header);
  const material = kdf.expand(
    prk,
    concatBytes(DOMAIN_WRAP, parsed.base),
    materialLength(aead.keyLength, aead.nonceLength),
  );
  const encKey = material.subarray(0, aead.keyLength);
  const wrapNonce = material.subarray(
    aead.keyLength,
    aead.keyLength + aead.nonceLength,
  );
  const commitKey = material.subarray(aead.keyLength + aead.nonceLength);
  const expectedTag = kdf
    .mac(commitKey, concatBytes(DOMAIN_COMMIT, parsed.base))
    .subarray(0, COMMIT_TAG_LENGTH);

  if (!constantTimeEqual(expectedTag, recipient.commitTag)) {
    material.fill(0);
    prk.fill(0);
    sharedSecret.fill(0);
    throw new VerificationError(
      "key commitment does not match this key: the envelope is not addressed to it",
    );
  }

  const messageKey = aead.open(
    encKey,
    wrapNonce,
    parsed.base,
    recipient.wrap,
  );
  material.fill(0);
  prk.fill(0);
  sharedSecret.fill(0);

  const inner = aead.open(
    messageKey,
    parsed.nonce,
    concatBytes(parsed.authenticated, context),
    parsed.ciphertext,
  );
  messageKey.fill(0);

  const body = parseInner(inner, suite, flags);
  const signInput = concatBytes(
    DOMAIN_SIGN,
    parsed.authenticated,
    context,
    u32be(body.messageLength),
    body.padded,
  );

  if (
    !verifyMessage(suite.sig, body.signature, signInput, params.senderPublicKey)
  ) {
    throw new VerificationError("message signature is invalid");
  }

  if ((flags & FLAG_COSIGN) !== 0) {
    if (body.cosignature === null) {
      throw new ParseError("co-signature flag set but no co-signature present");
    }
    if (params.senderCosignKey === undefined) {
      throw new VerificationError(
        "envelope carries a co-signature but no co-signing key was supplied",
      );
    }
    if (
      !verifyCosign(body.cosignature, signInput, params.senderCosignKey)
    ) {
      throw new VerificationError("co-signature is invalid");
    }
  }

  return unpad(body.padded, body.messageLength, suite.pad);
}

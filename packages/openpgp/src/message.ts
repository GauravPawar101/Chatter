import {
  createCleartextMessage,
  createMessage,
  decrypt as openpgpDecrypt,
  encrypt as openpgpEncrypt,
  readCleartextMessage,
  readMessage,
  sign as openpgpSign,
  verify as openpgpVerify,
  enums,
  type PrivateKey,
  type PublicKey,
  type RawNotation,
  type SignaturePacket,
} from "openpgp";

import { CryptoError, ParseError, VerificationError } from "@gossip/core";

import {
  type MessageProfile,
  type SymmetricAlgorithm,
  profileConfig,
  resolveProfile,
  symmetricId,
} from "./algorithms.js";

/**
 * Signature notation carrying Gossip's context binding into standard OpenPGP.
 *
 * The notation lives in the signature's *hashed* subpackets, so it cannot be
 * stripped or altered without invalidating the signature, yet it is marked
 * non-critical so that gpg and Thunderbird — which ignore unknown notations —
 * still accept the message. Gossip is the party that enforces it.
 */
export const CONTEXT_NOTATION = "gossip.context@openpgp.org";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

const SIGNATURE_PROBLEM =
  /sign|verif|authenticat|issuer|not signed|identity/i;

/**
 * Map an openpgp.js failure to the fail-closed error contract.
 *
 * Exported for `crosscert.ts`, which must classify failures exactly the way
 * message verification does — a signature problem is a `VerificationError`,
 * everything else a `CryptoError`, never a bare `Error`.
 */
export function operationError(operation: string, cause: unknown): Error {
  const detail = cause instanceof Error ? cause.message : String(cause);
  const message = `gossip/openpgp: ${operation} failed: ${detail}`;
  if (SIGNATURE_PROBLEM.test(detail)) {
    return new VerificationError(message, { cause });
  }
  return new CryptoError(message, { cause });
}

function parseError(cause: unknown): ParseError {
  const detail = cause instanceof Error ? cause.message : String(cause);
  return new ParseError(`gossip/openpgp: message could not be parsed: ${detail}`, {
    cause,
  });
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function toArray<T>(value: T | readonly T[]): T[] {
  return Array.isArray(value) ? [...(value as readonly T[])] : [value as T];
}

function contextNotation(context: string): RawNotation {
  return {
    name: CONTEXT_NOTATION,
    value: new TextEncoder().encode(context),
    humanReadable: true,
    critical: false,
  };
}

/**
 * Decode a literal payload as the text the sender typed.
 *
 * OpenPGP canonicalizes text to CRLF on the wire (RFC 4880 §5.1), so a
 * message written with `\n` comes back with `\r\n` in its raw bytes.
 * `DecryptResult.text` undoes that; `DecryptResult.data` does not, because it
 * is the literal packet's own bytes and binary payloads have to stay exact.
 */
function decodeText(data: Uint8Array): string {
  return new TextDecoder().decode(data).replace(/\r\n/g, "\n");
}

/**
 * Read the context notation (`CONTEXT_NOTATION`) from signature packets.
 *
 * Exported for `crosscert.ts`, which uses the same notation name with the
 * cross-certification context as its value, so both readers agree on where
 * the binding lives.
 *
 * @returns the first matching notation's value, or `null`.
 */
export function readContext(packets: readonly SignaturePacket[]): string | null {
  for (const packet of packets) {
    for (const notation of packet.rawNotations ?? []) {
      if (notation.name === CONTEXT_NOTATION) {
        return new TextDecoder().decode(notation.value);
      }
    }
  }
  return null;
}

async function toBytes(value: unknown): Promise<Uint8Array> {
  if (value instanceof Uint8Array) return value;
  if (typeof value === "string") return new TextEncoder().encode(value);
  if (value !== null && typeof value === "object" && Symbol.asyncIterator in value) {
    const chunks: Uint8Array[] = [];
    let length = 0;
    for await (const chunk of value as AsyncIterable<Uint8Array>) {
      chunks.push(chunk);
      length += chunk.length;
    }
    const out = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }
  throw new CryptoError("gossip/openpgp: decrypt produced no readable output");
}

/**
 * Ciphers a recipient's key explicitly advertises, plus the four RFC 4880
 * fallbacks that every implementation must accept.
 *
 * Returns `null` when the preferences cannot be read at all — in that case
 * Gossip does not second-guess the recipient and lets openpgp.js negotiate,
 * because refusing on unreadable metadata would lock users out of their own
 * mail.
 */
async function advertisedCiphers(
  key: PublicKey,
): Promise<ReadonlySet<enums.symmetric> | null> {
  try {
    const primary = await key.getPrimaryUser();
    const list = primary.selfCertification.preferredSymmetricAlgorithms;
    if (!list || list.length === 0) return null;
    const accepted = new Set<enums.symmetric>([
      enums.symmetric.aes256,
      enums.symmetric.aes128,
      enums.symmetric.tripledes,
      enums.symmetric.cast5,
    ]);
    for (const id of list) accepted.add(id);
    return accepted;
  } catch {
    return null;
  }
}

/**
 * Fail closed when the chosen cipher is one a recipient has explicitly said it
 * does not want.
 *
 * openpgp.js writes whatever `preferredSymmetricAlgorithm` says, ignoring the
 * recipient's published list — so a Gossip sender could otherwise emit Twofish
 * to a key that only advertises AES, and that recipient's client would then
 * refuse to open the mail. The pick is the user's; the refusal is Gossip's,
 * and it is reported by name rather than silently downgraded.
 */
async function assertCipherAcceptable(
  algorithm: SymmetricAlgorithm,
  recipients: readonly PublicKey[],
): Promise<void> {
  const wanted = symmetricId(algorithm);
  const refused: string[] = [];
  for (const recipient of recipients) {
    const accepted = await advertisedCiphers(recipient);
    if (accepted !== null && !accepted.has(wanted)) {
      refused.push(
        recipient.getUserIDs().join(", ") || recipient.getFingerprint(),
      );
    }
  }
  if (refused.length > 0) {
    throw new CryptoError(
      `gossip/openpgp: ${algorithm} is not advertised by ${refused.join("; ")} — ` +
        `their client may refuse to read the message. Choose another cipher, or ask ` +
        `them to update their key.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Encrypt / decrypt
// ---------------------------------------------------------------------------

/** Options for {@link encrypt}. */
export interface EncryptOptions {
  /** Plaintext to encrypt. A `string` is encoded as UTF-8 text. */
  readonly plaintext: string | Uint8Array;
  /** One or more recipients' public keys. */
  readonly recipients: PublicKey | readonly PublicKey[];
  /** Optional signing key — signs before encrypting (sign-then-encrypt). */
  readonly signingKey?: PrivateKey;
  /** Per-message algorithm choices. Defaults to {@link DEFAULT_PROFILE}. */
  readonly profile?: MessageProfile;
  /**
   * Context string bound into the signature. A recipient that expects a
   * different context rejects the message even though the signature is valid.
   */
  readonly context?: string;
  /** Fixed date, for deterministic tests. */
  readonly date?: Date;
}

/**
 * Encrypt a message as standard OpenPGP, optionally signed and
 * context-bound.
 *
 * The chosen profile is validated against every recipient's published
 * preferences first (see {@link assertCipherAcceptable}), so a pick that a
 * recipient's client could not open is refused rather than silently sent.
 *
 * @param options - what to send, to whom, and how.
 * @returns the ascii-armored OpenPGP message.
 * @throws CryptoError if the chosen algorithms cannot be honoured, or
 *   encryption fails for any other reason.
 */
export async function encrypt(options: EncryptOptions): Promise<string> {
  const profile = resolveProfile(options.profile);
  const recipients = toArray(options.recipients);
  if (recipients.length === 0) {
    throw new CryptoError("gossip/openpgp: no recipients given");
  }
  await assertCipherAcceptable(profile.symmetric, recipients);

  const message =
    typeof options.plaintext === "string"
      ? await createMessage({ text: options.plaintext })
      : await createMessage({ binary: options.plaintext });

  try {
    return await openpgpEncrypt({
      message,
      encryptionKeys: recipients as PublicKey[],
      ...(options.signingKey !== undefined
        ? { signingKeys: options.signingKey }
        : {}),
      ...(options.context !== undefined
        ? { signatureNotations: [contextNotation(options.context)] }
        : {}),
      ...(options.date !== undefined ? { date: options.date } : {}),
      format: "armored",
      config: profileConfig(profile),
    });
  } catch (cause) {
    throw operationError("encrypt", cause);
  }
}

/** Options for {@link decrypt}. */
export interface DecryptOptions {
  /** Armored OpenPGP message. */
  readonly armored: string;
  /** The recipient's private key (decrypted, i.e. unlocked). */
  readonly privateKey: PrivateKey;
  /** Public keys used to verify signatures. Required to authenticate. */
  readonly verificationKeys?: PublicKey | readonly PublicKey[];
  /** Fail if the message carries no signature at all. */
  readonly expectSigned?: boolean;
  /**
   * Require the signature to carry exactly this context. Implies
   * `verificationKeys`: a context cannot be authenticated without the
   * signer's key, so supplying neither is refused.
   */
  readonly expectedContext?: string;
  /** Fixed date, for deterministic tests. */
  readonly date?: Date;
}

/** What {@link decrypt} found. */
export interface DecryptResult {
  /**
   * The literal packet's bytes, exactly as stored. For a text message these
   * are RFC 4880 canonical CRLF — use {@link text} for what the sender typed.
   */
  readonly data: Uint8Array;
  /**
   * The payload decoded as UTF-8, with canonical CRLF restored to the `\n`
   * the sender wrote. This is the field to compare against a fixture.
   */
  readonly text: string;
  /** Whether the message carried a signature. */
  readonly signed: boolean;
  /** Whether every signature verified against `verificationKeys`. */
  readonly verified: boolean;
  /** Hex key IDs of the signers. */
  readonly signers: readonly string[];
  /** The context bound into the signature, if any. */
  readonly context: string | null;
}

/**
 * Decrypt a standard OpenPGP message, verifying what it claims.
 *
 * Verification is fail-closed: a bad signature is a {@link VerificationError},
 * not a warning, and an `expectedContext` is only ever compared against a
 * signature that actually verified.
 *
 * @param options - the message, the unlocking key, and what to require.
 * @returns the plaintext plus what was proven about it.
 * @throws ParseError if the armor or packets are malformed,
 *   VerificationError if a signature or context check fails,
 *   CryptoError if decryption itself fails.
 */
export async function decrypt(options: DecryptOptions): Promise<DecryptResult> {
  if (options.expectedContext !== undefined && options.verificationKeys === undefined) {
    throw new VerificationError(
      "gossip/openpgp: expectedContext requires verificationKeys — a context " +
        "cannot be authenticated without the signer's public key",
    );
  }

  let message;
  try {
    message = await readMessage({ armoredMessage: options.armored });
  } catch (cause) {
    throw parseError(cause);
  }

  let result;
  try {
    result = await openpgpDecrypt({
      message,
      decryptionKeys: options.privateKey,
      ...(options.verificationKeys !== undefined
        ? { verificationKeys: toArray(options.verificationKeys) as PublicKey[] }
        : {}),
      ...(options.expectSigned === true ? { expectSigned: true } : {}),
      ...(options.date !== undefined ? { date: options.date } : {}),
      format: "binary",
    });
  } catch (cause) {
    throw operationError("decrypt", cause);
  }

  const data = await toBytes(result.data);
  const { signers, context, verified } = await collectSignatures(
    result.signatures,
    options.verificationKeys !== undefined,
  );

  if (options.expectedContext !== undefined) {
    if (!verified || context === null) {
      throw new VerificationError(
        "gossip/openpgp: message context could not be authenticated",
      );
    }
    if (context !== options.expectedContext) {
      throw new VerificationError(
        `gossip/openpgp: context mismatch — expected "${options.expectedContext}", ` +
          `message was bound to "${context}"`,
      );
    }
  }

  return {
    data,
    text: decodeText(data),
    signed: signers.length > 0,
    verified,
    signers,
    context,
  };
}

// ---------------------------------------------------------------------------
// Cleartext sign / verify
// ---------------------------------------------------------------------------

/** Options for {@link sign}. */
export interface SignOptions {
  /** Text to sign. */
  readonly plaintext: string;
  /** The signing key (unlocked). */
  readonly signingKey: PrivateKey;
  /** Context bound into the signature. */
  readonly context?: string;
  /** Fixed date, for deterministic tests. */
  readonly date?: Date;
}

/**
 * Produce an ascii-armored cleartext signature — RFC 4880 §7, the form used
 * for signed-but-not-encrypted mail.
 *
 * @param options - what to sign and with which key.
 * @returns the armored cleartext message.
 */
export async function sign(options: SignOptions): Promise<string> {
  try {
    return await openpgpSign({
      message: await createCleartextMessage({ text: options.plaintext }),
      signingKeys: options.signingKey,
      ...(options.context !== undefined
        ? { signatureNotations: [contextNotation(options.context)] }
        : {}),
      ...(options.date !== undefined ? { date: options.date } : {}),
      format: "armored",
    });
  } catch (cause) {
    throw operationError("sign", cause);
  }
}

/** Options for {@link verify}. */
export interface VerifyOptions {
  /** Armored cleartext message. */
  readonly armored: string;
  /** Public keys expected to have signed it. */
  readonly verificationKeys: PublicKey | readonly PublicKey[];
  /** Require a signature to be present. */
  readonly expectSigned?: boolean;
  /** Require the signature to carry exactly this context. */
  readonly expectedContext?: string;
  /** Fixed date, for deterministic tests. */
  readonly date?: Date;
}

/** What {@link verify} found. */
export interface VerifyResult {
  /** The cleartext body. */
  readonly text: string;
  /** Whether a signature was present. */
  readonly signed: boolean;
  /** Whether every signature verified. */
  readonly verified: boolean;
  /** Hex key IDs of the signers. */
  readonly signers: readonly string[];
  /** The context bound into the signature, if any. */
  readonly context: string | null;
}

/**
 * Verify an ascii-armored cleartext signature.
 *
 * @param options - the message and the keys it must have been signed by.
 * @returns the body plus what was proven about it.
 * @throws ParseError if the armor is malformed, VerificationError if the
 *   signature or context check fails.
 */
export async function verify(options: VerifyOptions): Promise<VerifyResult> {
  const verificationKeys = toArray(options.verificationKeys);
  if (options.expectedContext !== undefined && verificationKeys.length === 0) {
    throw new VerificationError(
      "gossip/openpgp: expectedContext requires verificationKeys",
    );
  }

  let message;
  try {
    message = await readCleartextMessage({
      cleartextMessage: options.armored,
    });
  } catch (cause) {
    throw parseError(cause);
  }

  let result;
  try {
    result = await openpgpVerify({
      message,
      verificationKeys: verificationKeys as PublicKey[],
      ...(options.expectSigned === true ? { expectSigned: true } : {}),
      ...(options.date !== undefined ? { date: options.date } : {}),
      format: "utf8",
    });
  } catch (cause) {
    throw operationError("verify", cause);
  }

  const { signers, context, verified } = await collectSignatures(
    result.signatures,
    true,
  );

  if (options.expectedContext !== undefined) {
    if (!verified || context === null) {
      throw new VerificationError(
        "gossip/openpgp: message context could not be authenticated",
      );
    }
    if (context !== options.expectedContext) {
      throw new VerificationError(
        `gossip/openpgp: context mismatch — expected "${options.expectedContext}", ` +
          `message was bound to "${context}"`,
      );
    }
  }

  return {
    text: result.data,
    signed: signers.length > 0,
    verified,
    signers,
    context,
  };
}

// ---------------------------------------------------------------------------
// Signature collection
// ---------------------------------------------------------------------------

/**
 * openpgp.js's `VerificationResult`, restated structurally.
 *
 * The library exports the class behind it but not the interface, and
 * `decrypt`/`verify` still hand one back — so this mirrors the three members
 * Gossip actually reads, which keeps a future openpgp.js change visible as a
 * type error instead of an `any`.
 */
interface SignatureEntry {
  readonly keyID: { toHex(): string };
  /** Rejects when the signature does not verify. */
  readonly verified: Promise<unknown>;
  readonly signature: Promise<{ readonly packets: readonly SignaturePacket[] }>;
}

/**
 * Resolve every returned signature: verify it (when keys were supplied),
 * collect signer key IDs, and read the bound context.
 *
 * @param results - openpgp's verification results.
 * @param shouldVerify - whether public keys were supplied; without them no
 *   claim of validity is made, only that a signature exists.
 * @throws VerificationError if any signature fails to verify.
 */
async function collectSignatures(
  results: readonly SignatureEntry[],
  shouldVerify: boolean,
): Promise<{
  signers: string[];
  context: string | null;
  verified: boolean;
}> {
  const signers: string[] = [];
  let context: string | null = null;
  let verified = results.length > 0;

  for (const entry of results) {
    if (shouldVerify) {
      try {
        await entry.verified;
      } catch (cause) {
        throw operationError("signature verification", cause);
      }
    } else {
      verified = false;
    }
    signers.push(entry.keyID.toHex());
    try {
      const signature = await entry.signature;
      const found = readContext(signature.packets);
      if (found !== null && context === null) context = found;
    } catch {
      // Notations are informational; a failure to read them must not mask a
      // signature that did verify.
    }
  }

  if (results.length === 0) verified = false;
  return { signers, context, verified };
}

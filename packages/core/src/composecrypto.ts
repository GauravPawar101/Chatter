/**
 * The compose payload and the group seal (SPEC.md §7.6).
 *
 * Two halves of one job — turn what the user typed into the single
 * ciphertext every recipient can open, and turn what comes back into
 * exactly what was typed:
 *
 * - **`encodeComposePayload` / `decodeComposePayload`** carry the
 *   subject and body across the envelope as UTF-8 JSON with a frozen
 *   shape (`{"v":1,"subject":…,"body":…}`). The subject key exists
 *   only when the §7.6 `encryptSubject` setting folded it in; decode
 *   is strict to the point of refusal — wrong version, missing body,
 *   wrong types, or any property this build does not know is
 *   `ParseError`, because a payload we cannot read *exactly* is not a
 *   message (§7.2: never ignore, never clamp).
 *
 * - **`sealCompose`** wraps that payload for every resolved recipient
 *   of a `send` decision in one envelope — the §2.2 `recipientKeys`
 *   list is the multi-recipient mechanism, so "each recipient gets a
 *   working ciphertext" is one message key wrapped N times, not N
 *   messages. The key count must equal the decision's recipient rows:
 *   a row without a wrap would be a recipient who silently cannot
 *   read the mail, and that mismatch is refused by count, loudly.
 *
 * `sealCompose` only ever seals the **gossip** format — an OpenPGP
 * decision is refused with an error naming `@gossip/openpgp`, because
 * silently sealing a format the decision did not choose would be the
 * same substitution §7.6 forbids for algorithms.
 */

import { armor, dearmor } from "./armor.js";
import { ParseError, CryptoError } from "./errors.js";
import { decrypt, encrypt, type DecryptOptions, type EncryptParams } from "./envelope.js";
import { DEFAULT_SUITE, type Suite } from "./suites.js";
import type { ComposeDecision } from "./composepolicy.js";

/** What a compose payload carries (SPEC.md §7.6). */
export interface ComposePayload {
  /** The subject, or null when `encryptSubject` folded it in as absent. */
  readonly subject: string | null;
  /** The message body — always present, always a string. */
  readonly body: string;
}

/** The encoded payload plus the fact the overlay must show (§7.6). */
export interface EncodedComposePayload {
  /** UTF-8 JSON bytes, ready for {@link sealCompose}. */
  readonly bytes: Uint8Array;
  /**
   * Whether the subject is inside the bytes. `false` means the user
   * turned `encryptSubject` off: the subject is *not* in the
   * ciphertext and will travel as plaintext by explicit choice — a
   * fact the compose UI must display, never hide (§7.6).
   */
  readonly subjectInPayload: boolean;
}

const PAYLOAD_VERSION = 1;

/**
 * Encode subject + body into the versioned compose payload.
 *
 * @param payload - the subject (string or null) and body (string).
 * @param encryptSubject - the §7.6 setting; when false the subject
 *   is left out of the bytes entirely rather than written in the
 *   clear inside them.
 * @returns the bytes and whether the subject was folded in.
 * @throws {ParseError} If the payload shape is unusable (§7.2).
 * @throws {CryptoError} If `encryptSubject` is not a boolean — a
 *   security setting that is not a setting must not default either
 *   way.
 */
export function encodeComposePayload(
  payload: ComposePayload,
  encryptSubject: boolean,
): EncodedComposePayload {
  if (payload === null || typeof payload !== "object") {
    throw new ParseError("gossip/core: compose payload must be an object");
  }
  if (typeof payload.body !== "string") {
    throw new ParseError("gossip/core: compose payload body must be a string");
  }
  if (payload.subject !== null && typeof payload.subject !== "string") {
    throw new ParseError("gossip/core: compose payload subject must be a string or null");
  }
  if (typeof encryptSubject !== "boolean") {
    throw new CryptoError(
      `gossip/core: encryptSubject must be a boolean, got ${String(encryptSubject)}`,
    );
  }

  const shaped: Record<string, unknown> = { v: PAYLOAD_VERSION };
  if (encryptSubject) {
    shaped["subject"] = payload.subject ?? "";
  }
  shaped["body"] = payload.body;
  return {
    bytes: new TextEncoder().encode(JSON.stringify(shaped)),
    subjectInPayload: encryptSubject,
  };
}

/**
 * Decode a compose payload, refusing anything this build does not
 * know exactly (SPEC.md §7.6, §7.2).
 *
 * @param bytes - the plaintext recovered from an envelope.
 * @returns the subject (null when it was not folded in) and body.
 * @throws {ParseError} On non-UTF-8, non-JSON, a non-object, a
 *   version other than 1, a missing or non-string body, a wrong-typed
 *   subject, or an unknown property — never a partial read, never a
 *   default.
 */
export function decodeComposePayload(bytes: Uint8Array): ComposePayload {
  if (!(bytes instanceof Uint8Array)) {
    throw new ParseError("gossip/core: compose payload must be a Uint8Array");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ParseError("gossip/core: compose payload is not valid UTF-8");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ParseError("gossip/core: compose payload is not readable JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ParseError("gossip/core: compose payload must be a JSON object");
  }
  const record = parsed as Record<string, unknown>;
  if (record["v"] !== PAYLOAD_VERSION) {
    throw new ParseError(
      `gossip/core: unsupported compose payload version ${JSON.stringify(record["v"])}`,
    );
  }
  if (typeof record["body"] !== "string") {
    throw new ParseError("gossip/core: compose payload body must be a string");
  }
  const subject = record["subject"];
  if (subject !== undefined && typeof subject !== "string") {
    throw new ParseError("gossip/core: compose payload subject must be a string");
  }
  // Strict on purpose: an unknown property is either a version this
  // build should not have accepted or something nobody should read
  // past — either way, refuse (§7.2).
  const known = subject === undefined ? ["v", "body"] : ["v", "subject", "body"];
  for (const key of Object.keys(record)) {
    if (!known.includes(key)) {
      throw new ParseError(
        `gossip/core: unknown compose payload property ${JSON.stringify(key)}`,
      );
    }
  }
  return { subject: subject ?? null, body: record["body"] };
}

/** Inputs to {@link sealCompose}. */
export interface SealComposeInput {
  /** The decision — must be `action: "send"` with `format: "gossip"`. */
  readonly decision: ComposeDecision;
  /** The encoded payload bytes (from {@link encodeComposePayload}). */
  readonly payload: Uint8Array;
  /**
   * One hybrid KEM public key per resolved recipient row, in row
   * order — self's included (§7.6: the self-copy is a recipient).
   */
  readonly kemPublicKeys: readonly Uint8Array[];
  /** The sender's ML-DSA signing secret key — sign-then-encrypt, always (§2). */
  readonly signingSecretKey: Uint8Array;
  /** Suite to seal with; defaults to the §2.1 default suite. */
  readonly suite?: Suite;
}

/**
 * Seal a composed message for every resolved recipient in one
 * envelope (SPEC.md §7.6, §2.2).
 *
 * @param input - the send decision, payload, one KEM public key per
 *   recipient row, and the sender's signing key.
 * @returns the armored Gossip ciphertext.
 * @throws {ParseError} If the input shape, decision, or payload is
 *   unusable.
 * @throws {CryptoError} If the decision is not a gossip-format send
 *   (naming `@gossip/openpgp` for the other path), if the key count
 *   does not equal the recipient rows, or if envelope construction
 *   refuses (§2 — never a silent substitution).
 */
export function sealCompose(input: SealComposeInput): string {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: sealCompose needs an options object");
  }
  const { decision, payload, kemPublicKeys, signingSecretKey, suite } = input;
  if (!(payload instanceof Uint8Array)) {
    throw new ParseError("gossip/core: sealCompose needs payload bytes");
  }
  if (!Array.isArray(kemPublicKeys)) {
    throw new ParseError("gossip/core: kemPublicKeys must be an array");
  }
  if (!(signingSecretKey instanceof Uint8Array)) {
    throw new ParseError("gossip/core: sealCompose needs a signing secret key");
  }
  if (decision === null || typeof decision !== "object") {
    throw new ParseError("gossip/core: sealCompose needs a compose decision");
  }
  if (decision.action !== "send") {
    throw new ParseError(
      `gossip/core: sealCompose needs a send decision, got ${decision.action}` +
        (decision.action === "refuse" ? ` (${decision.reason})` : ""),
    );
  }
  if (decision.format !== "gossip") {
    // The decision chose OpenPGP: sealing gossip here would be the
    // substitution §7.6 forbids. Name the other path instead.
    throw new CryptoError(
      "gossip/core: this decision chose the OpenPGP format — seal it with " +
        "@gossip/openpgp, not the Gossip envelope",
    );
  }
  // Every resolved row must get a wrap: a row without one is a
  // recipient who silently cannot read the message (§7.6).
  if (kemPublicKeys.length !== decision.recipients.length) {
    throw new CryptoError(
      `gossip/core: ${decision.recipients.length} recipient rows but ` +
        `${kemPublicKeys.length} KEM public keys — every recipient (self " +
        "included) needs exactly one wrap`,
    );
  }

  const envelope = encrypt(payload, kemPublicKeys, {
    signingSecretKey,
    ...(suite !== undefined ? { suite } : {}),
  } satisfies EncryptParams);
  return armor(envelope, (suite ?? DEFAULT_SUITE).name);
}

/**
 * Open a sealed compose payload — the read side of
 * {@link sealCompose}, kept here so encode/seal/decrypt/decode is one
 * audited path (the extension's renderer uses the same primitives).
 *
 * @param armored - the armored ciphertext.
 * @param options - the recipient's KEM secret key and the sender's
 *   identity key (§2.2: sender checked before any key material).
 * @returns the decoded payload.
 * @throws {VerificationError} If the sender does not match the pin.
 * @throws {CryptoError} If the envelope cannot be opened.
 * @throws {ParseError} If the payload inside is not exactly shaped.
 */
export function openCompose(
  armored: string,
  options: DecryptOptions,
): ComposePayload {
  return decodeComposePayload(decrypt(dearmor(armored), options));
}

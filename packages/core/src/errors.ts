/**
 * Error hierarchy for `@gossip/core`.
 *
 * Fail-closed is a contract, not a convention: the parser may throw only
 * {@link ParseError}, so a fuzzer that sees any other exception escaping
 * `parseEnvelope` knows it found a bug. Crypto and verification failures are
 * reported as {@link CryptoError} / {@link VerificationError} so callers can
 * tell "this input is malformed" apart from "this input is hostile".
 *
 * Two documented exceptions widen *which* typed error, never *that* it is
 * typed: `parseInvite` (SPEC.md §7.1) verifies a self-signature as part of
 * parsing, so a well-formed-but-tampered invite is `VerificationError`, and
 * any parser that resolves a wire algorithm ID refuses an unregistered one
 * with `CryptoError`. Both remain in this hierarchy — no parser ever throws
 * a bare `Error`.
 */

/** Base class for every deliberate error raised by this package. */
export class GossipError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** Input was malformed. Thrown by the parser, armor, and base64 decoders. */
export class ParseError extends GossipError {}

/** A cryptographic operation failed and must fail closed. */
export class CryptoError extends GossipError {}

/** A signature or key-commitment check did not pass. */
export class VerificationError extends GossipError {}

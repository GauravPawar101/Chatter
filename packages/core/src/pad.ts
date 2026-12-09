/**
 * Length-hiding padding (SPEC.md §2).
 *
 * A bucketed pad rounds a message up to the next multiple of the bucket size,
 * so an observer of the ciphertext sees "somewhere in a 4 KB block" instead of
 * an exact byte count. The pad itself is all zeros and is recoverable from the
 * authenticated message length, so no padding oracle exists: the AEAD tag
 * covers the whole buffer, and a wrong length fails before {@link unpad} runs.
 */

import { CryptoError, ParseError } from "./errors.js";
import { PAD as PAD_COMPONENT } from "./suites.js";

/** Bucket size in bytes for a registered padding component ID; 0 means none. */
export function padBucket(id: number): number {
  switch (id) {
    case PAD_COMPONENT.NONE:
      return 0;
    case PAD_COMPONENT.KB1:
      return 1024;
    case PAD_COMPONENT.KB4:
      return 4096;
    case PAD_COMPONENT.KB16:
      return 16384;
    case PAD_COMPONENT.KB64:
      return 65536;
    default:
      throw new CryptoError(`unsupported padding component id ${id}`);
  }
}

/**
 * Number of padding bytes needed for a message of `messageLength` bytes.
 *
 * Always between 1 and the bucket size inclusive (PKCS#7 shape): an
 * already-aligned message gains a full bucket rather than zero bytes, so the
 * pad is never distinguishable from "no pad" by length alone.
 */
export function padLength(messageLength: number, padId: number): number {
  if (!Number.isSafeInteger(messageLength) || messageLength < 0) {
    throw new CryptoError(`invalid message length ${messageLength}`);
  }
  const bucket = padBucket(padId);
  if (bucket === 0) return 0;
  return bucket - (messageLength % bucket);
}

/** Return `message` padded to the next bucket boundary. */
export function pad(message: Uint8Array, padId: number): Uint8Array {
  const padLengthBytes = padLength(message.length, padId);
  const out = new Uint8Array(message.length + padLengthBytes);
  out.set(message, 0);
  return out;
}

/**
 * Recover the original message from a padded buffer.
 *
 * @throws {ParseError} If the buffer's length is not exactly what `messageLength`
 *   and `padId` imply, which is the case whenever either field was tampered with.
 */
export function unpad(
  padded: Uint8Array,
  messageLength: number,
  padId: number,
): Uint8Array {
  const expected = messageLength + padLength(messageLength, padId);
  if (expected !== padded.length) {
    throw new ParseError(
      `padding length mismatch: ${padded.length} byte(s) present, ${expected} expected for a ${messageLength}-byte message`,
    );
  }
  return padded.subarray(0, messageLength);
}

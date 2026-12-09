/**
 * Randomness source abstraction.
 *
 * The default is the platform CSPRNG. The interface exists so that tests can
 * drive {@link encrypt} with fixed bytes and reproduce a known-answer vector;
 * production code must never substitute a weaker source.
 */

import { randomBytes } from "@noble/hashes/utils.js";

/** Provider of cryptographically secure random bytes. */
export interface RandomSource {
  /** Return `length` fresh, unpredictable bytes. */
  bytes(length: number): Uint8Array;
}

/** The platform CSPRNG (`globalThis.crypto.getRandomValues`). */
export const systemRandom: RandomSource = {
  bytes(length: number): Uint8Array {
    return randomBytes(length);
  },
};

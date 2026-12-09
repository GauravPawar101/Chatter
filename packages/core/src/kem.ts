/**
 * Hybrid post-quantum KEM (SPEC.md §2).
 *
 * Both registered suites compose ML-KEM with X25519 through noble's
 * `createKitchenSink` combiner, which folds `ss0 || ss1 || ct || pk || label`
 * into a single 32-byte shared secret via HKDF. The classical half is what
 * keeps the construction secure if ML-KEM turns out to be broken, and the
 * ML-KEM half is what keeps it secure against a quantum adversary — that is
 * the whole reason the library's relative youth (SPEC §9.2) is acceptable.
 *
 * ML-KEM-512 is not registered anywhere in this file, so no suite can name it.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { _ecdhKem, createKitchenSink } from "@noble/post-quantum/hybrid.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import type { KEM } from "@noble/post-quantum/utils.js";

import { CryptoError } from "./errors.js";
import { KEM as KEM_COMPONENT } from "./suites.js";

/**
 * Domain-separation label mixed into the hybrid combiner.
 *
 * Changing this invalidates every existing ciphertext, so it is fixed for the
 * life of the `gossip-v1` wire format.
 */
export const HYBRID_LABEL = "gossip-hybrid-v1";

/** ML-KEM-768 + X25519 (default). Public key 1216 B, ciphertext 1120 B. */
export const HYBRID_MLKEM768_X25519 = createKitchenSink(
  HYBRID_LABEL,
  ml_kem768,
  _ecdhKem(x25519),
  shake256,
  sha512,
);

/** ML-KEM-1024 + X25519 (paranoid). Public key 1600 B, ciphertext 1600 B. */
export const HYBRID_MLKEM1024_X25519 = createKitchenSink(
  HYBRID_LABEL,
  ml_kem1024,
  _ecdhKem(x25519),
  shake256,
  sha512,
);

/** Resolve a registered KEM component ID to its implementation. */
export function kemFor(id: number): KEM {
  switch (id) {
    case KEM_COMPONENT.MLKEM768_X25519:
      return HYBRID_MLKEM768_X25519;
    case KEM_COMPONENT.MLKEM1024_X25519:
      return HYBRID_MLKEM1024_X25519;
    default:
      throw new CryptoError(`unsupported KEM component id ${id}`);
  }
}

/** Exact ciphertext length for a registered KEM component ID. */
export function kemCipherTextLength(id: number): number {
  const length = kemFor(id).lengths.cipherText;
  if (length === undefined) {
    throw new CryptoError(`KEM component id ${id} has no fixed ciphertext length`);
  }
  return length;
}

/** Generate a fresh key pair for a registered KEM component ID. */
export function generateKemKeyPair(id: number): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  const pair = kemFor(id).keygen();
  return { publicKey: pair.publicKey, secretKey: pair.secretKey };
}

/** Exact public key length for a registered KEM component ID. */
export function kemPublicKeyLength(id: number): number {
  const length = kemFor(id).lengths.publicKey;
  if (length === undefined) {
    throw new CryptoError(`KEM component id ${id} has no fixed public key length`);
  }
  return length;
}

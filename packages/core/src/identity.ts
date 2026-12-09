/**
 * Identity-key signatures (SPEC.md §2, §4).
 *
 * The identity key is a different key from the per-message signing key: it
 * signs *bundles* (your published key set, your rotations, your cross-signature
 * over an imported PGP key) rather than individual messages, so it can afford
 * to be conservative. SLH-DSA is offered here and nowhere else — its 7.8 KB
 * signatures are fine for a once-per-rotation bundle and unacceptable inside
 * every email.
 *
 * Context strings are fixed, exactly as in {@link SIGN_CONTEXT}.
 */

import { utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_shake_128s,
} from "@noble/post-quantum/slh-dsa.js";
import type { Signer } from "@noble/post-quantum/utils.js";

import { CryptoError } from "./errors.js";

/** Algorithms available for the long-lived identity key. */
export type IdentityAlgorithm =
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "slh-dsa-sha2-128s"
  | "slh-dsa-shake-128s";

/** Fixed context for identity-bundle signatures. Never configurable. */
export const IDENTITY_CONTEXT = utf8ToBytes("gossip-identity/v1");

const IDENTITY_SIGNERS: Readonly<Record<IdentityAlgorithm, Signer>> =
  Object.freeze({
    "ml-dsa-65": ml_dsa65,
    "ml-dsa-87": ml_dsa87,
    "slh-dsa-sha2-128s": slh_dsa_sha2_128s,
    "slh-dsa-shake-128s": slh_dsa_shake_128s,
  });

/** All algorithms offered for the identity key, in preference order. */
export const IDENTITY_ALGORITHMS: readonly IdentityAlgorithm[] = Object.freeze([
  "ml-dsa-65",
  "ml-dsa-87",
  "slh-dsa-shake-128s",
  "slh-dsa-sha2-128s",
]);

/** Resolve an identity algorithm name to its signer. */
export function identitySigner(algorithm: IdentityAlgorithm): Signer {
  const signer = IDENTITY_SIGNERS[algorithm];
  if (signer === undefined) {
    throw new CryptoError(`unknown identity algorithm ${String(algorithm)}`);
  }
  return signer;
}

/** A generated identity key pair. */
export interface IdentityKeyPair {
  readonly algorithm: IdentityAlgorithm;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/**
 * Generate an identity key pair.
 *
 * @param seed - Optional 32-byte seed for deterministic generation (tests, KATs).
 */
export function generateIdentity(
  algorithm: IdentityAlgorithm,
  seed?: Uint8Array,
): IdentityKeyPair {
  const signer = identitySigner(algorithm);
  const pair = seed === undefined ? signer.keygen() : signer.keygen(seed);
  return {
    algorithm,
    secretKey: pair.secretKey,
    publicKey: pair.publicKey,
  };
}

/** Sign an identity bundle under the fixed identity context. */
export function signIdentity(
  algorithm: IdentityAlgorithm,
  message: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  return identitySigner(algorithm).sign(message, secretKey, {
    context: IDENTITY_CONTEXT,
  });
}

/** Verify an identity-bundle signature; `false` on any malformation. */
export function verifyIdentity(
  algorithm: IdentityAlgorithm,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    return identitySigner(algorithm).verify(signature, message, publicKey, {
      context: IDENTITY_CONTEXT,
    });
  } catch {
    return false;
  }
}

/** Derive the public key for an identity secret key. */
export function identityPublicKey(
  algorithm: IdentityAlgorithm,
  secretKey: Uint8Array,
): Uint8Array {
  return identitySigner(algorithm).getPublicKey(secretKey);
}

/**
 * Message signatures (SPEC.md §2).
 *
 * ML-DSA-65 signs by default, ML-DSA-87 for the paranoid suite. An optional
 * Ed25519 co-signature rides alongside so a contact who already knows your
 * classical key gets a second, independent check — it is never a substitute
 * for the ML-DSA signature, only an extra one.
 *
 * The ML-DSA context string is fixed at [`SIGN_CONTEXT`] and is applied on
 * every sign and verify. It is not user-configurable: a context the sender
 * chose is a context an attacker can also choose, which would defeat the
 * domain separation entirely.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { Signer } from "@noble/post-quantum/utils.js";

import { CryptoError, VerificationError } from "./errors.js";
import { SIG as SIG_COMPONENT } from "./suites.js";

/** Fixed ML-DSA context. Always applied; never configurable. */
export const SIGN_CONTEXT = utf8ToBytes("gossip/v1");

/** Resolve a registered signature component ID to its implementation. */
export function sigFor(id: number): Signer {
  switch (id) {
    case SIG_COMPONENT.MLDSA65:
      return ml_dsa65;
    case SIG_COMPONENT.MLDSA87:
      return ml_dsa87;
    default:
      throw new CryptoError(`unsupported signature component id ${id}`);
  }
}

/** Exact signature length for a registered signature component ID. */
export function signatureLength(id: number): number {
  const length = sigFor(id).lengths.signature;
  if (length === undefined) {
    throw new CryptoError(`signature component id ${id} has no fixed length`);
  }
  return length;
}

/** Generate a fresh ML-DSA key pair for a registered signature component ID. */
export function generateSigningKeyPair(id: number): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  const pair = sigFor(id).keygen();
  return { publicKey: pair.publicKey, secretKey: pair.secretKey };
}

/** Sign `message` with ML-DSA under the fixed context. */
export function signMessage(
  id: number,
  message: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  return sigFor(id).sign(message, secretKey, { context: SIGN_CONTEXT });
}

/**
 * Verify an ML-DSA signature under the fixed context.
 *
 * Returns `false` rather than throwing for a malformed signature: verification
 * is a question with a negative answer, not an exception path.
 */
export function verifyMessage(
  id: number,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    return sigFor(id).verify(signature, message, publicKey, {
      context: SIGN_CONTEXT,
    });
  } catch {
    return false;
  }
}

/** Sign with the optional Ed25519 co-signature key. */
export function cosign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ed25519.sign(message, secretKey);
}

/** Verify the optional Ed25519 co-signature; `false` on any malformation. */
export function verifyCosign(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (signature.length !== 64) return false;
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** Derive an Ed25519 public key from a co-signing secret key. */
export function cosignPublicKey(secretKey: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(secretKey);
}

/** Generate a fresh Ed25519 co-signing key pair. */
export function generateCosignKeyPair(): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
} {
  const pair = ed25519.keygen();
  return { secretKey: pair.secretKey, publicKey: pair.publicKey };
}

/** Throw {@link VerificationError} unless `condition` holds. */
export function requireVerified(
  condition: boolean,
  message: string,
): asserts condition {
  if (!condition) throw new VerificationError(message);
}

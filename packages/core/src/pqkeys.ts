/**
 * Raw post-quantum key import (SPEC.md §4.2; issue #4, first table row).
 *
 * FIPS 203/204 key material arrives in two shapes: a *seed* — the KeyGen
 * input, 64 bytes `d || z` for ML-KEM and 32 bytes for ML-DSA — and a full
 * *secret key* (2400/3168 and 4032/4896 bytes). Both are accepted, and the
 * length is what tells them apart. The parameter set is always explicit:
 * a 64-byte ML-KEM seed does not say whether it belongs to ML-KEM-768 or
 * ML-KEM-1024, so guessing would be a coin flip on the security level.
 *
 * What this file guarantees:
 *
 * - **The registries are the allowlist.** ML-KEM-512 and ML-DSA-44 exist in
 *   noble and are *not* offered (SPEC.md §2), so they are absent from the
 *   maps below and fail with `CryptoError`, exactly like an unregistered
 *   component id in `kemFor` (AGENTS.md §7: not in a registry ⇒ not
 *   available).
 * - **An imported key is the key generation would have produced.** A seed
 *   goes through the library's KeyGen; a full secret key derives its public
 *   key through the library (FIPS 203 embeds `ek` in `dk`; FIPS 204's `dk`
 *   carries `rho`). The tests run *NIST's* bytes through *this* function and
 *   compare against the ACVP answer file, so a wrapper that keygen'd
 *   something else or truncated a key cannot pass.
 * - **Wrong shapes fail with `ParseError` naming the shapes that would have
 *   worked.** Bytes of a *valid* length import successfully even if they are
 *   random: every byte string of that length is a possible FIPS key, and
 *   rejecting "unlikely-looking" keys would mean inventing a validity check
 *   the standards do not define.
 */

import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import type { MLKEM } from "@noble/post-quantum/ml-kem.js";

import { CryptoError, ParseError } from "./errors.js";
import { identitySigner, type IdentityKeyPair } from "./identity.js";

/** ML-KEM parameter sets Gossip offers (SPEC.md §2). */
export type MlKemParameterSet = "ml-kem-768" | "ml-kem-1024";

/** ML-DSA algorithms Gossip offers for the identity key (SPEC.md §2). */
export type MlDsaAlgorithm = "ml-dsa-65" | "ml-dsa-87";

/**
 * The offered ML-KEM parameter sets. ML-KEM-512 is deliberately absent —
 * it has no suite id (SPEC.md §2.1), so no import may name it either.
 */
const ML_KEM_PARAMETER_SETS: Readonly<Record<MlKemParameterSet, MLKEM>> =
  Object.freeze({
    "ml-kem-768": ml_kem768,
    "ml-kem-1024": ml_kem1024,
  });

/**
 * The offered ML-DSA identity algorithms, restricted to what this function
 * imports. `identitySigner` also serves SLH-DSA, which is a generated-only
 * identity algorithm here: its seed shape is not part of this import's
 * contract, so naming it fails before any length is considered.
 */
const ML_DSA_ALGORITHMS: readonly MlDsaAlgorithm[] = Object.freeze([
  "ml-dsa-65",
  "ml-dsa-87",
]);

/** A raw ML-KEM key pair in FIPS 203 form (SPEC.md §4.2). */
export interface MlKemKeyPair {
  readonly parameterSet: MlKemParameterSet;
  /** Encapsulation key `ek` — 1184 bytes (768) or 1568 bytes (1024). */
  readonly publicKey: Uint8Array;
  /** Decapsulation key `dk` — 2400 bytes (768) or 3168 bytes (1024). */
  readonly secretKey: Uint8Array;
}

function requireBytes(bytes: Uint8Array, what: string): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new ParseError(`${what} must be a Uint8Array, got ${typeof bytes}`);
  }
}

function requireLength(
  length: number | undefined,
  what: string,
): number {
  if (length === undefined) {
    throw new CryptoError(`${what} has no fixed length`);
  }
  return length;
}

/**
 * Import a raw ML-KEM key pair (SPEC.md §4.2).
 *
 * @param parameterSet - Always explicit; see the note on seed ambiguity.
 * @param bytes - FIPS 203 KeyGen seed (`d || z`, 64 bytes) or a full
 *   decapsulation key `dk`.
 * @returns The key pair, with the public key derived exactly as FIPS 203
 *   defines — from the embedded `ek` — not recomputed from anything else.
 * @throws {CryptoError} If the parameter set is not offered.
 * @throws {ParseError} If `bytes` is not a Uint8Array or has neither
 *   accepted length for that parameter set.
 */
export function importMlKem(
  parameterSet: MlKemParameterSet,
  bytes: Uint8Array,
): MlKemKeyPair {
  const kem = ML_KEM_PARAMETER_SETS[parameterSet];
  if (kem === undefined) {
    throw new CryptoError(
      `unsupported ML-KEM parameter set ${String(parameterSet)}`,
    );
  }
  requireBytes(bytes, "ML-KEM key");

  const seedLength = requireLength(kem.lengths.seed, "ML-KEM seed");
  const secretLength = requireLength(
    kem.lengths.secretKey,
    "ML-KEM secret key",
  );

  if (bytes.length === seedLength) {
    const pair = kem.keygen(bytes);
    return {
      parameterSet,
      publicKey: pair.publicKey,
      secretKey: pair.secretKey,
    };
  }
  if (bytes.length === secretLength) {
    return {
      parameterSet,
      publicKey: kem.getPublicKey(bytes),
      // Detach: later mutation of the caller's array must not change the
      // imported key (the same rule noble applies to exported keygen output).
      secretKey: bytes.slice(),
    };
  }
  throw new ParseError(
    `ML-KEM ${parameterSet} key must be a ${seedLength}-byte KeyGen seed ` +
      `or a ${secretLength}-byte secret key, got ${bytes.length}`,
  );
}

/**
 * Import a raw ML-DSA key as an identity key (SPEC.md §4.2).
 *
 * The result is an ordinary {@link IdentityKeyPair}: an imported key signs
 * and verifies through `signIdentity`/`verifyIdentity` exactly like a
 * generated one, because both take the raw FIPS 204 secret key. That is the
 * whole of "full use as your Gossip identity" — no parallel code path, no
 * second signature scheme.
 *
 * @param algorithm - Always explicit; ML-DSA seeds are 32 bytes for both
 *   offered security levels, so the length cannot tell them apart.
 * @param bytes - FIPS 204 KeyGen seed (32 bytes) or a full secret key
 *   (4032 bytes for ML-DSA-65, 4896 for ML-DSA-87).
 * @throws {CryptoError} If the algorithm is not one this import offers.
 * @throws {ParseError} If `bytes` is not a Uint8Array or has neither
 *   accepted length.
 */
export function importMlDsa(
  algorithm: MlDsaAlgorithm,
  bytes: Uint8Array,
): IdentityKeyPair {
  if (!ML_DSA_ALGORITHMS.includes(algorithm)) {
    throw new CryptoError(
      `importMlDsa supports ${ML_DSA_ALGORITHMS.join(", ")}, got ${String(algorithm)}`,
    );
  }
  const signer = identitySigner(algorithm);
  requireBytes(bytes, "ML-DSA key");

  const seedLength = requireLength(signer.lengths.seed, "ML-DSA seed");
  const secretLength = requireLength(
    signer.lengths.secretKey,
    "ML-DSA secret key",
  );

  if (bytes.length === seedLength) {
    const pair = signer.keygen(bytes);
    return {
      algorithm,
      publicKey: pair.publicKey,
      secretKey: pair.secretKey,
    };
  }
  if (bytes.length === secretLength) {
    return {
      algorithm,
      publicKey: signer.getPublicKey(bytes),
      secretKey: bytes.slice(),
    };
  }
  throw new ParseError(
    `ML-DSA ${algorithm} key must be a ${seedLength}-byte KeyGen seed ` +
      `or a ${secretLength}-byte secret key, got ${bytes.length}`,
  );
}

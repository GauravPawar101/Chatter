/**
 * Key derivation and message authentication (SPEC.md §2).
 *
 * HKDF-SHA-512 is the default; HKDF-SHA3-256 backs the `gossip-sha3` suite.
 * The same hash object drives extract, expand, and the key-commitment MAC so
 * a suite can never mix families by accident.
 */

import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import type { CHash } from "@noble/hashes/utils.js";

import { CryptoError } from "./errors.js";
import { KDF as KDF_COMPONENT } from "./suites.js";

/** A registered HKDF instantiation bound to one hash. */
export interface Kdf {
  readonly id: number;
  readonly hash: CHash;
  /** Native digest size in bytes. */
  readonly outputLength: number;
  /** HKDF-Extract: fold `ikm` and `salt` into a pseudorandom key. */
  extract(ikm: Uint8Array, salt: Uint8Array): Uint8Array;
  /** HKDF-Expand: stretch `prk` with `info` to `length` bytes. */
  expand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array;
  /** HMAC over `message` under `key`. */
  mac(key: Uint8Array, message: Uint8Array): Uint8Array;
}

function makeKdf(id: number, hash: CHash): Kdf {
  return Object.freeze({
    id,
    hash,
    outputLength: hash.outputLen,
    extract: (ikm: Uint8Array, salt: Uint8Array): Uint8Array =>
      extract(hash, ikm, salt),
    expand: (prk: Uint8Array, info: Uint8Array, length: number): Uint8Array =>
      expand(hash, prk, info, length),
    mac: (key: Uint8Array, message: Uint8Array): Uint8Array =>
      hmac(hash, key, message),
  });
}

/** Default suite KDF. */
export const HKDF_SHA512 = makeKdf(KDF_COMPONENT.HKDF_SHA512, sha512);

/** SHA-3 suite KDF. */
export const HKDF_SHA3_256 = makeKdf(KDF_COMPONENT.HKDF_SHA3_256, sha3_256);

/** Resolve a registered KDF component ID to its implementation. */
export function kdfFor(id: number): Kdf {
  switch (id) {
    case KDF_COMPONENT.HKDF_SHA512:
      return HKDF_SHA512;
    case KDF_COMPONENT.HKDF_SHA3_256:
      return HKDF_SHA3_256;
    default:
      throw new CryptoError(`unsupported KDF component id ${id}`);
  }
}

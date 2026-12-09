/**
 * Authenticated encryption (SPEC.md §2).
 *
 * XChaCha20-Poly1305 is the default: a 192-bit nonce means a random nonce can
 * never collide at human scale, which matters because this code runs in a
 * browser with no persistent counter. AES-256-GCM and AES-256-GCM-SIV back the
 * compatibility suites; GCM-SIV is offered because its misuse resistance
 * survives a repeated nonce instead of failing catastrophically.
 *
 * Every `open` failure is surfaced as {@link CryptoError} regardless of what
 * the underlying library threw, so callers cannot accidentally distinguish
 * "wrong key" from "tampered ciphertext".
 */

import { gcm, gcmsiv } from "@noble/ciphers/aes.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

import { CryptoError } from "./errors.js";
import { AEAD as AEAD_COMPONENT } from "./suites.js";

type CipherFactory = (
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
) => {
  encrypt(plaintext: Uint8Array): Uint8Array;
  decrypt(ciphertext: Uint8Array): Uint8Array;
};

/** A registered AEAD with fixed key, nonce, and tag sizes. */
export interface Aead {
  readonly id: number;
  readonly keyLength: number;
  readonly nonceLength: number;
  readonly tagLength: number;
  /** Encrypt `plaintext`, authenticating `aad`. Output includes the tag. */
  seal(
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): Uint8Array;
  /** Decrypt and authenticate; throws {@link CryptoError} on any failure. */
  open(
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
  ): Uint8Array;
}

function makeAead(
  id: number,
  factory: CipherFactory,
  keyLength: number,
  nonceLength: number,
  tagLength: number,
): Aead {
  const aead: Aead = {
    id,
    keyLength,
    nonceLength,
    tagLength,
    seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
      try {
        return factory(key, nonce, aad).encrypt(plaintext);
      } catch (cause) {
        throw new CryptoError("AEAD encryption failed", { cause });
      }
    },
    open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
      if (ciphertext.length < tagLength) {
        throw new CryptoError(
          `ciphertext is ${ciphertext.length} byte(s), shorter than the ${tagLength}-byte tag`,
        );
      }
      try {
        return factory(key, nonce, aad).decrypt(ciphertext);
      } catch (cause) {
        throw new CryptoError("authentication failed", { cause });
      }
    },
  };
  return Object.freeze(aead);
}

/** Default suite AEAD: 32-byte key, 24-byte nonce, 16-byte tag. */
export const XCHACHA20_POLY1305 = makeAead(
  AEAD_COMPONENT.XCHACHA20_POLY1305,
  (key, nonce, aad) => xchacha20poly1305(key, nonce, aad),
  32,
  24,
  16,
);

/** AES-256-GCM: 12-byte nonce. */
export const AES_256_GCM = makeAead(
  AEAD_COMPONENT.AES_256_GCM,
  (key, nonce, aad) => gcm(key, nonce, aad),
  32,
  12,
  16,
);

/** AES-256-GCM-SIV: nonce-misuse resistant, 12-byte nonce. */
export const AES_256_GCM_SIV = makeAead(
  AEAD_COMPONENT.AES_256_GCM_SIV,
  (key, nonce, aad) => gcmsiv(key, nonce, aad),
  32,
  12,
  16,
);

/** Resolve a registered AEAD component ID to its implementation. */
export function aeadFor(id: number): Aead {
  switch (id) {
    case AEAD_COMPONENT.XCHACHA20_POLY1305:
      return XCHACHA20_POLY1305;
    case AEAD_COMPONENT.AES_256_GCM:
      return AES_256_GCM;
    case AEAD_COMPONENT.AES_256_GCM_SIV:
      return AES_256_GCM_SIV;
    default:
      throw new CryptoError(`unsupported AEAD component id ${id}`);
  }
}

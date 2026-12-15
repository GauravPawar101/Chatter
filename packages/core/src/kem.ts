/**
 * Hybrid post-quantum KEM (SPEC.md §2).
 *
 * Both registered suites compose ML-KEM with X25519 through noble's
 * `createKitchenSink` combiner, which folds `ss0 || ss1 || ct || pk || label`
 * into a single 32-byte shared secret via HKDF. The classical half is what
 * keeps the construction secure if ML-KEM turns out to be broken, and the
 * ML-KEM half is what keeps it secure against a quantum adversary — that is
 * the whole reason the library's relative youth (SPEC §10.2) is acceptable.
 *
 * ML-KEM-512 is not registered anywhere in this file, so no suite can name it.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import { extract, expand } from "@noble/hashes/hkdf.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { _ecdhKem, createKitchenSink } from "@noble/post-quantum/hybrid.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import type { MLKEM } from "@noble/post-quantum/ml-kem.js";
import { cleanBytes, type KEM } from "@noble/post-quantum/utils.js";

import { Reader, concatBytes, constantTimeEqual } from "./bytes.js";
import { CryptoError, ParseError } from "./errors.js";
import { KEM as KEM_COMPONENT } from "./suites.js";

/**
 * Domain-separation label mixed into the hybrid combiner.
 *
 * Changing this invalidates every existing ciphertext, so it is fixed for the
 * life of the `gossip-v1` wire format.
 */
export const HYBRID_LABEL = "gossip-hybrid-v1";

/**
 * The classical half, wrapped as a KEM exactly once and shared by both
 * registered hybrids and the component-form paths below — one wrapper, one
 * set of behaviours, no chance of the three drifting apart.
 */
const X25519_KEM: KEM = _ecdhKem(x25519);

/** ML-KEM-768 + X25519 (default). Public key 1216 B, ciphertext 1120 B. */
export const HYBRID_MLKEM768_X25519 = createKitchenSink(
  HYBRID_LABEL,
  ml_kem768,
  X25519_KEM,
  shake256,
  sha512,
);

/** ML-KEM-1024 + X25519 (paranoid). Public key 1600 B, ciphertext 1600 B. */
export const HYBRID_MLKEM1024_X25519 = createKitchenSink(
  HYBRID_LABEL,
  ml_kem1024,
  X25519_KEM,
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

// ---------------------------------------------------------------------------
// Component-form hybrid keys (SPEC.md §4.2; issue #4)
// ---------------------------------------------------------------------------

/**
 * The two halves of a hybrid key, as *imported* component secrets.
 *
 * Gossip-generated hybrid keys are keyed by a 32-byte root seed that noble
 * expands into these halves; a key built from material the user imported
 * (raw ML-KEM, an age/X25519 identity) has no root seed to store, so it
 * stores the halves directly instead. Either way the public key, the wire
 * format, and the shared secret are identical — only the stored secret-key
 * *form* differs, and {@link kemDecapsulate} dispatches on it.
 */
export interface HybridComponentSecret {
  /** FIPS 203 decapsulation key `dk` (2400 or 3168 bytes). */
  readonly mlKemSecretKey: Uint8Array;
  /** X25519 secret key — the 32-byte scalar seed (RFC 7748). */
  readonly x25519SecretKey: Uint8Array;
}

/** Magic of a component-form hybrid secret key: `GSCK`. */
const COMPONENT_MAGIC = Uint8Array.of(0x47, 0x53, 0x43, 0x4b);

/** Format version written by this build and the only one it will read. */
const COMPONENT_VERSION = 1;

/** Magic(4) + version(1) + KEM component id(1). */
const COMPONENT_HEADER_LENGTH = 6;

/** RFC 7748 X25519 secret keys are always 32 bytes. */
const X25519_SECRET_LENGTH = 32;

/**
 * Fixed constants of noble's `createKitchenSink` combiner, inlined as bytes.
 * `utf8ToBytes` on these ASCII strings is byte-identical to noble's
 * `asciiToBytes` (which rejects non-ASCII — `HYBRID_LABEL` is ASCII).
 */
const HYBRID_LABEL_BYTES = utf8ToBytes(HYBRID_LABEL);
const HYBRID_IKM_PREFIX = utf8ToBytes("hybrid_prk");
const SHARED_SECRET_INFO = utf8ToBytes("shared_secret");
/** HKDF `info` prefix: the requested length, 32, big-endian (2 bytes). */
const HYBRID_INFO_LENGTH = Uint8Array.of(0x00, 0x20);
const EMPTY_BYTES = new Uint8Array(0);
const HYBRID_SHARED_SECRET_LENGTH = 32;

/** Component implementations behind each registered hybrid. */
interface HybridComponents {
  readonly mlKem: MLKEM;
  readonly x25519: KEM;
}

const HYBRID_COMPONENTS: Readonly<Record<number, HybridComponents>> =
  Object.freeze({
    [KEM_COMPONENT.MLKEM768_X25519]: Object.freeze({
      mlKem: ml_kem768,
      x25519: X25519_KEM,
    }),
    [KEM_COMPONENT.MLKEM1024_X25519]: Object.freeze({
      mlKem: ml_kem1024,
      x25519: X25519_KEM,
    }),
  });

function componentsFor(id: number): HybridComponents {
  const components = HYBRID_COMPONENTS[id];
  if (components === undefined) {
    throw new CryptoError(`unsupported KEM component id ${id}`);
  }
  return components;
}

function requireLength(length: number | undefined, what: string): number {
  if (length === undefined) {
    throw new CryptoError(`${what} has no fixed length`);
  }
  return length;
}

/** Whether `blob` carries the component-form magic (a format sniff, not a check). */
function isComponentSecret(blob: Uint8Array): boolean {
  return (
    blob.length >= COMPONENT_HEADER_LENGTH &&
    constantTimeEqual(blob.subarray(0, COMPONENT_MAGIC.length), COMPONENT_MAGIC)
  );
}

/**
 * Parse a component-form secret key, strictly.
 *
 * Order matters: magic (caller-checked) → version → component id → exact
 * length → payloads. A blob that says `GSCK` but disagrees with any of these
 * is storage in a state nobody intended, so it fails as `ParseError` rather
 * than being read as a root seed or a shorter key.
 *
 * @throws {ParseError} On any deviation.
 */
function parseComponentSecret(
  id: number,
  blob: Uint8Array,
): HybridComponentSecret {
  const reader = new Reader(blob);
  reader.take(COMPONENT_MAGIC.length, "component secret magic");
  const version = reader.u8("component secret version");
  if (version !== COMPONENT_VERSION) {
    throw new ParseError(
      `unsupported component secret key version ${version}`,
    );
  }
  const kemId = reader.u8("component secret KEM id");
  if (kemId !== id) {
    throw new ParseError(
      `component secret key is for KEM component ${kemId}, expected ${id}`,
    );
  }
  const { mlKem } = componentsFor(id);
  const expected =
    COMPONENT_HEADER_LENGTH +
    requireLength(mlKem.lengths.secretKey, "ML-KEM secret key") +
    X25519_SECRET_LENGTH;
  if (blob.length !== expected) {
    throw new ParseError(
      `component secret key must be ${expected} bytes, found ${blob.length}`,
    );
  }
  return {
    mlKemSecretKey: reader.take(
      requireLength(mlKem.lengths.secretKey, "ML-KEM secret key"),
      "ML-KEM secret key",
    ),
    x25519SecretKey: reader.take(X25519_SECRET_LENGTH, "X25519 secret key"),
  };
}

/**
 * Build a hybrid key pair from imported component secret keys
 * (SPEC.md §4.2).
 *
 * The public key is laid out exactly as noble lays out a root-seeded one —
 * ML-KEM `ek` first, then the X25519 point — so encapsulation, key IDs, and
 * the wire format cannot tell the two forms apart. The stored secret is the
 * self-describing `GSCK` blob.
 *
 * @throws {CryptoError} If the component id is not registered.
 * @throws {ParseError} If a component secret has the wrong length.
 */
export function kemKeyPairFromComponents(
  id: number,
  components: HybridComponentSecret,
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const { mlKem, x25519: xkem } = componentsFor(id);
  const mlKemLength = requireLength(mlKem.lengths.secretKey, "ML-KEM secret key");
  if (
    !(components.mlKemSecretKey instanceof Uint8Array) ||
    components.mlKemSecretKey.length !== mlKemLength
  ) {
    throw new ParseError(
      `ML-KEM secret key must be ${mlKemLength} bytes, got ${
        components.mlKemSecretKey instanceof Uint8Array
          ? components.mlKemSecretKey.length
          : typeof components.mlKemSecretKey
      }`,
    );
  }
  if (
    !(components.x25519SecretKey instanceof Uint8Array) ||
    components.x25519SecretKey.length !== X25519_SECRET_LENGTH
  ) {
    throw new ParseError(
      `X25519 secret key must be ${X25519_SECRET_LENGTH} bytes, got ${
        components.x25519SecretKey instanceof Uint8Array
          ? components.x25519SecretKey.length
          : typeof components.x25519SecretKey
      }`,
    );
  }
  const publicKey = concatBytes(
    mlKem.getPublicKey(components.mlKemSecretKey),
    xkem.getPublicKey(components.x25519SecretKey),
  );
  const secretKey = concatBytes(
    COMPONENT_MAGIC,
    Uint8Array.of(COMPONENT_VERSION, id),
    components.mlKemSecretKey,
    components.x25519SecretKey,
  );
  return { publicKey, secretKey };
}

/**
 * Public key for either hybrid secret-key form.
 *
 * Used by the envelope to find its own key ID, so a component-form key must
 * derive the byte-identical public key a root-seeded key would — otherwise
 * the recipient would never find its wrap.
 *
 * @throws {ParseError} If the secret key matches neither form's shape.
 * @throws {CryptoError} If the id is unregistered or derivation fails.
 */
export function kemGetPublicKey(
  id: number,
  secretKey: Uint8Array,
): Uint8Array {
  if (!(secretKey instanceof Uint8Array)) {
    throw new ParseError(`hybrid secret key must be a Uint8Array, got ${typeof secretKey}`);
  }
  if (isComponentSecret(secretKey)) {
    const { mlKem, x25519: xkem } = componentsFor(id);
    const parts = parseComponentSecret(id, secretKey);
    return concatBytes(
      mlKem.getPublicKey(parts.mlKemSecretKey),
      xkem.getPublicKey(parts.x25519SecretKey),
    );
  }
  const kem = kemFor(id);
  const expected = requireLength(kem.lengths.secretKey, "hybrid secret key");
  if (secretKey.length !== expected) {
    throw new ParseError(
      `hybrid secret key must be ${expected} bytes (root seed) or a component-form key, ` +
        `found ${secretKey.length}`,
    );
  }
  return kem.getPublicKey(secretKey);
}

/**
 * Decapsulate for either hybrid secret-key form (SPEC.md §4.2).
 *
 * The component path replicates noble's `createKitchenSink` combiner exactly
 * — same inputs, same HKDF-SHA-512 extract/expand, same constants — using
 * noble's own component KEM objects for both halves, so the shared secret is
 * byte-identical to the root-seeded path. `test/kemkeys.test.ts` proves that
 * equality against a root-seeded ciphertext rather than trusting the
 * comment.
 *
 * Failures are typed deliberately: malformed key or ciphertext *shapes* are
 * `ParseError` (input), a crypto failure inside decapsulation is
 * `CryptoError`, and nothing else may escape — the fuzz property in the
 * test suite pins that.
 *
 * @throws {CryptoError} If the id is unregistered or decapsulation fails.
 * @throws {ParseError} If the ciphertext or secret key has the wrong shape.
 */
export function kemDecapsulate(
  id: number,
  cipherText: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  const kem = kemFor(id);
  if (!(cipherText instanceof Uint8Array)) {
    throw new ParseError(`hybrid cipher text must be a Uint8Array, got ${typeof cipherText}`);
  }
  const ctLength = requireLength(kem.lengths.cipherText, "hybrid cipher text");
  if (cipherText.length !== ctLength) {
    throw new ParseError(
      `hybrid cipher text must be ${ctLength} bytes, found ${cipherText.length}`,
    );
  }
  if (!(secretKey instanceof Uint8Array)) {
    throw new ParseError(`hybrid secret key must be a Uint8Array, got ${typeof secretKey}`);
  }

  if (isComponentSecret(secretKey)) {
    return decapsulationRun(() =>
      componentDecapsulate(id, cipherText, parseComponentSecret(id, secretKey)),
    );
  }
  const skLength = requireLength(kem.lengths.secretKey, "hybrid secret key");
  if (secretKey.length !== skLength) {
    throw new ParseError(
      `hybrid secret key must be ${skLength} bytes (root seed) or a component-form key, ` +
        `found ${secretKey.length}`,
    );
  }
  return decapsulationRun(() => kem.decapsulate(cipherText, secretKey));
}

/**
 * Run a decapsulation, keeping the error contract typed: our own
 * `ParseError`/`CryptoError` pass through, anything a library throws
 * becomes `CryptoError` — a failed decapsulation is a cryptographic
 * failure, whatever the underlying implementation chose to raise.
 */
function decapsulationRun(run: () => Uint8Array): Uint8Array {
  try {
    return run();
  } catch (error) {
    if (error instanceof ParseError || error instanceof CryptoError) {
      throw error;
    }
    throw new CryptoError(
      `hybrid decapsulation failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * Decapsulate with explicit component secret keys.
 *
 * Replicates `createKitchenSink`'s combiner (noble `hybrid.js`), whose HKDF
 * extract uses implicit zero salt with IKM
 * `hybrid_prk || ss0 || ss1 || ct0 || pk0 || ct1 || pk1 || label` and whose
 * expand fixes `info` to `len(2 BE) || 'shared_secret' || ''`. Both halves
 * are decapsulated by noble's own component objects, so only the combiner
 * plumbing is ours — and the interop test checks it byte-for-byte.
 */
function componentDecapsulate(
  id: number,
  cipherText: Uint8Array,
  components: HybridComponentSecret,
): Uint8Array {
  const { mlKem, x25519: xkem } = componentsFor(id);
  const pqLength = requireLength(mlKem.lengths.cipherText, "ML-KEM cipher text");
  const pqCipherText = cipherText.subarray(0, pqLength);
  const ecCipherText = cipherText.subarray(pqLength);

  let pqSharedSecret: Uint8Array | undefined;
  let ecSharedSecret: Uint8Array | undefined;
  try {
    pqSharedSecret = mlKem.decapsulate(pqCipherText, components.mlKemSecretKey);
    ecSharedSecret = xkem.decapsulate(ecCipherText, components.x25519SecretKey);

    const pqPublicKey = mlKem.getPublicKey(components.mlKemSecretKey);
    const ecPublicKey = xkem.getPublicKey(components.x25519SecretKey);

    // Combiner input order, exactly as noble's: ss0, ss1, ct0, pk0, ct1, pk1, label.
    const preimage = concatBytes(
      pqSharedSecret,
      ecSharedSecret,
      pqCipherText,
      pqPublicKey,
      ecCipherText,
      ecPublicKey,
      HYBRID_LABEL_BYTES,
    );
    const ikm = concatBytes(HYBRID_IKM_PREFIX, preimage);
    const prk = extract(sha512, ikm);
    const info = concatBytes(HYBRID_INFO_LENGTH, SHARED_SECRET_INFO, EMPTY_BYTES);
    try {
      return expand(sha512, prk, info, HYBRID_SHARED_SECRET_LENGTH);
    } finally {
      cleanBytes(prk, info, ikm, preimage);
    }
  } finally {
    if (pqSharedSecret !== undefined) cleanBytes(pqSharedSecret);
    if (ecSharedSecret !== undefined) cleanBytes(ecSharedSecret);
  }
}

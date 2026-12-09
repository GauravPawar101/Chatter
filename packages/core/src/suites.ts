/**
 * Named cryptographic suites for Gossip.
 *
 * Users pick from vetted combinations, not individual primitives (SPEC.md §2).
 * Each component value has a stable ID that appears in the wire format; the
 * wire header carries the five component IDs, and a combination that matches
 * a registered suite is reported by name. Unknown component IDs are rejected
 * by the parser (fail closed), so ML-KEM-512 can never appear on the wire.
 */

/** Hybrid KEM component IDs. ML-KEM-512 is deliberately not registered. */
export const KEM = {
  /** ML-KEM-768 + X25519 (default). */
  MLKEM768_X25519: 1,
  /** ML-KEM-1024 + X25519 (paranoid). */
  MLKEM1024_X25519: 2,
} as const;

/** Signature component IDs (message signing; SLH-DSA is identity-key only, M2). */
export const SIG = {
  MLDSA65: 1,
  MLDSA87: 2,
} as const;

/** AEAD component IDs. */
export const AEAD = {
  XCHACHA20_POLY1305: 1,
  AES_256_GCM: 2,
  AES_256_GCM_SIV: 3,
} as const;

/** KDF component IDs. */
export const KDF = {
  HKDF_SHA512: 1,
  HKDF_SHA3_256: 2,
} as const;

/** Padding bucket component IDs. */
export const PAD = {
  NONE: 0,
  KB1: 1,
  KB4: 2,
  KB16: 3,
  KB64: 4,
} as const;

/** One vetted component combination. */
export interface Suite {
  /** Human-readable name, e.g. "gossip-default". */
  readonly name: string;
  readonly kem: (typeof KEM)[keyof typeof KEM];
  readonly sig: (typeof SIG)[keyof typeof SIG];
  readonly aead: (typeof AEAD)[keyof typeof AEAD];
  readonly kdf: (typeof KDF)[keyof typeof KDF];
  readonly pad: (typeof PAD)[keyof typeof PAD];
}

/** Registry of vetted suites, keyed by name. */
export const SUITES: readonly Suite[] = [
  { name: "gossip-default", kem: KEM.MLKEM768_X25519, sig: SIG.MLDSA65, aead: AEAD.XCHACHA20_POLY1305, kdf: KDF.HKDF_SHA512, pad: PAD.KB4 },
  { name: "gossip-paranoid", kem: KEM.MLKEM1024_X25519, sig: SIG.MLDSA87, aead: AEAD.XCHACHA20_POLY1305, kdf: KDF.HKDF_SHA512, pad: PAD.KB4 },
  { name: "gossip-aes", kem: KEM.MLKEM768_X25519, sig: SIG.MLDSA65, aead: AEAD.AES_256_GCM, kdf: KDF.HKDF_SHA512, pad: PAD.KB4 },
  { name: "gossip-aes-siv", kem: KEM.MLKEM768_X25519, sig: SIG.MLDSA65, aead: AEAD.AES_256_GCM_SIV, kdf: KDF.HKDF_SHA512, pad: PAD.KB4 },
  { name: "gossip-sha3", kem: KEM.MLKEM768_X25519, sig: SIG.MLDSA65, aead: AEAD.XCHACHA20_POLY1305, kdf: KDF.HKDF_SHA3_256, pad: PAD.KB4 },
  { name: "gossip-nopad", kem: KEM.MLKEM768_X25519, sig: SIG.MLDSA65, aead: AEAD.XCHACHA20_POLY1305, kdf: KDF.HKDF_SHA512, pad: PAD.NONE },
] as const;

/** The default suite. */
export const DEFAULT_SUITE: Suite = SUITES[0]!;

/**
 * Look up a suite by its raw component IDs, or `undefined` if not vetted.
 *
 * Accepts plain `number`s because the wire format carries component IDs as
 * bytes: the parser validates them against {@link knownIds} first, and this is
 * where "these five bytes name a registered combination" is decided.
 */
export function findSuite(components: {
  kem: number;
  sig: number;
  aead: number;
  kdf: number;
  pad: number;
}): Suite | undefined {
  return SUITES.find(
    (s) =>
      s.kem === components.kem &&
      s.sig === components.sig &&
      s.aead === components.aead &&
      s.kdf === components.kdf &&
      s.pad === components.pad,
  );
}

/** All registered IDs for a component kind — used by the parser allowlist. */
export function knownIds(kind: "kem" | "sig" | "aead" | "kdf" | "pad"): number[] {
  const table = { kem: KEM, sig: SIG, aead: AEAD, kdf: KDF, pad: PAD }[kind];
  return Object.values(table);
}

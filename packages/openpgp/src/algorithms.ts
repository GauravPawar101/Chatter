/**
 * OpenPGP algorithm registries and per-message profiles (SPEC.md §2).
 *
 * Gossip's default message format is standard OpenPGP: what leaves the
 * composer is readable by gpg, Thunderbird, and every other OpenPGP
 * implementation. The registries below cover every algorithm this engine can
 * both **encrypt and decrypt** with, so the user picks an algorithm per
 * message (or per profile) and the pick is honoured rather than silently
 * downgraded.
 *
 * Two properties are worth knowing up front:
 *
 * - **Negotiation is real.** When encrypting, the chosen cipher must be
 *   acceptable to *every* recipient — their self-signature preference list
 *   decides. Gossip keys advertise the whole registry (see
 *   {@link installFullPreferences}) so a Gossip recipient never forces a
 *   downgrade; foreign keys are honoured exactly as published. When signing,
 *   the hash must likewise be acceptable to the recipients and, for ECC keys,
 *   at least as strong as the curve requires (RFC 9580 §5.2.3). Gossip does
 *   not offer a way around either rule.
 * - **Not every OpenPGP algorithm exists.** IDEA, Camellia-128/192/256, and
 *   ChaCha20-Poly1305 are not implemented by the underlying library and are
 *   therefore not registered: a message that uses them fails closed with a
 *   clear error instead of being half-understood.
 *
 * Post-quantum protection is deliberately *not* here — it is opt-in through
 * Gossip's own envelope format (SPEC.md §2.5), which stays a separate,
 * self-describing wire format.
 */

import { enums, type PartialConfig } from "openpgp";

// ---------------------------------------------------------------------------
// Symmetric ciphers
// ---------------------------------------------------------------------------

/**
 * Symmetric ciphers Gossip can encrypt and decrypt with, strongest first.
 *
 * The order is the order a foreign sender sees in a Gossip key's preference
 * list, so a gpg sender picks `aes256` unless the user asked for something
 * else. IDEA and Camellia are absent: the engine does not implement them.
 */
export const SYMMETRIC_ALGORITHMS = Object.freeze([
  "aes256",
  "aes192",
  "aes128",
  "twofish",
  "tripledes",
  "cast5",
  "blowfish",
] as const);

/** A symmetric cipher from {@link SYMMETRIC_ALGORITHMS}. */
export type SymmetricAlgorithm = (typeof SYMMETRIC_ALGORITHMS)[number];

const SYMMETRIC_IDS: Readonly<Record<SymmetricAlgorithm, enums.symmetric>> =
  Object.freeze({
    aes256: enums.symmetric.aes256,
    aes192: enums.symmetric.aes192,
    aes128: enums.symmetric.aes128,
    twofish: enums.symmetric.twofish,
    tripledes: enums.symmetric.tripledes,
    cast5: enums.symmetric.cast5,
    blowfish: enums.symmetric.blowfish,
  });

/** OpenPGP algorithm ID for a symmetric cipher name. */
export function symmetricId(algorithm: SymmetricAlgorithm): enums.symmetric {
  const id = SYMMETRIC_IDS[algorithm];
  if (id === undefined) {
    throw new RangeError(`unknown symmetric algorithm ${String(algorithm)}`);
  }
  return id;
}

// ---------------------------------------------------------------------------
// Hash algorithms
// ---------------------------------------------------------------------------

/**
 * Hash algorithms Gossip can sign and verify with, strongest first.
 *
 * Verification accepts every entry (the hash travels inside the signature, so
 * old mail in a legacy hash still opens), and the preference list offers all
 * of them, because the user asked to be able to choose. The *default* profile
 * uses SHA-512; MD5, SHA-1, and RIPEMD-160 exist for interop with legacy mail
 * and belong under the settings page's Advanced warning.
 */
export const HASH_ALGORITHMS = Object.freeze([
  "sha512",
  "sha3_512",
  "sha384",
  "sha256",
  "sha3_256",
  "sha224",
  "sha1",
  "ripemd",
  "md5",
] as const);

/** A hash algorithm from {@link HASH_ALGORITHMS}. */
export type HashAlgorithm = (typeof HASH_ALGORITHMS)[number];

const HASH_IDS: Readonly<Record<HashAlgorithm, enums.hash>> = Object.freeze({
  sha512: enums.hash.sha512,
  sha3_512: enums.hash.sha3_512,
  sha384: enums.hash.sha384,
  sha256: enums.hash.sha256,
  sha3_256: enums.hash.sha3_256,
  sha224: enums.hash.sha224,
  sha1: enums.hash.sha1,
  ripemd: enums.hash.ripemd,
  md5: enums.hash.md5,
});

/** OpenPGP algorithm ID for a hash name. */
export function hashId(algorithm: HashAlgorithm): enums.hash {
  const id = HASH_IDS[algorithm];
  if (id === undefined) {
    throw new RangeError(`unknown hash algorithm ${String(algorithm)}`);
  }
  return id;
}

// ---------------------------------------------------------------------------
// Compression
// ---------------------------------------------------------------------------

/**
 * Every compression algorithm Gossip understands, in the order they appear in
 * a key's preference list.
 *
 * `uncompressed` is first and is the default: compressed ciphertext lets an
 * attacker who controls part of the plaintext (a quoted reply) probe the rest
 * through the resulting length, and the OpenPGP format has no padding to blunt
 * that. Users who prefer length hiding over the side channel can pick `zip`
 * per message.
 *
 * All four are advertised, because all four are *readable* — including
 * bzip2, which openpgp.js can decompress but not compress. Advertising a
 * capability we can honour is what lets a foreign sender choose it.
 */
export const COMPRESSION_ALGORITHMS = Object.freeze([
  "uncompressed",
  "zip",
  "zlib",
  "bzip2",
] as const);

/** A compression algorithm from {@link COMPRESSION_ALGORITHMS}. */
export type CompressionAlgorithm = (typeof COMPRESSION_ALGORITHMS)[number];

/**
 * The subset Gossip can actually *produce*.
 *
 * bzip2 is deliberately absent: openpgp.js implements decompression only, so
 * a message asking for bzip2 would fail at encrypt time. Keeping it out of
 * the type means the settings UI cannot offer an option that does not work.
 */
export const WRITABLE_COMPRESSION_ALGORITHMS = Object.freeze([
  "uncompressed",
  "zip",
  "zlib",
] as const);

/** A compression algorithm Gossip can write. */
export type WritableCompressionAlgorithm =
  (typeof WRITABLE_COMPRESSION_ALGORITHMS)[number];

const COMPRESSION_IDS: Readonly<
  Record<CompressionAlgorithm, enums.compression>
> = Object.freeze({
  uncompressed: enums.compression.uncompressed,
  zip: enums.compression.zip,
  zlib: enums.compression.zlib,
  bzip2: enums.compression.bzip2,
});

/** OpenPGP algorithm ID for a compression name. */
export function compressionId(
  algorithm: CompressionAlgorithm,
): enums.compression {
  const id = COMPRESSION_IDS[algorithm];
  if (id === undefined) {
    throw new RangeError(`unknown compression algorithm ${String(algorithm)}`);
  }
  return id;
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

/**
 * AEAD algorithms for SEIPD v2 messages, in preference order.
 *
 * AEAD messages are only produced for recipients whose key advertises the
 * SEIPD v2 feature bit, and gpg 2.4 cannot read them (it rejects the version-6
 * session-key packet), so AEAD stays an opt-in profile rather than the
 * default.
 */
export const AEAD_ALGORITHMS = Object.freeze(["ocb", "gcm", "eax"] as const);

/** An AEAD algorithm from {@link AEAD_ALGORITHMS}. */
export type AeadAlgorithm = (typeof AEAD_ALGORITHMS)[number];

const AEAD_IDS: Readonly<Record<AeadAlgorithm, enums.aead>> = Object.freeze({
  ocb: enums.aead.ocb,
  gcm: enums.aead.gcm,
  eax: enums.aead.eax,
});

/** OpenPGP algorithm ID for an AEAD name. */
export function aeadId(algorithm: AeadAlgorithm): enums.aead {
  const id = AEAD_IDS[algorithm];
  if (id === undefined) {
    throw new RangeError(`unknown AEAD algorithm ${String(algorithm)}`);
  }
  return id;
}

// ---------------------------------------------------------------------------
// Key algorithms
// ---------------------------------------------------------------------------

/**
 * Key algorithms Gossip can generate, in preference order.
 *
 * The default is `curve25519Legacy` (Ed25519 primary + Curve25519 encryption
 * subkey, algorithms 22/18) because it is the one every OpenPGP
 * implementation reads — including gpg 2.4. The modern `curve25519` and
 * `curve448` types use the RFC 9580 algorithm numbers (27/25 and 28/26) that
 * gpg 2.4 does not understand, so they are offered but marked
 * non-interoperable in {@link KEY_ALGORITHMS_INFO}.
 */
export const KEY_ALGORITHMS = Object.freeze([
  "curve25519Legacy",
  "nistP256",
  "nistP384",
  "nistP521",
  "brainpoolP256r1",
  "rsa2048",
  "rsa4096",
  "curve25519",
  "curve448",
] as const);

/** A key algorithm from {@link KEY_ALGORITHMS}. */
export type KeyAlgorithm = (typeof KEY_ALGORITHMS)[number];

/** The default key algorithm: interoperable with everything. */
export const DEFAULT_KEY_ALGORITHM: KeyAlgorithm = "curve25519Legacy";

/** Display metadata for a key algorithm. */
export interface KeyAlgorithmInfo {
  /** Human-readable label for the settings UI. */
  readonly label: string;
  /**
   * Whether gpg 2.4 and Thunderbird can import and use keys of this type.
   * Verified against gpg 2.4.9 — see `test/gpg-interop.test.ts`.
   */
  readonly interoperable: boolean;
}

/** Labels and interoperability for every {@link KEY_ALGORITHMS} entry. */
export const KEY_ALGORITHMS_INFO: Readonly<Record<KeyAlgorithm, KeyAlgorithmInfo>> =
  Object.freeze({
    curve25519Legacy: {
      label: "Ed25519 + Curve25519 (gpg-compatible)",
      interoperable: true,
    },
    nistP256: { label: "NIST P-256", interoperable: true },
    nistP384: { label: "NIST P-384", interoperable: true },
    nistP521: { label: "NIST P-521", interoperable: true },
    brainpoolP256r1: { label: "Brainpool P-256", interoperable: true },
    rsa2048: { label: "RSA-2048", interoperable: true },
    rsa4096: { label: "RSA-4096", interoperable: true },
    curve25519: { label: "Ed25519 + X25519 (modern)", interoperable: false },
    curve448: { label: "Ed448 + X448", interoperable: false },
  });

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

/**
 * Per-message algorithm choices. Every field is optional; omitted fields fall
 * back to {@link DEFAULT_PROFILE}.
 *
 * The profile is passed to the engine as an OpenPGP configuration, which is
 * how openpgp.js threads a per-message choice through key negotiation.
 */
export interface MessageProfile {
  /** Symmetric cipher for the message body. */
  readonly symmetric?: SymmetricAlgorithm;
  /** Hash for signatures over the message. */
  readonly hash?: HashAlgorithm;
  /** Compression applied inside the ciphertext. */
  readonly compression?: WritableCompressionAlgorithm;
  /** Use AEAD (SEIPD v2) instead of the classic MDC+CFB packet. */
  readonly aead?: boolean;
  /** AEAD algorithm; only meaningful when `aead` is true. */
  readonly aeadAlgorithm?: AeadAlgorithm;
}

/** A profile with every field resolved to a concrete value. */
export interface ResolvedProfile {
  readonly symmetric: SymmetricAlgorithm;
  readonly hash: HashAlgorithm;
  readonly compression: WritableCompressionAlgorithm;
  readonly aead: boolean;
  readonly aeadAlgorithm: AeadAlgorithm;
}

/**
 * The default profile: AES-256, SHA-512, uncompressed, no AEAD.
 *
 * Every choice here is readable by every OpenPGP implementation, which is the
 * point of making OpenPGP the default format.
 */
export const DEFAULT_PROFILE: ResolvedProfile = Object.freeze({
  symmetric: "aes256",
  hash: "sha512",
  compression: "uncompressed",
  aead: false,
  aeadAlgorithm: "ocb",
});

/**
 * AEAD profile (SEIPD v2): AES-256-OCB by default.
 *
 * Opt-in, because gpg 2.4 cannot read AEAD messages produced with a
 * version-6 session-key packet. Gossip-to-Gossip and modern clients only.
 */
export const AEAD_PROFILE: ResolvedProfile = Object.freeze({
  ...DEFAULT_PROFILE,
  aead: true,
  aeadAlgorithm: "ocb",
});

/** Merge a partial profile over {@link DEFAULT_PROFILE}. */
export function resolveProfile(profile?: MessageProfile): ResolvedProfile {
  return { ...DEFAULT_PROFILE, ...profile };
}

/**
 * Translate a resolved profile into an openpgp.js configuration object.
 *
 * This is the only place Gossip's algorithm names become OpenPGP algorithm
 * IDs, so it is also where a typo would show up as a wrong cipher on the wire
 * — hence the explicit ID lookups rather than a cast.
 */
export function profileConfig(profile: ResolvedProfile): PartialConfig {
  return {
    preferredSymmetricAlgorithm: symmetricId(profile.symmetric),
    preferredHashAlgorithm: hashId(profile.hash),
    preferredCompressionAlgorithm: compressionId(profile.compression),
    aeadProtect: profile.aead,
    preferredAEADAlgorithm: aeadId(profile.aeadAlgorithm),
  };
}

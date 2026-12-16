/**
 * `@gossip/openpgp` — the default message format.
 *
 * Gossip's default output is standard OpenPGP (RFC 4880 / RFC 9580): what
 * leaves the composer can be opened by gpg, Thunderbird, and any other
 * OpenPGP client, and mail written by those clients can be opened here. The
 * algorithm registries are deliberately broad — the user picks the cipher,
 * hash, and compression per message, and the pick is honoured rather than
 * quietly replaced by whatever the library likes best
 * ({@link installFullPreferences}).
 *
 * Post-quantum protection is *not* in this format. It lives in Gossip's own
 * envelope (SPEC.md §2.2) and is opt-in per conversation, because mixing an
 * experimental wire format into mail that must interoperate with the rest of
 * the world would make Gossip a worse PGP client without making it a better
 * one.
 *
 * Everything here is synchronous-looking but async by necessity: openpgp.js
 * does its cryptography through Web Crypto, and the key-preference rewrite
 * has to re-sign.
 */

export const OPENPGP_VERSION = "0.0.0";

// The fail-closed error contract, re-exported so callers have one import
// site for the errors this package throws. See SPEC.md §2.
export {
  CryptoError,
  GossipError,
  ParseError,
  VerificationError,
} from "@gossip/core";

// Algorithm registries and per-message profiles.
export {
  AEAD_ALGORITHMS,
  AEAD_PROFILE,
  COMPRESSION_ALGORITHMS,
  DEFAULT_KEY_ALGORITHM,
  DEFAULT_PROFILE,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  KEY_ALGORITHMS_INFO,
  SYMMETRIC_ALGORITHMS,
  WRITABLE_COMPRESSION_ALGORITHMS,
  aeadId,
  compressionId,
  hashId,
  profileConfig,
  resolveProfile,
  symmetricId,
  type AeadAlgorithm,
  type CompressionAlgorithm,
  type HashAlgorithm,
  type KeyAlgorithm,
  type KeyAlgorithmInfo,
  type MessageProfile,
  type ResolvedProfile,
  type SymmetricAlgorithm,
  type WritableCompressionAlgorithm,
} from "./algorithms.js";

// Key generation with full advertised preferences.
export {
  generateIdentityKey,
  type GenerateKeyOptions,
  type GossipKeyPair,
} from "./keygen.js";

// Importing the user's own PGP private key (SPEC.md §4.4) and a contact's
// public key (SPEC.md §4.5).
export {
  importContactKey,
  importIdentityKey,
  type ImportContactOptions,
  type ImportIdentityOptions,
  type ImportedContactKey,
  type ImportedIdentity,
} from "./keyimport.js";

// Reading armored keys into the parsed shapes the message API takes —
// the vault stores armor, `decrypt` wants parsed keys (SPEC.md §5.1).
export { readPrivate, readPublic } from "./keyread.js";
export type { PrivateKey, PublicKey } from "openpgp";

// Cross-certification: the PGP identity key vouches for the Gossip bundle.
export {
  CROSS_CERT_CONTEXT,
  crossCertify,
  identityStatement,
  verifyCrossCertification,
  type CrossCertifyOptions,
  type VerifyCrossCertificationOptions,
} from "./crosscert.js";

// Preference installation (exported so imported keys can be upgraded too).
export { advertisedFeatures, installFullPreferences } from "./preferences.js";

// Message API.
export {
  CONTEXT_NOTATION,
  decrypt,
  encrypt,
  sign,
  verify,
  type DecryptOptions,
  type DecryptResult,
  type EncryptOptions,
  type SignOptions,
  type VerifyOptions,
  type VerifyResult,
} from "./message.js";

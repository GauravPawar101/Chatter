/**
 * `@gossip/core` — cryptography, wire format, and keystore interfaces.
 *
 * This package must never depend on DOM or browser APIs (SPEC.md §3); it runs
 * in the extension's service worker, in a sandboxed iframe, and under Node in
 * CI without a shim.
 *
 * Milestone M1 ships the hybrid KEM, signatures, AEAD, KDF, padding, key
 * commitment, context binding, and the armored wire format. See SPEC.md §2.
 */

export const CORE_VERSION = "0.1.0";

// Errors — the fail-closed contract lives here.
export { CryptoError, GossipError, ParseError, VerificationError } from "./errors.js";

// Primitives.
export { kemFor, kemCipherTextLength, kemPublicKeyLength, generateKemKeyPair, kemKeyPairFromComponents, kemGetPublicKey, kemDecapsulate, HYBRID_LABEL, HYBRID_MLKEM768_X25519, HYBRID_MLKEM1024_X25519, type HybridComponentSecret } from "./kem.js";
export { sigFor, signatureLength, signMessage, verifyMessage, cosign, verifyCosign, cosignPublicKey, generateCosignKeyPair, generateSigningKeyPair, SIGN_CONTEXT } from "./sign.js";
export { aeadFor, XCHACHA20_POLY1305, AES_256_GCM, AES_256_GCM_SIV, type Aead } from "./aead.js";
export { kdfFor, HKDF_SHA512, HKDF_SHA3_256, type Kdf } from "./kdf.js";
export { pad, unpad, padLength, padBucket } from "./pad.js";
export {
  IDENTITY_ALG,
  IDENTITY_ALGORITHMS,
  IDENTITY_CONTEXT,
  generateIdentity,
  identityAlgorithmById,
  identityAlgorithmId,
  identityPublicKey,
  identitySigner,
  signIdentity,
  verifyIdentity,
  type IdentityAlgorithm,
  type IdentityKeyPair,
} from "./identity.js";

// Raw post-quantum key import (SPEC.md §4.2).
export {
  importMlDsa,
  importMlKem,
  type MlDsaAlgorithm,
  type MlKemKeyPair,
  type MlKemParameterSet,
} from "./pqkeys.js";

// Classical key import — raw, PKCS#8, OpenSSH, age (SPEC.md §4.3).
export {
  importClassicalKeyPair,
  type ClassicalAlgorithm,
  type ClassicalKeyFormat,
  type ClassicalKeyPair,
} from "./classicalkeys.js";

// Suites.
export {
  AEAD,
  DEFAULT_SUITE,
  KDF,
  KEM,
  PAD,
  SIG,
  SUITES,
  findSuite,
  knownIds,
  type Suite,
} from "./suites.js";

// Wire format.
export {
  COMMIT_TAG_LENGTH,
  CRC_LENGTH,
  FLAG_COSIGN,
  HEADER_LENGTH,
  KEY_ID_LENGTH,
  MAGIC,
  MAX_MESSAGE,
  MAX_RECIPIENTS,
  SENDER_ID_LENGTH,
  VERSION,
  decrypt,
  encrypt,
  keyIdFor,
  parseEnvelope,
  parseInner,
  senderIdFor,
  type DecryptOptions,
  type EncryptParams,
  type ParsedEnvelope,
  type ParsedInner,
  type ParsedRecipient,
} from "./envelope.js";
export {
  ARMOR_BEGIN,
  ARMOR_END,
  BACKUP_ARMOR_BEGIN,
  BACKUP_ARMOR_END,
  INVITE_ARMOR_BEGIN,
  INVITE_ARMOR_END,
  armor,
  armorBlock,
  dearmor,
  dearmorBlock,
  type ArmorHeaders,
} from "./armor.js";

// Invite format — keys out of band (SPEC.md §7.1).
export {
  INVITE_VERSION,
  MAX_INVITE_PGP_LENGTH,
  createInvite,
  parseInvite,
  type CreateInviteOptions,
  type ParsedInvite,
} from "./invite.js";

// Contact pins and rotation acceptance (SPEC.md §7.2).
export {
  DEFAULT_CONTACT_SETTINGS,
  contactFromInvite,
  contactFromPgpKey,
  isVerified,
  receiveInvite,
  validateContactSettings,
  type Contact,
  type ContactSettings,
  type ContactSource,
  type InviteDecision,
  type WarnReason,
} from "./pinning.js";

// Fingerprints — words and QR (SPEC.md §7.3).
export {
  FINGERPRINT_LENGTH,
  FINGERPRINT_QR_PREFIX,
  FINGERPRINT_WORD_COUNT,
  FINGERPRINT_WORDLIST_SIZE,
  contactFingerprint,
  contactFingerprintWords,
  fingerprintMatches,
  fingerprintQrPayload,
  fingerprintWords,
  formatFingerprintWords,
  parseFingerprintQr,
  wordsFingerprint,
  type ScannedFingerprint,
} from "./fingerprint.js";
export {
  FINGERPRINT_WORDS,
  byteForWord,
  wordForByte,
} from "./wordlist.js";

// Send-time trust decisions (SPEC.md §7.4).
export {
  contactBundleUsable,
  sendProtection,
  verificationGate,
  type SendDecision,
  type SendProtectionInput,
  type VerificationGate,
} from "./sendpolicy.js";

// Compose settings (SPEC.md §7.6).
export {
  DEFAULT_COMPOSE_SETTINGS,
  assertSignedWhenEncrypted,
  validateComposeSettings,
  type ComposeSettings,
} from "./composesettings.js";

// Page-level settings slices (SPEC.md §5; issue #8).
export {
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_PRIVACY_SETTINGS,
  DEFAULT_RENDERING_SETTINGS,
  DEFAULT_SEARCH_SETTINGS,
  MAX_AUTO_EXPIRE_DAYS,
  MIN_AUTO_EXPIRE_DAYS,
  validateAppearanceSettings,
  validatePrivacySettings,
  validateRenderingSettings,
  validateSearchSettings,
  type AppearanceSettings,
  type BannerStyle,
  type LinkHandling,
  type LoggingSetting,
  type PrivacySettings,
  type RenderingMode,
  type RenderingSettings,
  type SearchIndexMode,
  type SearchSettings,
  type ThemeSetting,
} from "./pagesettings.js";

// The encrypted local search index (SPEC.md §8).
export {
  INDEX_KEY_LENGTH,
  INDEX_MAGIC,
  INDEX_NONCE_LENGTH,
  INDEX_SALT_LENGTH,
  INDEX_VERSION,
  bodyForLevel,
  decodeIndexHeader,
  deriveIndexKey,
  encodeIndexHeader,
  indexEntryExpired,
  newIndexHeader,
  openIndexEntry,
  sealIndexEntry,
  type IndexEntry,
  type IndexHeader,
} from "./searchindex.js";

// The compose send decision (SPEC.md §7.6).
export {
  composeDecision,
  type ComposeDecision,
  type ComposeInput,
  type ComposeRecipient,
  type ComposeRefusalReason,
  type ResolvedRecipient,
} from "./composepolicy.js";

// The compose payload and the group seal (SPEC.md §7.6).
export {
  decodeComposePayload,
  encodeComposePayload,
  openCompose,
  sealCompose,
  type ComposePayload,
  type EncodedComposePayload,
  type SealComposeInput,
} from "./composecrypto.js";

// Message-format detection (SPEC.md §2.5).
export {
  GOSSIP_MESSAGE_BEGIN,
  GOSSIP_MESSAGE_END,
  PGP_MESSAGE_BEGIN,
  PGP_MESSAGE_END,
  detectMessage,
  type DetectedBlock,
  type MessageDetection,
  type MessageFormat,
} from "./detect.js";

// Reading-path decisions (SPEC.md §7.5).
export {
  DEFAULT_READING_MODE,
  readingDecision,
  signatureBadge,
  type ReadAction,
  type ReadReason,
  type ReadingDecision,
  type ReadingInput,
  type ReadingMode,
  type SignatureBadge,
  type SignatureBadgeInput,
  type SignatureState,
  type ThreadChoice,
} from "./reading.js";

// Encoding helpers.
export { base64Decode, base64Encode } from "./base64.js";
export {
  Reader,
  concatBytes,
  constantTimeEqual,
  crc24,
  crc24Bytes,
  hexToBytes,
  toHex,
  u16be,
  u32be,
} from "./bytes.js";
export { systemRandom, type RandomSource } from "./random.js";

// Passphrase KDF (SPEC.md §5, §6) — the vault is sealed under this.
export {
  ARGON2ID_PRESETS,
  DEFAULT_ARGON2ID_PRESET,
  MAX_ITERATIONS,
  MAX_MEMORY_KIB,
  VAULT_KEY_LENGTH,
  VAULT_SALT_LENGTH,
  argon2idPreset,
  customArgon2id,
  deriveVaultKey,
  deriveVaultKeyAsync,
  presetFromId,
  presetToId,
  validateArgon2id,
  type Argon2idInputs,
  type Argon2idParams,
  type Argon2idPreset,
} from "./passphrase.js";

// Address canonicalization (SPEC.md §4) — the identity binding input.
export {
  MAX_ADDRESS_LENGTH,
  MAX_LOCAL_PART_LENGTH,
  addressBytes,
  canonicalizeAddress,
  isValidAddress,
  normalizeAddress,
} from "./address.js";

// Per-contact protection policy (SPEC.md §4.6): the offer-post-quantum
// toggle, the permanent classical-only badge, and which one wins.
export {
  DEFAULT_OFFER_POST_QUANTUM,
  contactProtection,
  type ContactBadge,
  type ContactProtection,
  type ContactProtectionInput,
  type ProtectionMode,
} from "./contactpolicy.js";

// Encrypted-at-rest vault (SPEC.md §5 "Lock and storage", §6).
export {
  MAX_RECORD_ID_LENGTH,
  MAX_SECRET_LENGTH,
  MAX_VAULT_RECORDS,
  VAULT_HEADER_LENGTH,
  VAULT_MAGIC,
  VAULT_NONCE_LENGTH,
  VAULT_VERSION,
  openVault,
  readVaultHeader,
  sealVault,
  type OpenedVault,
  type VaultHeader,
  type VaultRecord,
  type VaultRecordKind,
} from "./vault.js";

// Key retention lifecycle (SPEC.md §6; issue #11 — keep by default,
// destruction is an explicit opt-in).
export {
  DEFAULT_RETENTION_POLICY,
  MAX_AUTO_BURN_DAYS,
  MIN_GRACE_PERIOD_DAYS,
  activeRecords,
  autoBurnAfter,
  burnDueKeys,
  burnRecord,
  dueForBurn,
  keepRetiredKeys,
  retireRecord,
  retiredKeyBurnDueAt,
  retiredRecords,
  usableRecords,
  type RetentionPolicy,
} from "./keystore.js";

// Rotation schedule and operation (SPEC.md §5 "Keys and rotation", §6).
export {
  DEFAULT_ROTATION_SETTINGS,
  ROTATION_INTERVALS,
  ROTATION_REMINDER_LEAD_DAYS,
  isRotationDue,
  isRotationReminderDue,
  nextRotationAt,
  rotateRecord,
  rotationReminderAt,
  validateRotationSettings,
  type KeyReplacement,
  type RotationInterval,
  type RotationSetting,
  type RotationSettings,
} from "./rotation.js";

// Vault lock state machine (SPEC.md §5 "Lock and storage").
export {
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_LOCK_SETTINGS,
  LOCKED,
  MAX_IDLE_TIMEOUT_MS,
  idleRemainingMs,
  lockIfIdle,
  recordActivity,
  unlockVault,
  validateLockSettings,
  type LockSettings,
  type LockStatus,
} from "./lock.js";

// Encrypted backup and restore (SPEC.md §4 "Gossip backup file", §5.1).
export {
  createBackup,
  parseBackup,
  restoreBackup,
  type BackupOptions,
} from "./backup.js";

// Panic wipe (SPEC.md §5 "Lock and storage", §5.1).
export {
  WIPED_LENGTH,
  WIPED_MAGIC,
  WIPED_VERSION,
  panicWipe,
  wipedVaultAt,
} from "./wipe.js";

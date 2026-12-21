/**
 * The settings profile: every §5 category in one validated object,
 * the three presets, and the export/import that moves a profile
 * between machines (SPEC.md §5; issue #8).
 *
 * This module is where the categories *meet*. Core owns each slice's
 * values and its fail-closed validator (§7.2), `@gossip/openpgp`
 * owns the algorithm registries the Cryptography category must not
 * offer values outside of, and this file owns the aggregate: the
 * rule for a missing slice, the two presets, the preset classifier,
 * and the export document.
 *
 * The rules, in one place:
 *
 * - **A missing slice is a default; a present slice must read.**
 *   Absence means "no preference" — a fresh profile, or an export
 *   from a build that predates the category. A slice that is present
 *   but unreadable means something wrote a value this build must not
 *   act on: that is `CryptoError`, never a fallback to the default,
 *   because the fallback is exactly what a tampered profile would
 *   ask for.
 * - **Unknown is refused everywhere**: an unknown category at the
 *   top level, an unknown property inside a slice, a value outside a
 *   closed set — all `CryptoError`, never clamped (§7.2).
 * - **The export document is stricter than its contents.** A file
 *   this build cannot read — not JSON, an unknown document property,
 *   a version that is not `1` — is `ParseError`, because it is
 *   *input*. A file whose *values* this build must not act on is
 *   `CryptoError`, because it is *configuration*. The two never
 *   blur, so "this file is from a newer Gossip" and "this file was
 *   tampered with" stay different answers.
 * - **Presets strengthen; they do not surprise.** Paranoid keeps the
 *   format (interoperability is the user's decision, not a
 *   preset's), keeps retired keys (destruction is an explicit
 *   opt-in — issue #11; a preset is never a destruction choice), and
 *   changes only what makes mail harder to weaken: rotate at 30
 *   days, no auto-accepted rotations, verification required before
 *   sending, a 5-minute lock, a 7-day index expiry, AEAD on the
 *   default format (with its gpg 2.4 caveat shown by the page), and
 *   the paranoid envelope suite. Everything else is Balanced.
 */

import {
  CryptoError,
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_COMPOSE_SETTINGS,
  DEFAULT_CONTACT_SETTINGS,
  DEFAULT_LOCK_SETTINGS,
  DEFAULT_PRIVACY_SETTINGS,
  DEFAULT_READING_MODE,
  DEFAULT_RENDERING_SETTINGS,
  DEFAULT_RETENTION_POLICY,
  DEFAULT_ROTATION_SETTINGS,
  DEFAULT_SEARCH_SETTINGS,
  DEFAULT_SUITE,
  ParseError,
  SUITES,
  autoBurnAfter,
  keepRetiredKeys,
  validateAppearanceSettings,
  validateComposeSettings,
  validateContactSettings,
  validateLockSettings,
  validatePrivacySettings,
  validateRenderingSettings,
  validateRotationSettings,
  validateSearchSettings,
  type AppearanceSettings,
  type ComposeSettings,
  type ContactSettings,
  type LockSettings,
  type MessageFormat,
  type PrivacySettings,
  type ReadingMode,
  type RenderingSettings,
  type RetentionPolicy,
  type RotationSettings,
  type SearchSettings,
} from "@gossip/core";
import {
  AEAD_ALGORITHMS,
  DEFAULT_KEY_ALGORITHM,
  DEFAULT_PROFILE,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  SYMMETRIC_ALGORITHMS,
  WRITABLE_COMPRESSION_ALGORITHMS,
  type AeadAlgorithm,
  type HashAlgorithm,
  type KeyAlgorithm,
  type SymmetricAlgorithm,
  type WritableCompressionAlgorithm,
} from "@gossip/openpgp";

/** Narrow to an object or fail closed (§7.2). */
function asObject(value: unknown, what: string): Record<string, unknown> {
  // Arrays are objects with index keys — and an *empty* one would
  // otherwise read as "no categories at all", i.e. the default
  // profile. Absence is a missing key, never a different type.
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new CryptoError(`${what} must be an object, got ${String(value)}`);
  }
  return value as Record<string, unknown>;
}

/** Refuse any property the defaults do not define (§7.2). */
function rejectUnknownKeys(
  object: Record<string, unknown>,
  defaults: object,
  what: string,
): void {
  const known = Object.keys(defaults);
  for (const key of Object.keys(object)) {
    if (!known.includes(key)) {
      throw new CryptoError(`unknown ${what} property ${JSON.stringify(key)}`);
    }
  }
}

/** A value from a closed string set, or `CryptoError`. */
function member<T extends string>(
  list: readonly T[],
  value: unknown,
  what: string,
): T {
  if (typeof value !== "string" || !(list as readonly string[]).includes(value)) {
    throw new CryptoError(`unknown ${what} ${String(value)}`);
  }
  return value as T;
}

// ---------------------------------------------------------------------------
// Cryptography (§5: format first, then only what that format supports)
// ---------------------------------------------------------------------------

/**
 * The OpenPGP category's values — exactly what `@gossip/openpgp` can
 * negotiate, validated against its registries rather than a list
 * duplicated here: an option the settings page cannot offer is one
 * the engine cannot honor.
 *
 * The gpg-compatibility caveats (AEAD needs a modern client, the
 * non-interoperable key types) are *labels* on these values, shown
 * by the settings page — the values themselves are the registry's.
 */
export interface OpenPgpPreferences {
  /** Symmetric cipher for the message body. */
  readonly cipher: SymmetricAlgorithm;
  /** Hash for signatures over the message. */
  readonly hash: HashAlgorithm;
  /** Compression inside the ciphertext. */
  readonly compression: WritableCompressionAlgorithm;
  /** AEAD (SEIPD v2) instead of the classic MDC+CFB packet. */
  readonly aead: boolean;
  /** AEAD algorithm; only meaningful when `aead` is on. */
  readonly aeadAlgorithm: AeadAlgorithm;
  /** Key type for newly generated identity keys. */
  readonly keyType: KeyAlgorithm;
}

/** The defaults: the §5 row, which is `DEFAULT_PROFILE` plus the default key type. */
export const DEFAULT_OPENPGP_PREFERENCES: Readonly<OpenPgpPreferences> =
  Object.freeze({
    cipher: DEFAULT_PROFILE.symmetric,
    hash: DEFAULT_PROFILE.hash,
    compression: DEFAULT_PROFILE.compression,
    aead: DEFAULT_PROFILE.aead,
    aeadAlgorithm: DEFAULT_PROFILE.aeadAlgorithm,
    keyType: DEFAULT_KEY_ALGORITHM,
  });

/**
 * Validate the Cryptography slice against the openpgp registries
 * (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, a non-boolean
 *   AEAD flag, or any algorithm outside the registry's closed set.
 */
export function validateOpenPgpPreferences(value: unknown): OpenPgpPreferences {
  const object = asObject(value, "openpgp preferences");
  rejectUnknownKeys(object, DEFAULT_OPENPGP_PREFERENCES, "openpgp preferences");
  const { cipher, hash, compression, aead, aeadAlgorithm, keyType } = object;
  if (typeof aead !== "boolean") {
    throw new CryptoError(`aead must be a boolean, got ${String(aead)}`);
  }
  return {
    cipher: member(SYMMETRIC_ALGORITHMS, cipher, "cipher"),
    hash: member(HASH_ALGORITHMS, hash, "hash"),
    compression: member(WRITABLE_COMPRESSION_ALGORITHMS, compression, "compression"),
    aead,
    aeadAlgorithm: member(AEAD_ALGORITHMS, aeadAlgorithm, "AEAD algorithm"),
    keyType: member(KEY_ALGORITHMS, keyType, "key type"),
  };
}

/**
 * The envelope category's values.
 *
 * The suite *is* the envelope's algorithm choice (§2): it names the
 * KEM, signature, AEAD, KDF, and padding bucket as one registered
 * bundle, so the settings page picks a suite and shows its KDF and
 * padding as the facts they are — picking those separately would
 * offer combinations no suite implements.
 */
export interface EnvelopePreferences {
  /** The registered suite's name (one of `SUITES`). */
  readonly suite: string;
}

/** The default envelope suite (§2). */
export const DEFAULT_ENVELOPE_PREFERENCES: Readonly<EnvelopePreferences> =
  Object.freeze({ suite: DEFAULT_SUITE.name });

/**
 * Validate the envelope slice (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, or a suite
 *   name no registry entry answers to.
 */
export function validateEnvelopePreferences(value: unknown): EnvelopePreferences {
  const object = asObject(value, "envelope preferences");
  rejectUnknownKeys(object, DEFAULT_ENVELOPE_PREFERENCES, "envelope preferences");
  const { suite } = object;
  if (typeof suite !== "string" || !SUITES.some((entry) => entry.name === suite)) {
    throw new CryptoError(`unknown envelope suite ${String(suite)}`);
  }
  return { suite };
}

// ---------------------------------------------------------------------------
// The aggregate
// ---------------------------------------------------------------------------

/** The whole profile: one field per §5 category. */
export interface GossipSettings {
  /** Which format outgoing mail uses (§2). */
  readonly format: MessageFormat;
  /** Cryptography — OpenPGP algorithm choices (§2, §5). */
  readonly openpgp: OpenPgpPreferences;
  /** Cryptography — envelope suite (§2, §5). */
  readonly envelope: EnvelopePreferences;
  /** Keys and rotation (§5, §6). */
  readonly rotation: RotationSettings;
  /** Retired keys: keep by default, destruction opt-in (§5, §6, issue #11). */
  readonly retired: RetentionPolicy;
  /** Contacts and trust (§5, §4.6). */
  readonly contacts: ContactSettings;
  /** Reading (§5, §7.5). */
  readonly reading: ReadingMode;
  /** Composing (§5, §7.6). */
  readonly compose: ComposeSettings;
  /** Rendering (§5). */
  readonly rendering: RenderingSettings;
  /** Lock and storage (§5, §5.1). */
  readonly lock: LockSettings;
  /** Search index (§5; M8 consumes it). */
  readonly search: SearchSettings;
  /** Appearance (§5). */
  readonly appearance: AppearanceSettings;
  /** Privacy (§5). */
  readonly privacy: PrivacySettings;
}

/**
 * Balanced — the default profile (§5): every slice's default, format
 * OpenPGP. Frozen so a settings page cannot rewrite the product's
 * posture at runtime.
 */
export const DEFAULT_SETTINGS: Readonly<GossipSettings> = Object.freeze({
  format: "openpgp",
  openpgp: DEFAULT_OPENPGP_PREFERENCES,
  envelope: DEFAULT_ENVELOPE_PREFERENCES,
  rotation: DEFAULT_ROTATION_SETTINGS,
  retired: DEFAULT_RETENTION_POLICY,
  contacts: DEFAULT_CONTACT_SETTINGS,
  reading: DEFAULT_READING_MODE,
  compose: DEFAULT_COMPOSE_SETTINGS,
  rendering: DEFAULT_RENDERING_SETTINGS,
  lock: DEFAULT_LOCK_SETTINGS,
  search: DEFAULT_SEARCH_SETTINGS,
  appearance: DEFAULT_APPEARANCE_SETTINGS,
  privacy: DEFAULT_PRIVACY_SETTINGS,
});

/**
 * Paranoid — Balanced plus only strengthening changes (§5):
 *
 * | category | change | why it is stronger |
 * | --- | --- | --- |
 * | envelope | `gossip-paranoid` suite | ML-KEM-1024 + ML-DSA-87 |
 * | openpgp | AEAD on | SEIPD v2 integrity (page shows the gpg 2.4 caveat) |
 * | rotation | 30 days | compromised keys age out sooner |
 * | contacts | no auto-accept rotations, verification required | no trust decision is made for you |
 * | lock | 5 minutes idle | shorter window of unlocked state |
 * | search | 7-day expiry | indexed material ages out sooner |
 *
 * What it deliberately does **not** change: the format (interop is
 * the user's call), retired-key retention (destruction is opt-in —
 * issue #11; no preset burns keys), zero logging, plain rendering
 * with inert links, and every fail-closed compose default.
 */
export const PARANOID_SETTINGS: Readonly<GossipSettings> =
  Object.freeze<GossipSettings>({
    ...DEFAULT_SETTINGS,
    openpgp: { ...DEFAULT_OPENPGP_PREFERENCES, aead: true },
    envelope: { suite: "gossip-paranoid" },
    rotation: { ...DEFAULT_ROTATION_SETTINGS, interval: 30 },
    contacts: {
      ...DEFAULT_CONTACT_SETTINGS,
      autoAcceptSignedRotations: false,
      requireVerificationBeforeSend: true,
    },
    lock: { idleTimeoutMs: 5 * 60_000 },
    search: { ...DEFAULT_SEARCH_SETTINGS, autoExpireDays: 7 },
  });

/** The presets the page offers; anything else is Custom (§5). */
export type SettingsPreset = "balanced" | "paranoid" | "custom";

/** Order-independent, type-faithful equality over JSON-shaped values. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "undefined";
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(
    ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
  );
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(",")}}`;
}

/**
 * Which preset a profile *is* — structurally, not by a stored label,
 * so a profile cannot claim to be Balanced while carrying Paranoid's
 * values (or a weakened value at all: any difference from both
 * frozen presets is Custom).
 */
export function presetOf(settings: GossipSettings): SettingsPreset {
  if (canonical(settings) === canonical(DEFAULT_SETTINGS)) return "balanced";
  if (canonical(settings) === canonical(PARANOID_SETTINGS)) return "paranoid";
  return "custom";
}

/** A message format this build speaks (§2). */
function readFormat(value: unknown): MessageFormat {
  if (value !== "openpgp" && value !== "gossip") {
    throw new CryptoError(`unknown message format ${String(value)}`);
  }
  return value;
}

/** A reading mode this build implements (§7.5). */
function readReadingMode(value: unknown): ReadingMode {
  if (value !== "banner" && value !== "auto-verified" && value !== "never") {
    throw new CryptoError(`unknown reading mode ${String(value)}`);
  }
  return value;
}

/**
 * Validate the retired-keys policy (§5 "Retired keys", §6, issue
 * #11): `keep` carries no timer, `autoBurn` carries exactly one and
 * it must be a whole number of days inside the grace-to-cap bounds
 * (`autoBurnAfter` enforces those), and no other mode exists.
 *
 * @throws {CryptoError} On anything else — a policy that could not
 *   be understood must not be run, because every path it affects is
 *   about destroying (or not destroying) key material.
 */
function validateRetired(value: unknown): RetentionPolicy {
  const object = asObject(value, "retired-key policy");
  if (object.mode === "keep") {
    if (Object.keys(object).length !== 1) {
      throw new CryptoError(
        `keep policy carries no timer, got ${JSON.stringify(Object.keys(object))}`,
      );
    }
    return keepRetiredKeys();
  }
  if (object.mode === "autoBurn") {
    rejectUnknownKeys(object, { mode: null, afterDays: null }, "auto-burn policy");
    // `autoBurnAfter` validates the delay itself: below the grace
    // period, above the cap, or not a whole number is CryptoError.
    return autoBurnAfter(object.afterDays as number);
  }
  throw new CryptoError(`unknown retired-key policy mode ${String(object.mode)}`);
}

/**
 * Validate a whole profile (§7.2).
 *
 * A missing category applies its default; a present category must
 * read — every slice through its own validator, the Cryptography
 * slices against the openpgp registries. An unknown category, an
 * unknown property inside a slice, or a value outside a closed set
 * is `CryptoError`, never a clamp.
 *
 * @throws {CryptoError} On anything it must not act on.
 */
export function validateSettings(input: unknown): GossipSettings {
  const object = asObject(input, "settings");
  rejectUnknownKeys(object, DEFAULT_SETTINGS, "settings");
  return {
    format:
      object.format === undefined
        ? DEFAULT_SETTINGS.format
        : readFormat(object.format),
    openpgp:
      object.openpgp === undefined
        ? DEFAULT_OPENPGP_PREFERENCES
        : validateOpenPgpPreferences(object.openpgp),
    envelope:
      object.envelope === undefined
        ? DEFAULT_ENVELOPE_PREFERENCES
        : validateEnvelopePreferences(object.envelope),
    rotation:
      object.rotation === undefined
        ? DEFAULT_ROTATION_SETTINGS
        : validateRotationSettings(object.rotation as RotationSettings),
    retired:
      object.retired === undefined
        ? DEFAULT_RETENTION_POLICY
        : validateRetired(object.retired),
    contacts:
      object.contacts === undefined
        ? DEFAULT_CONTACT_SETTINGS
        : validateContactSettings(object.contacts as ContactSettings),
    reading:
      object.reading === undefined
        ? DEFAULT_READING_MODE
        : readReadingMode(object.reading),
    compose:
      object.compose === undefined
        ? DEFAULT_COMPOSE_SETTINGS
        : validateComposeSettings(object.compose as ComposeSettings),
    rendering:
      object.rendering === undefined
        ? DEFAULT_RENDERING_SETTINGS
        : validateRenderingSettings(object.rendering),
    lock:
      object.lock === undefined
        ? DEFAULT_LOCK_SETTINGS
        : validateLockSettings(object.lock as LockSettings),
    search:
      object.search === undefined
        ? DEFAULT_SEARCH_SETTINGS
        : validateSearchSettings(object.search),
    appearance:
      object.appearance === undefined
        ? DEFAULT_APPEARANCE_SETTINGS
        : validateAppearanceSettings(object.appearance),
    privacy:
      object.privacy === undefined
        ? DEFAULT_PRIVACY_SETTINGS
        : validatePrivacySettings(object.privacy),
  };
}

// ---------------------------------------------------------------------------
// Export / import — moving a profile between machines (§5)
// ---------------------------------------------------------------------------

/** The only export version this build writes or reads. */
export const SETTINGS_EXPORT_VERSION = 1;

/**
 * Serialize a profile for transfer between machines (§5).
 *
 * The profile is validated first: this function refuses to *write*
 * a document it would refuse to read, so an export can never be the
 * vector for a value the importing build must not act on.
 *
 * @throws {CryptoError} If `settings` does not validate.
 */
export function exportSettings(settings: GossipSettings): string {
  const valid = validateSettings(settings);
  const document = { v: SETTINGS_EXPORT_VERSION, settings: valid };
  return `${JSON.stringify(document, null, 2)}\n`;
}

/**
 * Read an exported profile (§5).
 *
 * Document problems are `ParseError` — not JSON, an unknown
 * property, a version this build does not read: it is *input*, and
 * the answer is "this file is not one I can open". Value problems
 * are `CryptoError` — the file opened but its configuration is not
 * one this build will act on: the answer is "this file's settings
 * are not mine to run". The two classes never blur.
 *
 * @throws {ParseError} On the document: shape, properties, version.
 * @throws {CryptoError} On the values inside it.
 */
export function importSettings(text: string): GossipSettings {
  if (typeof text !== "string") {
    throw new ParseError("settings export needs text to read");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ParseError("settings export is not valid JSON");
  }
  const document = asDocumentObject(parsed);
  for (const key of Object.keys(document)) {
    if (key !== "settings" && key !== "v") {
      throw new ParseError(
        `unknown settings export property ${JSON.stringify(key)}`,
      );
    }
  }
  if (document.v !== SETTINGS_EXPORT_VERSION) {
    throw new ParseError(
      `unsupported settings export version ${String(document.v)} (this build reads ${SETTINGS_EXPORT_VERSION})`,
    );
  }
  if (document.settings === undefined) {
    throw new ParseError("settings export carries no settings");
  }
  return validateSettings(document.settings);
}

/** Document-level shape check — `ParseError`, because it is input. */
function asDocumentObject(parsed: unknown): Record<string, unknown> {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ParseError("settings export must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

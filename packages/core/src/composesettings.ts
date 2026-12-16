/**
 * Compose settings (SPEC.md §7.6).
 *
 * Four booleans the compose overlay reads before it does anything,
 * with the §7.2 rule applied verbatim: defaults are frozen, an
 * unknown property or a non-boolean value is `CryptoError` — never
 * clamped, never defaulted into a permissive answer. A gate that
 * reads garbage must not open.
 *
 * The defaults are the product's posture, spelled out so a reader of
 * the code does not have to infer it: subject encrypted, messages
 * signed, encryption offered to pinned recipients, and unpinned
 * recipients blocked. Every one of them is a *fail-closed* choice —
 * turning any off is the user's explicit act, and the settings
 * object records only what they chose.
 *
 * The `signature` flag carries an extra rule the validator does not
 * enforce alone (§7.6): sign-then-encrypt is unconditional, so a
 * message that is being encrypted with `signature: false` is refused
 * by {@link assertSignedWhenEncrypted} at the gate — the setting may
 * exist, but no path produces an unsigned encrypted message.
 */

import { CryptoError } from "./errors.js";

/** The compose settings (SPEC.md §7.6). */
export interface ComposeSettings {
  /** Fold the subject into the ciphertext; never into Gmail's field. */
  readonly encryptSubject: boolean;
  /** Sign the message — mandatory whenever the message is encrypted. */
  readonly signature: boolean;
  /** Offer encryption by default to pinned recipients. */
  readonly encryptByDefault: boolean;
  /** Block the send when any recipient has no pin. */
  readonly blockUnpinned: boolean;
}

/** The defaults — the fail-closed posture (SPEC.md §7.6). */
export const DEFAULT_COMPOSE_SETTINGS: Readonly<ComposeSettings> = Object.freeze({
  encryptSubject: true,
  signature: true,
  encryptByDefault: true,
  blockUnpinned: true,
});

/**
 * Validate compose settings, failing closed (§7.2).
 *
 * @throws {CryptoError} On a non-object, a non-boolean flag, or a
 *   property this build does not know — never clamped, never
 *   defaulted.
 */
export function validateComposeSettings(settings: ComposeSettings): ComposeSettings {
  if (settings === null || typeof settings !== "object") {
    throw new CryptoError(
      `compose settings must be an object, got ${String(settings)}`,
    );
  }
  const known = Object.keys(DEFAULT_COMPOSE_SETTINGS);
  for (const key of Object.keys(settings)) {
    if (!(known as readonly string[]).includes(key)) {
      throw new CryptoError(`unknown compose setting ${JSON.stringify(key)}`);
    }
  }
  for (const key of known) {
    const value = (settings as unknown as Record<string, unknown>)[key];
    if (typeof value !== "boolean") {
      throw new CryptoError(
        `compose setting ${JSON.stringify(key)} must be a boolean, got ${String(value)}`,
      );
    }
  }
  return settings;
}

/**
 * Refuse an unsigned encrypted message (SPEC.md §7.6, §2
 * always-on).
 *
 * The `signature` toggle may be switched off in the interface, but
 * sign-then-encrypt is not a preference: with encryption on, a false
 * signature setting is a contradiction the gate names rather than
 * resolves quietly in either direction.
 *
 * @param settings - the validated compose settings.
 * @param encrypting - whether this message is being encrypted.
 * @throws {CryptoError} If the message would be encrypted unsigned.
 */
export function assertSignedWhenEncrypted(
  settings: ComposeSettings,
  encrypting: boolean,
): void {
  if (encrypting && !settings.signature) {
    throw new CryptoError(
      "gossip: an encrypted message must be signed (SPEC.md §2, sign-then-encrypt " +
        "is unconditional) — turn the signature back on or do not encrypt",
    );
  }
}

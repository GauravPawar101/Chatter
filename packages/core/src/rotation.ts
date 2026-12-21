/**
 * Key rotation schedule and operation (SPEC.md §5 "Keys and rotation", §6;
 * issue #3).
 *
 * Three things live here:
 *
 * - **The schedule.** A key is due for rotation `interval` days after it was
 *   created: 30, 90 (default), or 180 days — or `manual`, which never comes
 *   due on its own. The expiry reminder fires {@link ROTATION_REMINDER_LEAD_DAYS}
 *   before that date so the user hears about it while there is still time.
 * - **The triggers.** Besides the interval, rotation can fire on a
 *   *key-change event* (setting `rotateOnKeyChange`, default on): if the
 *   user's own key material is observed to have changed from what was last
 *   known — a restored backup, a replaced vault, a clone — a fresh key is
 *   rotated in rather than letting the diverged state stand.
 * - **The operation.** {@link rotateRecord} installs a replacement key and
 *   *retires* the old one. It never deletes: under issue #11 the old secret
 *   stays in the vault so mail in flight still decrypts, and destruction
 *   remains the separate, opt-in burn path in `keystore.ts`.
 *
 * ## Error contract
 *
 * Schedule settings are security-relevant configuration — an interval that
 * silently parsed as `manual` would mean keys never rotate — so invalid
 * settings fail with {@link CryptoError}, mirroring the Argon2id cost
 * validation. Failures about the records being rotated (unknown id, rotating
 * a retired key, replacing a key with itself) are {@link ParseError}: the
 * caller's input is wrong for this operation.
 */

import { CryptoError, ParseError } from "./errors.js";
import type { VaultRecord } from "./vault.js";

/** One day in milliseconds. */
const DAY_MS = 86_400_000;

/** Rotation intervals the product offers, in days (SPEC.md §5). */
export type RotationInterval = 30 | 90 | 180;

/** An interval, or `manual` for "never rotate automatically". */
export type RotationSetting = RotationInterval | "manual";

/** The rotation configuration (SPEC.md §5 "Keys and rotation"). */
export interface RotationSettings {
  /** How often the schedule rotates a key, or `manual`. */
  readonly interval: RotationSetting;
  /** Remind the user before a key reaches its rotation date. */
  readonly expiryReminder: boolean;
  /** Rotate when a key-change event is observed on the user's own key. */
  readonly rotateOnKeyChange: boolean;
}

/** The intervals offered, so a settings page iterates the real values. */
export const ROTATION_INTERVALS: readonly RotationInterval[] = Object.freeze([
  30,
  90,
  180,
] as const);

/**
 * Defaults: rotate every 90 days, remind beforehand, rotate on a detected
 * key change.
 *
 * Both triggers default **on** because rotation is non-destructive under
 * issue #11 — the old key is retired and kept, so an automatic rotation
 * costs a new key and loses nothing. Frozen so a settings page cannot
 * rewrite the product's defaults at runtime.
 */
export const DEFAULT_ROTATION_SETTINGS: RotationSettings = Object.freeze({
  interval: 90,
  expiryReminder: true,
  rotateOnKeyChange: true,
} as const);

/**
 * Days before the rotation date that the expiry reminder fires.
 *
 * A week: long enough to notice, short enough that the reminder still
 * refers to the key actually in use when it appears.
 */
export const ROTATION_REMINDER_LEAD_DAYS = 7;

/**
 * Validate a rotation configuration, failing closed.
 *
 * @throws {CryptoError} On an unknown interval or non-boolean flags.
 */
export function validateRotationSettings(
  settings: RotationSettings,
): RotationSettings {
  if (settings === null || typeof settings !== "object") {
    throw new CryptoError(
      `rotation settings must be an object, got ${String(settings)}`,
    );
  }
  // A property this build does not know is corruption, not a
  // preference (§7.2) — the same refusal every other settings slice
  // already makes: clamping an unknown key away would let a bad
  // import pretend to be a profile.
  const knownKeys = Object.keys(DEFAULT_ROTATION_SETTINGS);
  for (const key of Object.keys(settings)) {
    if (!(knownKeys as readonly string[]).includes(key)) {
      throw new CryptoError(`unknown rotation setting ${JSON.stringify(key)}`);
    }
  }
  const { interval, expiryReminder, rotateOnKeyChange } = settings;
  const known =
    interval === "manual" ||
    (ROTATION_INTERVALS as readonly number[]).includes(interval);
  if (!known) {
    throw new CryptoError(
      `rotation interval must be one of ${ROTATION_INTERVALS.join(", ")} or "manual", got ${String(interval)}`,
    );
  }
  if (typeof expiryReminder !== "boolean") {
    throw new CryptoError(
      `expiryReminder must be a boolean, got ${String(expiryReminder)}`,
    );
  }
  if (typeof rotateOnKeyChange !== "boolean") {
    throw new CryptoError(
      `rotateOnKeyChange must be a boolean, got ${String(rotateOnKeyChange)}`,
    );
  }
  return settings;
}

/** Epoch ms at which a key created at `createdAt` is due, or null if manual. */
export function nextRotationAt(
  createdAt: number,
  settings: RotationSettings,
): number | null {
  // Validated here, not only by the settings page: an interval that never
  // passed validation must not quietly produce a schedule.
  validateRotationSettings(settings);
  if (settings.interval === "manual") return null;
  return createdAt + settings.interval * DAY_MS;
}

/** Whether the rotation schedule says `createdAt`'s key is due as of `now`. */
export function isRotationDue(
  createdAt: number,
  settings: RotationSettings,
  now: number,
): boolean {
  const dueAt = nextRotationAt(createdAt, settings);
  return dueAt !== null && now >= dueAt;
}

/** Epoch ms at which the expiry reminder fires, or null if manual. */
export function rotationReminderAt(
  createdAt: number,
  settings: RotationSettings,
): number | null {
  const dueAt = nextRotationAt(createdAt, settings);
  if (dueAt === null) return null;
  return dueAt - ROTATION_REMINDER_LEAD_DAYS * DAY_MS;
}

/**
 * Whether the expiry reminder is showing as of `now`.
 *
 * Stays true once due: a reminder that switched itself off because the due
 * date passed would hide the very key that most needs rotating.
 */
export function isRotationReminderDue(
  createdAt: number,
  settings: RotationSettings,
  now: number,
): boolean {
  const remindAt = rotationReminderAt(createdAt, settings);
  return remindAt !== null && now >= remindAt;
}

/** The replacement key a rotation installs. */
export interface KeyReplacement {
  /** New key id — must differ from the key being rotated. */
  readonly id: string;
  /** New key material; must be non-empty. */
  readonly secret: Uint8Array;
}

function requireWhen(now: number): number {
  // Same sentinel rule as the vault's encoder: 0 means "absent" on the way
  // back out, so it cannot be a real event time here either.
  if (!Number.isSafeInteger(now) || now < 1) {
    throw new ParseError(
      `time must be a positive integer (0 is reserved for "absent"), got ${now}`,
    );
  }
  return now;
}

/**
 * Install `replacement` as the new active key for `id` and retire the old
 * one, in one step.
 *
 * The old record keeps its secret byte-identical — mail encrypted to it
 * before rotation must still decrypt (SPEC.md §6) — and the new record
 * inherits the kind and the bound canonical address, because rotation
 * changes the key, not the identity it belongs to. The new record is
 * appended, so the vault's order reads oldest-first.
 *
 * @throws {ParseError} Unknown id, an unstorable `now`, a retired or burned
 *   record, an empty replacement secret, or a replacement with the same id —
 *   "rotating" a key to itself would mark the key retired while claiming to
 *   have installed a new one.
 */
export function rotateRecord(
  records: readonly VaultRecord[],
  id: string,
  replacement: KeyReplacement,
  now: number,
): readonly VaultRecord[] {
  requireWhen(now);
  const index = records.findIndex((candidate) => candidate.id === id);
  const record = records[index];
  if (record === undefined || index < 0) {
    throw new ParseError(`no vault record with id ${JSON.stringify(id)}`);
  }
  if (record.burnAt !== null) {
    throw new ParseError(`record ${JSON.stringify(id)} is burned; it cannot be rotated`);
  }
  if (record.retiredAt !== null) {
    throw new ParseError(
      `record ${JSON.stringify(id)} is already retired; rotate the active key`,
    );
  }
  if (replacement.id === record.id) {
    throw new ParseError("rotation must install a different key id");
  }
  if (typeof replacement.id !== "string" || replacement.id.length === 0) {
    throw new ParseError("replacement key id must be a non-empty string");
  }
  if (!(replacement.secret instanceof Uint8Array) || replacement.secret.length === 0) {
    throw new ParseError("replacement key secret must be a non-empty Uint8Array");
  }

  const retired: VaultRecord = { ...record, retiredAt: now };
  const installed: VaultRecord = {
    id: replacement.id,
    kind: record.kind,
    address: record.address,
    createdAt: now,
    retiredAt: null,
    burnAt: null,
    secret: replacement.secret,
  };

  return records.map((candidate, position) =>
    position === index ? retired : candidate,
  ).concat(installed);
}

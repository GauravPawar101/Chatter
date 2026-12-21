/**
 * Vault lock state machine (SPEC.md §5 "Lock and storage"; issue #3).
 *
 * Locking is *dropping the opened vault*: after a lock, nothing unlocked is
 * retained anywhere, and unlocking means running `openVault` again — the
 * passphrase is re-derived through Argon2id, not recovered from anywhere.
 * That is why the state here is timestamps only: {@link LockStatus} has no
 * field that could ever hold key material, so no serialization of it can
 * leak anything an attacker with the storage blob could use.
 *
 * Two rules the product promises (SPEC.md §5):
 *
 * - **Idle timeout, default 15 minutes.** After that long without recorded
 *   activity the vault locks itself. The bound (0–24 h) is validated in
 *   core: an idle timeout is security-relevant configuration, so a value
 *   that cannot be represented fails rather than clamping to something the
 *   user never chose.
 * - **Lock on browser close — always, not a setting.** Unlocked state is
 *   never written to storage, so it cannot survive the process. The
 *   extension implements this by persisting nothing; the state machine
 *   models it as `LOCKED` being the only state a fresh session starts in.
 *
 * ## Error contract
 *
 * Unreadable inputs fail closed: an invalid `now` on a session transition is
 * a {@link ParseError}, and a clock tick that cannot be read at all
 * (`lockIfIdle` with a non-integer `now`) *locks the vault* — a clock we do
 * not understand is treated as the worst case, never as "keep unlocked".
 * Invalid {@link LockSettings} are a {@link CryptoError}, matching the other
 * security-relevant settings validators.
 */

import { CryptoError, ParseError } from "./errors.js";

/** Default idle timeout: 15 minutes (SPEC.md §5). */
export const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60_000;

/**
 * Largest idle timeout: 24 hours.
 *
 * Beyond a day the setting is indistinguishable from "never lock while the
 * browser runs", which is not a promise this product makes.
 */
export const MAX_IDLE_TIMEOUT_MS = 24 * 60 * 60_000;

/** Lock configuration (SPEC.md §5 "Lock and storage"). */
export interface LockSettings {
  /** Milliseconds of inactivity before the vault locks itself. */
  readonly idleTimeoutMs: number;
}

/**
 * Defaults: lock after 15 minutes idle. Frozen so a settings page cannot
 * rewrite the product's default at runtime.
 */
export const DEFAULT_LOCK_SETTINGS: LockSettings = Object.freeze({
  idleTimeoutMs: DEFAULT_IDLE_TIMEOUT_MS,
} as const);

/**
 * Validate lock settings, failing closed.
 *
 * @throws {CryptoError} Not an object, not an integer, negative, or above
 *   {@link MAX_IDLE_TIMEOUT_MS}.
 */
export function validateLockSettings(settings: LockSettings): LockSettings {
  if (settings === null || typeof settings !== "object") {
    throw new CryptoError(`lock settings must be an object, got ${String(settings)}`);
  }
  // Unknown property = corruption, not a preference (§7.2) — the
  // refusal every other settings slice makes; an idle timeout that
  // arrived alongside a key this build does not know is not a
  // profile this build should run with.
  const known = Object.keys(DEFAULT_LOCK_SETTINGS);
  for (const key of Object.keys(settings)) {
    if (!(known as readonly string[]).includes(key)) {
      throw new CryptoError(`unknown lock setting ${JSON.stringify(key)}`);
    }
  }
  const { idleTimeoutMs } = settings;
  if (
    !Number.isSafeInteger(idleTimeoutMs) ||
    idleTimeoutMs < 0 ||
    idleTimeoutMs > MAX_IDLE_TIMEOUT_MS
  ) {
    throw new CryptoError(
      `idle timeout must be an integer in 0..${MAX_IDLE_TIMEOUT_MS} ms, got ${String(idleTimeoutMs)}`,
    );
  }
  return settings;
}

/**
 * Whether the vault is locked and, if so, since when.
 *
 * In-memory only — the extension never persists this. Contains no key
 * material by construction.
 */
export interface LockStatus {
  readonly locked: boolean;
  /** When the vault was unlocked (epoch ms), or null while locked. */
  readonly unlockedAt: number | null;
  /** Last recorded activity (epoch ms), or null while locked. */
  readonly lastActivityAt: number | null;
}

/**
 * The locked state — and the state every fresh session starts in, which is
 * what "lock on browser close" amounts to: nothing survives the process.
 */
export const LOCKED: LockStatus = Object.freeze({
  locked: true,
  unlockedAt: null,
  lastActivityAt: null,
} as const);

function requireWhen(now: number, what: string): number {
  // 0 is the "absent" sentinel in every timestamp this codebase stores
  // (see vault.ts), so a real event time cannot be epoch zero either.
  if (!Number.isSafeInteger(now) || now < 1) {
    throw new ParseError(
      `${what} must be a positive integer (0 is reserved for "absent"), got ${now}`,
    );
  }
  return now;
}

/** Start a session: the vault is unlocked at `now`. */
export function unlockVault(now: number): LockStatus {
  requireWhen(now, "unlock time");
  return { locked: false, unlockedAt: now, lastActivityAt: now };
}

/**
 * Record user activity at `now`.
 *
 * A no-op while locked: activity on a locked vault is not an error the event
 * handler should have to catch, and it must never *unlock* anything — only a
 * passphrase does that.
 *
 * @throws {ParseError} Unstorable `now` while unlocked.
 */
export function recordActivity(status: LockStatus, now: number): LockStatus {
  if (status.locked) return status;
  requireWhen(now, "activity time");
  return { ...status, lastActivityAt: now };
}

/**
 * Lock the vault if the idle timeout has passed as of `now`.
 *
 * Fail closed on a clock that cannot be trusted: a `now` that is not a
 * representable integer, or one that reads *before* the last recorded
 * activity (the clock ran backwards), cannot prove the user is here — so it
 * locks.
 *
 * @throws {CryptoError} Invalid settings.
 */
export function lockIfIdle(
  status: LockStatus,
  settings: LockSettings,
  now: number,
): LockStatus {
  validateLockSettings(settings);
  if (status.locked) return status;
  if (
    status.lastActivityAt === null ||
    !Number.isSafeInteger(now) ||
    now < status.lastActivityAt
  ) {
    // No recorded activity, an unreadable clock, or a clock that ran
    // backwards: none of them can prove the user is here, so all lock.
    return LOCKED;
  }
  return now - status.lastActivityAt >= settings.idleTimeoutMs
    ? LOCKED
    : status;
}

/**
 * Milliseconds until the idle lock fires, 0 once it has, or null while
 * locked — for the "locks in mm:ss" hint in the UI.
 *
 * @throws {CryptoError} Invalid settings.
 */
export function idleRemainingMs(
  status: LockStatus,
  settings: LockSettings,
  now: number,
): number | null {
  validateLockSettings(settings);
  if (status.locked || status.lastActivityAt === null) return null;
  const remaining = settings.idleTimeoutMs - (now - status.lastActivityAt);
  return remaining > 0 ? remaining : 0;
}

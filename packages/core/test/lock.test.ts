/**
 * Vault lock state machine (SPEC.md §5 "Lock and storage"; issue #3).
 *
 * What matters to a user's keys: the default is a real 15-minute timeout,
 * the state transitions are immutable (a stale reference cannot "unlock"
 * anything), activity never unlocks, and the failure directions are the
 * safe ones — an unreadable clock locks, it does not keep the vault open.
 *
 * The last test pins the structural claim the whole design rests on: the
 * status object has nowhere to put key material.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_LOCK_SETTINGS,
  LOCKED,
  MAX_IDLE_TIMEOUT_MS,
  ParseError,
  idleRemainingMs,
  lockIfIdle,
  recordActivity,
  unlockVault,
  validateLockSettings,
  type LockSettings,
  type LockStatus,
} from "../src/index";

const NOW = 1_734_000_000_000;
const MINUTE = 60_000;

const SHORT: LockSettings = { idleTimeoutMs: 5 * MINUTE };

describe("lock settings", () => {
  it("pins the documented default and bounds", () => {
    expect(DEFAULT_LOCK_SETTINGS).toEqual({ idleTimeoutMs: 15 * MINUTE });
    expect(DEFAULT_IDLE_TIMEOUT_MS).toBe(15 * MINUTE);
    expect(MAX_IDLE_TIMEOUT_MS).toBe(24 * 60 * MINUTE);
    expect(Object.isFrozen(DEFAULT_LOCK_SETTINGS)).toBe(true);
  });

  it("accepts 0 (lock at the first tick) up to the 24-hour bound", () => {
    expect(validateLockSettings({ idleTimeoutMs: 0 }).idleTimeoutMs).toBe(0);
    expect(
      validateLockSettings({ idleTimeoutMs: MAX_IDLE_TIMEOUT_MS }).idleTimeoutMs,
    ).toBe(MAX_IDLE_TIMEOUT_MS);
  });

  it.each([
    ["negative", -1],
    ["fractional", 1.5],
    ["NaN", Number.NaN],
    ["above the 24-hour bound", MAX_IDLE_TIMEOUT_MS + 1],
    ["a non-number", "15 minutes"],
  ] as const)("rejects an idle timeout of %s", (_label, idleTimeoutMs) => {
    expect(() =>
      validateLockSettings({ idleTimeoutMs: idleTimeoutMs as never }),
    ).toThrow(CryptoError);
  });

  it("rejects a non-object", () => {
    expect(() => validateLockSettings(null as never)).toThrow(CryptoError);
    expect(() => validateLockSettings(undefined as never)).toThrow(CryptoError);
  });

  it("rejects a property this build does not know (§7.2)", () => {
    expect(() =>
      validateLockSettings({
        idleTimeoutMs: 15 * MINUTE,
        autoLockOnBlur: true,
      } as never),
    ).toThrow(CryptoError);
  });
});

describe("session transitions", () => {
  it("starts unlocked, with both timestamps set", () => {
    const status = unlockVault(NOW);
    expect(status).toEqual({
      locked: false,
      unlockedAt: NOW,
      lastActivityAt: NOW,
    });
  });

  it("rejects an unstorable unlock or activity time", () => {
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => unlockVault(now)).toThrow(ParseError);
    }
    const unlocked = unlockVault(NOW);
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => recordActivity(unlocked, now)).toThrow(ParseError);
    }
  });

  it("records activity without moving the unlock time", () => {
    const unlocked = unlockVault(NOW);
    const active = recordActivity(unlocked, NOW + MINUTE);
    expect(active.unlockedAt).toBe(NOW);
    expect(active.lastActivityAt).toBe(NOW + MINUTE);
    expect(active.locked).toBe(false);
  });

  it("never unlocks through activity — activity on a locked vault is inert", () => {
    // Only a passphrase unlocks (openVault); a click, a timer, or a stale
    // event handler must not be able to change a locked state.
    const before = recordActivity(LOCKED, NOW);
    expect(before).toBe(LOCKED);
    expect(LOCKED.locked).toBe(true);
    expect(LOCKED.unlockedAt).toBeNull();
  });

  it("keeps transitions immutable, so a stale reference cannot reopen", () => {
    const unlocked = unlockVault(NOW);
    const stillOpen = lockIfIdle(unlocked, SHORT, NOW + 4 * MINUTE);
    const locked = lockIfIdle(unlocked, SHORT, NOW + 5 * MINUTE);

    expect(stillOpen).toBe(unlocked);
    expect(locked).toBe(LOCKED);
    // The reference the UI is holding did not change under it.
    expect(unlocked.locked).toBe(false);
  });
});

describe("idle locking", () => {
  it("locks exactly at the timeout, not a moment before", () => {
    const unlocked = unlockVault(NOW);
    const timeout = SHORT.idleTimeoutMs;

    expect(lockIfIdle(unlocked, SHORT, NOW + timeout - 1)).toBe(unlocked);
    expect(lockIfIdle(unlocked, SHORT, NOW + timeout)).toBe(LOCKED);
  });

  it("keeps locking after activity pushes the deadline out", () => {
    let status = unlockVault(NOW);
    status = recordActivity(status, NOW + 4 * MINUTE);
    // The deadline is measured from the *activity*, not the unlock.
    expect(lockIfIdle(status, SHORT, NOW + 5 * MINUTE)).toBe(status);
    expect(lockIfIdle(status, SHORT, NOW + 9 * MINUTE - 1)).toBe(status);
    expect(lockIfIdle(status, SHORT, NOW + 9 * MINUTE)).toBe(LOCKED);
  });

  it("locks immediately under a zero timeout", () => {
    const unlocked = unlockVault(NOW);
    expect(lockIfIdle(unlocked, { idleTimeoutMs: 0 }, NOW)).toBe(LOCKED);
  });

  it("is a no-op on an already locked vault", () => {
    expect(lockIfIdle(LOCKED, SHORT, NOW)).toBe(LOCKED);
  });

  it("locks on a clock it cannot trust — fail closed, never fail open", () => {
    const unlocked = unlockVault(NOW);
    // Unreadable (NaN, Infinity), fractional, negative, and a clock that
    // ran backwards before the unlock: none can prove recent activity.
    for (const now of [Number.NaN, Infinity, 1.5, -1, NOW - 1]) {
      expect(lockIfIdle(unlocked, SHORT, now)).toBe(LOCKED);
    }
  });

  it("rejects invalid settings rather than assuming a timeout", () => {
    const unlocked = unlockVault(NOW);
    const bad = { idleTimeoutMs: -1 };
    expect(() => lockIfIdle(unlocked, bad, NOW)).toThrow(CryptoError);
    expect(() => idleRemainingMs(unlocked, bad, NOW)).toThrow(CryptoError);
    expect(() => lockIfIdle(unlocked, null as never, NOW)).toThrow(CryptoError);
  });

  it("reports the remaining time for the UI hint", () => {
    const unlocked = unlockVault(NOW);
    expect(idleRemainingMs(unlocked, SHORT, NOW)).toBe(SHORT.idleTimeoutMs);
    expect(idleRemainingMs(unlocked, SHORT, NOW + 2 * MINUTE)).toBe(
      3 * MINUTE,
    );
    expect(idleRemainingMs(unlocked, SHORT, NOW + SHORT.idleTimeoutMs)).toBe(0);
    expect(idleRemainingMs(unlocked, SHORT, NOW + SHORT.idleTimeoutMs + 1)).toBe(
      0,
    );
    expect(idleRemainingMs(LOCKED, SHORT, NOW)).toBeNull();
  });
});

describe("the locked state carries nothing", () => {
  it("has exactly the three status fields — nowhere to put key material", () => {
    // The design claim: locking is dropping the opened vault, and this
    // object is all that remains. If a field ever appears here that could
    // hold a key, a derived passphrase, or a passphrase itself, this test
    // fails before anything can serialize it.
    expect(Object.keys(LOCKED).sort()).toEqual([
      "lastActivityAt",
      "locked",
      "unlockedAt",
    ]);
    expect(Object.isFrozen(LOCKED)).toBe(true);
    for (const value of Object.values(LOCKED)) {
      // Nothing here could hold a key: no strings, no objects, no buffers —
      // only booleans, timestamps, and null.
      const couldHoldMaterial =
        typeof value === "string" || (typeof value === "object" && value !== null);
      expect(couldHoldMaterial).toBe(false);
    }
  });
});

describe("lock properties", () => {
  const timestamp = fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 10_000 * MINUTE });
  const timeout = fc.integer({ min: 0, max: MAX_IDLE_TIMEOUT_MS });

  it("locks if and only if the idle time has passed", () => {
    fc.assert(
      fc.property(timestamp, timeout, fc.integer({ min: -100, max: 10_000 }), (unlockedAt, idleTimeoutMs, offsetMinutes) => {
        const settings: LockSettings = { idleTimeoutMs };
        const status: LockStatus = unlockVault(unlockedAt);
        const now = unlockedAt + offsetMinutes * MINUTE;
        // Mirrors lockIfIdle: backwards clock locks, otherwise lock exactly
        // when the idle time has elapsed.
        const expected =
          now < unlockedAt || now - unlockedAt >= idleTimeoutMs
            ? LOCKED
            : status;
        expect(lockIfIdle(status, settings, now)).toEqual(expected);
      }),
    );
  });

  it("an unlocked status never contains anything but booleans and timestamps", () => {
    fc.assert(
      fc.property(timestamp, (unlockedAt) => {
        const status = unlockVault(unlockedAt);
        for (const value of Object.values(status)) {
          const couldHoldMaterial =
            typeof value === "string" ||
            (typeof value === "object" && value !== null);
          expect(couldHoldMaterial).toBe(false);
        }
      }),
    );
  });
});

/**
 * Retention lifecycle (SPEC.md §6; issues #3, #11).
 *
 * Issue #11 inverts the original design: retired private keys are **kept by
 * default** and destruction is an explicit opt-in. The tests below pin both
 * directions of that rule — that nothing in the default path can destroy a
 * key, and that an opted-in burn really does destroy it (the bytes, not just
 * the reference) — plus the grace period that must survive either choice.
 *
 * Every test builds its own records: `burnRecord` zeroes secret bytes in
 * place on purpose, so a shared fixture would be silently destroyed by the
 * first test that burns it.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_RETENTION_POLICY,
  MAX_AUTO_BURN_DAYS,
  MIN_GRACE_PERIOD_DAYS,
  CryptoError,
  ParseError,
  activeRecords,
  autoBurnAfter,
  burnDueKeys,
  burnRecord,
  dueForBurn,
  keepRetiredKeys,
  openVault,
  retireRecord,
  retiredKeyBurnDueAt,
  retiredRecords,
  sealVault,
  usableRecords,
  type Argon2idParams,
  type RetentionPolicy,
  type VaultRecord,
} from "../src/index";
import { toHex } from "../src/bytes";

const NOW = 1_734_000_000_000;
const DAY = 86_400_000;
const FAST: Argon2idParams = {
  preset: "custom",
  memoryKiB: 64,
  iterations: 1,
  parallelism: 1,
};
const PASSPHRASE = "correct horse battery staple";

let sequence = 0;

/** A fresh active record; never reuse one across tests. */
function makeRecord(overrides: Partial<VaultRecord> = {}): VaultRecord {
  sequence += 1;
  return {
    id: `key-${sequence}`,
    kind: "encryption",
    address: null,
    createdAt: NOW - DAY,
    retiredAt: null,
    burnAt: null,
    secret: Uint8Array.of(0xde, 0xad, 0xbe, 0xef),
    ...overrides,
  };
}

describe("retention policy", () => {
  it("keeps retired keys by default, frozen so settings cannot rewrite it", () => {
    expect(DEFAULT_RETENTION_POLICY).toEqual({ mode: "keep" });
    expect(Object.isFrozen(DEFAULT_RETENTION_POLICY)).toBe(true);
    expect(keepRetiredKeys()).toEqual({ mode: "keep" });
  });

  it("accepts an auto-burn delay at or above the grace period", () => {
    for (const days of [
      MIN_GRACE_PERIOD_DAYS,
      MIN_GRACE_PERIOD_DAYS + 1,
      30,
      90,
      MAX_AUTO_BURN_DAYS,
    ]) {
      expect(autoBurnAfter(days)).toEqual({ mode: "autoBurn", afterDays: days });
    }
  });

  it.each([
    ["below the 14-day grace period", MIN_GRACE_PERIOD_DAYS - 1],
    ["zero", 0],
    ["negative", -1],
    ["fractional", 14.5],
    ["NaN", Number.NaN],
    ["infinite", Number.POSITIVE_INFINITY],
    ["above the cap", MAX_AUTO_BURN_DAYS + 1],
  ] as const)("rejects an auto-burn delay of %s", (_label, days) => {
    // A destruction timer below the grace period would strand in-flight
    // mail; clamping instead of rejecting would hide the misconfiguration.
    expect(() => autoBurnAfter(days)).toThrow(CryptoError);
  });
});

describe("retireRecord", () => {
  it("marks the key retired and leaves the secret byte-identical", () => {
    const record = makeRecord();
    const before = toHex(record.secret);
    const retired = retireRecord([record], record.id, NOW);

    expect(retired).toHaveLength(1);
    expect(retired[0]?.retiredAt).toBe(NOW);
    // The in-flight-mail property: rotation must not touch key material.
    expect(toHex(retired[0]?.secret ?? new Uint8Array())).toBe(before);
    expect(toHex(record.secret)).toBe(before);
  });

  it("is idempotent, so a retry cannot move the burn schedule", () => {
    const once = retireRecord([makeRecord({ id: "key-1" })], "key-1", NOW);
    const twice = retireRecord(once, "key-1", NOW + DAY);
    expect(twice).toBe(once);
    expect(twice[0]?.retiredAt).toBe(NOW);
  });

  it("leaves every other record untouched", () => {
    const active = makeRecord();
    const target = makeRecord();
    const retired = retireRecord([active, target], target.id, NOW);
    expect(retired[0]?.retiredAt).toBeNull();
    expect(retired[1]?.retiredAt).toBe(NOW);
  });

  it("rejects an unknown id and an unstorable time", () => {
    const records = [makeRecord({ id: "key-1" })];
    expect(() => retireRecord(records, "missing", NOW)).toThrow(ParseError);
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => retireRecord(records, "key-1", now)).toThrow(ParseError);
    }
  });
});

describe("burnRecord", () => {
  it("refuses to burn a key that was never retired", () => {
    // Destroying an active key would strand mail being written to it right
    // now; rotation is the only sanctioned path to a burnable key.
    const active = makeRecord();
    expect(() => burnRecord([active], active.id, NOW)).toThrow(ParseError);
    expect(toHex(active.secret)).toBe("deadbeef");
  });

  it("overwrites the secret bytes, not just the record field", () => {
    const record = makeRecord();
    const held = record.secret;
    const burned = burnRecord(
      retireRecord([record], record.id, NOW),
      record.id,
      NOW + DAY,
    );

    expect(burned[0]?.burnAt).toBe(NOW + DAY);
    expect(burned[0]?.retiredAt).toBe(NOW);
    expect(burned[0]?.secret).toHaveLength(0);
    // Irreversibility: the original array the caller held is zeroed, so the
    // key material cannot come back from a stale reference.
    expect(toHex(held)).toBe("00000000");
  });

  it("keeps the tombstone so the UI can report when the burn happened", () => {
    const record = makeRecord();
    const retired = retireRecord([record], record.id, NOW);
    const burned = burnRecord(retired, record.id, NOW + 7 * DAY);
    expect(burned[0]).toEqual({
      ...record,
      retiredAt: NOW,
      burnAt: NOW + 7 * DAY,
      secret: new Uint8Array(0),
    });
  });

  it("is idempotent, so a retried confirmation cannot fail halfway", () => {
    const retired = retireRecord([makeRecord({ id: "key-1" })], "key-1", NOW);
    const once = burnRecord(retired, "key-1", NOW + DAY);
    const twice = burnRecord(once, "key-1", NOW + 2 * DAY);
    expect(twice).toBe(once);
    expect(twice[0]?.burnAt).toBe(NOW + DAY);
  });

  it("rejects an unknown id and an unstorable time", () => {
    const retired = retireRecord([makeRecord({ id: "key-1" })], "key-1", NOW);
    expect(() => burnRecord(retired, "missing", NOW)).toThrow(ParseError);
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => burnRecord(retired, "key-1", now)).toThrow(ParseError);
    }
  });
});

describe("record views", () => {
  function fixture(): {
    active: VaultRecord;
    retired: VaultRecord;
    burned: VaultRecord;
    records: readonly VaultRecord[];
  } {
    const active = makeRecord();
    const retired = makeRecord();
    const burned = makeRecord();
    const withRetired = retireRecord([active, retired, burned], retired.id, NOW);
    const withBurned = burnRecord(
      retireRecord(withRetired, burned.id, NOW),
      burned.id,
      NOW,
    );
    return { active, retired, burned, records: withBurned };
  }

  it("partitions records into active, retired, and burned", () => {
    const { active, retired, records } = fixture();
    expect(activeRecords(records).map((r) => r.id)).toEqual([active.id]);
    expect(retiredRecords(records).map((r) => r.id)).toEqual([retired.id]);
  });

  it("keeps retired keys usable but never a burned one", () => {
    const { active, retired, records } = fixture();
    const usable = usableRecords(records);
    expect(usable.map((r) => r.id)).toEqual([active.id, retired.id]);
    // The default policy's promise: a retired key still decrypts, forever.
    expect(usable.map((r) => r.id)).toContain(retired.id);
  });
});

describe("auto-burn schedule", () => {
  function retiredAt(daysAgo: number): readonly VaultRecord[] {
    return retireRecord([makeRecord({ id: "key-1" })], "key-1", NOW - daysAgo * DAY);
  }

  it("never burns anything under the default keep policy", () => {
    const records = retiredAt(0);
    expect(dueForBurn(records, NOW + 10_000 * DAY, DEFAULT_RETENTION_POLICY)).toEqual([]);
    // Same reference back: no work, no destruction, no chance of a diff.
    expect(
      burnDueKeys(records, NOW + 10_000 * DAY, DEFAULT_RETENTION_POLICY),
    ).toBe(records);
  });

  it("burns only once the delay has elapsed — not a moment earlier", () => {
    const policy = autoBurnAfter(MIN_GRACE_PERIOD_DAYS);
    const records = retiredAt(0);

    // One millisecond before the deadline the key must survive: in-flight
    // mail has the full grace period, to the millisecond.
    expect(dueForBurn(records, NOW + 14 * DAY - 1, policy)).toEqual([]);
    expect(dueForBurn(records, NOW + 14 * DAY, policy)).toEqual(records);
  });

  it("never schedules an active or an already-burned key", () => {
    const policy = autoBurnAfter(MIN_GRACE_PERIOD_DAYS);
    const active = makeRecord();
    const burned = burnRecord(
      retireRecord([makeRecord({ id: "key-2" })], "key-2", NOW),
      "key-2",
      NOW,
    );

    expect(dueForBurn([active], NOW + 10_000 * DAY, policy)).toEqual([]);
    expect(dueForBurn(burned, NOW + 10_000 * DAY, policy)).toEqual([]);
    expect(retiredKeyBurnDueAt(active, policy)).toBeNull();
    expect(retiredKeyBurnDueAt(burned[0] as VaultRecord, policy)).toBeNull();
    expect(retiredKeyBurnDueAt(burned[0] as VaultRecord, keepRetiredKeys())).toBeNull();
  });

  it("reports the exact deadline for a retired key", () => {
    const records = retiredAt(0);
    const policy = autoBurnAfter(30);
    expect(retiredKeyBurnDueAt(records[0] as VaultRecord, policy)).toBe(NOW + 30 * DAY);
    expect(retiredKeyBurnDueAt(records[0] as VaultRecord, keepRetiredKeys())).toBeNull();
  });

  it("burns what is due and only what is due", () => {
    const due = retireRecord([makeRecord({ id: "due" })], "due", NOW - 30 * DAY);
    const fresh = retireRecord([makeRecord({ id: "fresh" })], "fresh", NOW - DAY);
    const active = makeRecord();
    const policy = autoBurnAfter(14);

    const after = burnDueKeys([...due, ...fresh, active], NOW, policy);
    expect(after[0]?.burnAt).toBe(NOW);
    expect(after[0]?.secret).toHaveLength(0);
    expect(after[1]?.burnAt).toBeNull();
    expect(after[2]?.burnAt).toBeNull();
    expect(toHex(due[0]?.secret ?? new Uint8Array(1))).toBe("00000000");
    expect(toHex(active.secret)).toBe("deadbeef");
  });

  it("does not burn on an unstorable clock reading", () => {
    // A NaN `now` compares false against every deadline, so nothing is
    // due; the fail-safe direction is "burn nothing", never "burn now".
    const policy = autoBurnAfter(14);
    const records = retiredAt(0);
    expect(dueForBurn(records, Number.NaN, policy)).toEqual([]);
    expect(burnDueKeys(records, Number.NaN, policy)).toBe(records);
  });
});

describe("vault integration", () => {
  it("stores the burn as a tombstone with no secret, and keeps the rest", async () => {
    const kept = makeRecord();
    const retired = makeRecord();
    const doomed = makeRecord();

    let records: readonly VaultRecord[] = [kept, retired, doomed];
    records = retireRecord(records, retired.id, NOW);
    records = retireRecord(records, doomed.id, NOW);
    records = burnRecord(records, doomed.id, NOW + DAY);

    const blob = await sealVault(records, { passphrase: PASSPHRASE, params: FAST });
    const opened = await openVault(blob, PASSPHRASE);

    expect(opened.records).toHaveLength(3);
    expect(opened.records[2]?.burnAt).toBe(NOW + DAY);
    expect(opened.records[2]?.secret).toHaveLength(0);
    expect(toHex(opened.records[0]?.secret ?? new Uint8Array())).toBe("deadbeef");
    expect(toHex(opened.records[1]?.secret ?? new Uint8Array())).toBe("deadbeef");
    expect(usableRecords(opened.records).map((r) => r.id)).toEqual([
      kept.id,
      retired.id,
    ]);
  });
});

describe("lifecycle properties", () => {
  const record = fc.record({
    id: fc.stringMatching(/^[0-9a-f]{8,64}$/),
    kind: fc.constantFrom<"identity" | "encryption">("identity", "encryption"),
    address: fc.constantFrom<string | null>(null, "johndoe@gmail.com"),
    createdAt: fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 10_000 * DAY }),
    secret: fc.uint8Array({ minLength: 1, maxLength: 64 }),
  });

  it("burning always removes every byte of key material", async () => {
    await fc.assert(
      fc.asyncProperty(
        record,
        fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 1 }),
        async (generated, when): Promise<void> => {
          const active = { ...generated, retiredAt: null, burnAt: null };
          const retired = retireRecord([active], active.id, when)[0];
          expect(retired).toBeDefined();
          if (retired === undefined) return;

          const held = retired.secret;
          const burned = burnRecord([retired], active.id, when)[0];
          expect(burned).toBeDefined();
          if (burned === undefined) return;

          expect(burned.secret).toHaveLength(0);
          expect(burned.burnAt).toBe(when);
          expect(held.every((byte) => byte === 0)).toBe(true);

          // And the tombstone survives the vault round-trip.
          const blob = await sealVault([burned], {
            passphrase: PASSPHRASE,
            params: FAST,
          });
          const opened = await openVault(blob, PASSPHRASE);
          expect(opened.records[0]?.secret).toHaveLength(0);
          expect(opened.records[0]?.burnAt).toBe(when);
        },
      ),
    );
  });

  it("accepts exactly the auto-burn delays the product promises", () => {
    fc.assert(
      fc.property(fc.integer({ min: -100, max: 10_000 }), (days) => {
        const valid =
          Number.isSafeInteger(days) &&
          days >= MIN_GRACE_PERIOD_DAYS &&
          days <= MAX_AUTO_BURN_DAYS;
        if (valid) {
          expect(autoBurnAfter(days)).toEqual({
            mode: "autoBurn",
            afterDays: days,
          });
        } else {
          expect(() => autoBurnAfter(days)).toThrow(CryptoError);
        }
      }),
    );
  });

  it("keeps every record that a keep policy ever saw", () => {
    // The default path is read-only with respect to destruction: no id, no
    // time, no input shape can make `keep` destroy a key.
    fc.assert(
      fc.property(
        fc.array(record, { minLength: 1, maxLength: 10 }),
        fc.integer({ min: 0, max: Number.MAX_SAFE_INTEGER }),
        (generated, when) => {
          const records: readonly VaultRecord[] = generated.map((r) => ({
            ...r,
            retiredAt: when,
            burnAt: null,
          }));
          const policy: RetentionPolicy = DEFAULT_RETENTION_POLICY;
          expect(dueForBurn(records, when + 10_000 * DAY, policy)).toEqual([]);
          expect(burnDueKeys(records, when + 10_000 * DAY, policy)).toBe(
            records,
          );
          for (const kept of usableRecords(records)) {
            expect(kept.secret.length).toBeGreaterThan(0);
          }
        },
      ),
    );
  });
});

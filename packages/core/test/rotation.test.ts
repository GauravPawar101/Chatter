/**
 * Rotation schedule and operation (SPEC.md §5, §6; issue #3).
 *
 * Two independent things are pinned: the *schedule* (when a key comes due,
 * when the reminder fires, and that `manual` never comes due at all) and the
 * *operation* (rotation installs a new key and retires the old one without
 * touching its secret — the property mail in flight depends on). Settings
 * that would silently change the schedule fail closed instead of being
 * clamped, because an interval that parses as "never" means keys stop
 * rotating.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_ROTATION_SETTINGS,
  ROTATION_INTERVALS,
  ROTATION_REMINDER_LEAD_DAYS,
  CryptoError,
  ParseError,
  activeRecords,
  isRotationDue,
  isRotationReminderDue,
  nextRotationAt,
  openVault,
  retireRecord,
  rotateRecord,
  rotationReminderAt,
  sealVault,
  usableRecords,
  validateRotationSettings,
  type Argon2idParams,
  type RotationSettings,
  type VaultRecord,
} from "../src/index";
import { toHex } from "../src/bytes";

const DAY = 86_400_000;
const NOW = 1_734_000_000_000;
const CREATED = NOW - 30 * DAY;
const FAST: Argon2idParams = {
  preset: "custom",
  memoryKiB: 64,
  iterations: 1,
  parallelism: 1,
};
const PASSPHRASE = "correct horse battery staple";

function settings(interval: RotationSettings["interval"]): RotationSettings {
  return { ...DEFAULT_ROTATION_SETTINGS, interval };
}

function makeRecord(overrides: Partial<VaultRecord> = {}): VaultRecord {
  return {
    id: "old-key",
    kind: "identity",
    address: "johndoe@gmail.com",
    createdAt: CREATED,
    retiredAt: null,
    burnAt: null,
    secret: Uint8Array.of(0xde, 0xad, 0xbe, 0xef),
    ...overrides,
  };
}

const REPLACEMENT = {
  id: "new-key",
  secret: Uint8Array.of(0x01, 0x02, 0x03, 0x04),
} as const;

describe("rotation settings", () => {
  it("pins the documented defaults, frozen", () => {
    // These appear in the settings UI and SPEC.md §5/§6: 90 days, remind
    // beforehand, rotate on a detected key change. Changing one is a
    // product decision, not a refactor.
    expect(DEFAULT_ROTATION_SETTINGS).toEqual({
      interval: 90,
      expiryReminder: true,
      rotateOnKeyChange: true,
    });
    expect(Object.isFrozen(DEFAULT_ROTATION_SETTINGS)).toBe(true);
    expect(ROTATION_INTERVALS).toEqual([30, 90, 180]);
    expect(Object.isFrozen(ROTATION_INTERVALS)).toBe(true);
    expect(ROTATION_REMINDER_LEAD_DAYS).toBe(7);
  });

  it("accepts every interval the product offers, manual included", () => {
    for (const interval of [...ROTATION_INTERVALS, "manual"] as const) {
      expect(validateRotationSettings(settings(interval)).interval).toBe(
        interval,
      );
    }
  });

  it.each([
    ["zero days", 0],
    ["an unoffered day count", 31],
    ["a year", 365],
    ["a non-number", "yearly"],
    ["NaN", Number.NaN],
  ] as const)("rejects an interval of %s", (_label, interval) => {
    expect(() =>
      validateRotationSettings({
        ...DEFAULT_ROTATION_SETTINGS,
        interval: interval as never,
      }),
    ).toThrow(CryptoError);
  });

  it("rejects non-boolean flags and a non-object", () => {
    expect(() =>
      validateRotationSettings({
        ...DEFAULT_ROTATION_SETTINGS,
        expiryReminder: "yes" as never,
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateRotationSettings({
        ...DEFAULT_ROTATION_SETTINGS,
        rotateOnKeyChange: 1 as never,
      }),
    ).toThrow(CryptoError);
    expect(() => validateRotationSettings(null as never)).toThrow(CryptoError);
    expect(() => validateRotationSettings(undefined as never)).toThrow(
      CryptoError,
    );
  });

  it("rejects a property this build does not know (§7.2)", () => {
    // Corrupt import, not a preference: an unknown key is refused
    // rather than dropped, so a bad profile cannot pass for a good
    // one with one field silently ignored.
    expect(() =>
      validateRotationSettings({
        ...DEFAULT_ROTATION_SETTINGS,
        rotateOnTuesday: true,
      } as never),
    ).toThrow(CryptoError);
  });
});

describe("rotation schedule", () => {
  it("comes due exactly one interval after the key was created", () => {
    expect(nextRotationAt(CREATED, settings(30))).toBe(CREATED + 30 * DAY);
    expect(nextRotationAt(CREATED, settings(90))).toBe(CREATED + 90 * DAY);
    expect(nextRotationAt(CREATED, settings(180))).toBe(CREATED + 180 * DAY);
  });

  it("never comes due under the manual setting", () => {
    // A manual schedule must not drift into "due" no matter how far the
    // clock runs — that would rotate a key the user chose to keep.
    expect(nextRotationAt(CREATED, settings("manual"))).toBeNull();
    expect(isRotationDue(CREATED, settings("manual"), NOW + 10_000 * DAY)).toBe(
      false,
    );
    expect(
      isRotationReminderDue(CREATED, settings("manual"), NOW + 10_000 * DAY),
    ).toBe(false);
    expect(rotationReminderAt(CREATED, settings("manual"))).toBeNull();
  });

  it("turns due at the boundary, not a moment before", () => {
    const due = CREATED + 90 * DAY;
    expect(isRotationDue(CREATED, settings(90), due - 1)).toBe(false);
    expect(isRotationDue(CREATED, settings(90), due)).toBe(true);
  });

  it("fires the expiry reminder a week before the due date", () => {
    const due = CREATED + 90 * DAY;
    expect(rotationReminderAt(CREATED, settings(90))).toBe(
      due - ROTATION_REMINDER_LEAD_DAYS * DAY,
    );
    const remindAt = due - 7 * DAY;
    expect(isRotationReminderDue(CREATED, settings(90), remindAt - 1)).toBe(
      false,
    );
    expect(isRotationReminderDue(CREATED, settings(90), remindAt)).toBe(true);
    // …and stays firing after the due date: a reminder that switched itself
    // off because rotation was overdue would hide the key that needs it.
    expect(isRotationReminderDue(CREATED, settings(90), due + DAY)).toBe(true);
  });

  it("refuses to build a schedule from settings that never validated", () => {
    const bad = { ...DEFAULT_ROTATION_SETTINGS, interval: 7 as never };
    expect(() => nextRotationAt(CREATED, bad)).toThrow(CryptoError);
    expect(() => isRotationDue(CREATED, bad, NOW)).toThrow(CryptoError);
    expect(() => rotationReminderAt(CREATED, bad)).toThrow(CryptoError);
    expect(() => isRotationReminderDue(CREATED, bad, NOW)).toThrow(CryptoError);
  });

  it("agrees with itself for every offered interval", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 200 * DAY }),
        fc.constantFrom(...(ROTATION_INTERVALS as readonly number[])),
        fc.integer({ min: -200, max: 400 }),
        (createdAt, interval, offsetDays) => {
          const config = settings(interval as 30 | 90 | 180);
          const now = createdAt + offsetDays * DAY;
          const dueAt = createdAt + interval * DAY;
          expect(nextRotationAt(createdAt, config)).toBe(dueAt);
          expect(isRotationDue(createdAt, config, now)).toBe(now >= dueAt);
          expect(rotationReminderAt(createdAt, config)).toBe(
            dueAt - ROTATION_REMINDER_LEAD_DAYS * DAY,
          );
        },
      ),
    );
  });
});

describe("rotateRecord", () => {
  it("installs the replacement and retires the old key intact", () => {
    const old = makeRecord();
    const rotated = rotateRecord([old], old.id, REPLACEMENT, NOW);

    expect(rotated).toHaveLength(2);
    const retired = rotated[0];
    const installed = rotated[1];
    expect(retired?.retiredAt).toBe(NOW);
    expect(installed?.id).toBe("new-key");
    expect(installed?.retiredAt).toBeNull();
    expect(installed?.burnAt).toBeNull();
    expect(installed?.createdAt).toBe(NOW);

    // Mail in flight: the old secret must be byte-identical, not merely
    // present.
    expect(toHex(retired?.secret ?? new Uint8Array())).toBe("deadbeef");
    expect(toHex(old.secret)).toBe("deadbeef");
  });

  it("carries the identity across: kind and bound address stay put", () => {
    // Rotation changes the key, not the identity it belongs to — a rotated
    // key must still be the key for johndoe@gmail.com.
    const old = makeRecord();
    const installed = rotateRecord([old], old.id, REPLACEMENT, NOW)[1];
    expect(installed?.kind).toBe("identity");
    expect(installed?.address).toBe("johndoe@gmail.com");
  });

  it("keeps the old record in place and appends the new one", () => {
    const other = makeRecord({ id: "other-key" });
    const old = makeRecord();
    const rotated = rotateRecord([other, old], old.id, REPLACEMENT, NOW);
    expect(rotated.map((r) => r.id)).toEqual(["other-key", "old-key", "new-key"]);
    expect(rotated[0]?.retiredAt).toBeNull();
  });

  it("supports rotating in a chain", () => {
    let records: readonly VaultRecord[] = [makeRecord()];
    records = rotateRecord(records, "old-key", REPLACEMENT, NOW);
    records = rotateRecord(records, "new-key", { id: "third-key", secret: Uint8Array.of(9) }, NOW + DAY);
    expect(records.map((r) => r.id)).toEqual(["old-key", "new-key", "third-key"]);
    expect(activeRecords(records).map((r) => r.id)).toEqual(["third-key"]);
    expect(records.filter((r) => r.retiredAt !== null)).toHaveLength(2);
  });

  it("refuses a rotation that would not change the key", () => {
    const old = makeRecord();
    // Rotating to the same id would retire the key while pretending a new
    // one was installed — the worst possible outcome for in-flight mail.
    expect(() =>
      rotateRecord([old], old.id, { ...REPLACEMENT, id: old.id }, NOW),
    ).toThrow(ParseError);
    expect(() => rotateRecord([old], old.id, { id: "", secret: REPLACEMENT.secret }, NOW)).toThrow(
      ParseError,
    );
    expect(() => rotateRecord([old], old.id, { id: "x", secret: new Uint8Array(0) }, NOW)).toThrow(
      ParseError,
    );
  });

  it("refuses to rotate a retired or burned key", () => {
    const retired = retireRecord([makeRecord()], "old-key", NOW);
    expect(() => rotateRecord(retired, "old-key", REPLACEMENT, NOW)).toThrow(
      ParseError,
    );

    const burned = [{ ...retired[0], burnAt: NOW + DAY } as VaultRecord];
    expect(() => rotateRecord(burned, "old-key", REPLACEMENT, NOW)).toThrow(
      ParseError,
    );
  });

  it("rejects an unknown id and an unstorable time", () => {
    const records = [makeRecord()];
    expect(() => rotateRecord(records, "missing", REPLACEMENT, NOW)).toThrow(
      ParseError,
    );
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => rotateRecord(records, "old-key", REPLACEMENT, now)).toThrow(
        ParseError,
      );
    }
  });

  it("never disturbs any other record", () => {
    const bystander = makeRecord({ id: "bystander", secret: Uint8Array.of(7) });
    const old = makeRecord();
    const rotated = rotateRecord([bystander, old], old.id, REPLACEMENT, NOW);
    expect(toHex(rotated[0]?.secret ?? new Uint8Array())).toBe("07");
    expect(rotated[0]?.retiredAt).toBeNull();
  });
});

describe("rotation and the vault", () => {
  it("round-trips a rotation: old key retired and readable, new key active", async () => {
    const old = makeRecord();
    const records = rotateRecord([old], old.id, REPLACEMENT, NOW);

    const blob = await sealVault(records, { passphrase: PASSPHRASE, params: FAST });
    const opened = await openVault(blob, PASSPHRASE);

    expect(opened.records).toHaveLength(2);
    expect(opened.records[0]?.id).toBe("old-key");
    expect(opened.records[0]?.retiredAt).toBe(NOW);
    expect(toHex(opened.records[0]?.secret ?? new Uint8Array())).toBe("deadbeef");
    expect(opened.records[1]?.id).toBe("new-key");
    expect(opened.records[1]?.retiredAt).toBeNull();

    // Both decrypt until the old one is burned — the retention promise
    // (issue #11) holds across a rotation.
    expect(usableRecords(opened.records)).toHaveLength(2);
  });
});

describe("rotation properties", () => {
  it("rotation retires without ever altering key material", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.stringMatching(/^[0-9a-f]{8,64}$/),
        fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 1 }),
        (secret, id, when) => {
          const old = makeRecord({ id, secret });
          const rotated = rotateRecord([old], id, REPLACEMENT, when);
          const retired = rotated[0];
          expect(retired).toBeDefined();
          if (retired === undefined) return;
          expect(toHex(retired.secret)).toBe(toHex(secret));
          expect(retired.retiredAt).toBe(when);
          expect(retired.burnAt).toBeNull();
          expect(rotated).toHaveLength(2);
          expect(rotated[1]?.secret).toBe(REPLACEMENT.secret);
        },
      ),
    );
  });
});

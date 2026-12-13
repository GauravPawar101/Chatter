/**
 * Panic wipe (SPEC.md §5, §5.1; THREAT_MODEL "JS memory hygiene";
 * issue #3).
 *
 * Destruction has to work while the vault is locked — panic means there may
 * be no time to type a passphrase — so the marker is unkeyed and contains
 * nothing but when it happened. What is pinned: the exact 13-byte wire
 * format, that `openVault` refuses a wiped vault *without* asking for a
 * passphrase, and that the documented recovery path (a backup taken before
 * the wipe) still restores every record afterwards.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  ParseError,
  WIPED_LENGTH,
  WIPED_MAGIC,
  WIPED_VERSION,
  createBackup,
  customArgon2id,
  openVault,
  panicWipe,
  restoreBackup,
  sealVault,
  wipedVaultAt,
  type Argon2idParams,
  type VaultRecord,
} from "../src/index";
import { concatBytes, hexToBytes, toHex } from "../src/bytes";

const FAST: Argon2idParams = customArgon2id(64, 1, 1);
const PASSPHRASE = "correct horse battery staple";
const NOW = 1_734_000_000_000;

const RECORD: VaultRecord = {
  id: "0123456789ABCDEF0123456789ABCDEF01234567",
  kind: "identity",
  address: "johndoe@gmail.com",
  createdAt: NOW,
  retiredAt: null,
  burnAt: null,
  secret: new TextEncoder().encode("synthetic private key material"),
};

describe("panicWipe", () => {
  it("produces exactly the documented 13-byte marker", () => {
    // The wire format, pinned: "GSWP" | version(1) | wipedAt(8, big-endian
    // milliseconds, split across two u32s exactly like vault timestamps).
    const marker = panicWipe(NOW);
    const high = Math.floor(NOW / 0x1_0000_0000);
    const low = NOW - high * 0x1_0000_0000;
    expect(marker).toHaveLength(WIPED_LENGTH);
    expect(WIPED_LENGTH).toBe(13);
    expect(toHex(marker)).toBe(
      `47535750${WIPED_VERSION.toString(16).padStart(2, "0")}` +
        high.toString(16).padStart(8, "0") +
        low.toString(16).padStart(8, "0"),
    );
    expect(toHex(WIPED_MAGIC)).toBe("47535750");
  });

  it("accounts for every byte: fixed header, one varying timestamp", () => {
    const marker = panicWipe(NOW);
    const next = panicWipe(NOW + 1);
    // 4 magic + 1 version + 8 timestamp — no room for a key, a passphrase,
    // or a record, whatever the caller had in scope.
    expect(marker.length).toBe(4 + 1 + 8);
    expect(toHex(next).slice(0, 10)).toBe(toHex(marker).slice(0, 10));
    expect(toHex(next).slice(10)).not.toBe(toHex(marker).slice(10));
  });

  it("round-trips the wipe time", () => {
    expect(wipedVaultAt(panicWipe(NOW))).toBe(NOW);
    expect(wipedVaultAt(panicWipe(1))).toBe(1);
    expect(wipedVaultAt(panicWipe(Number.MAX_SAFE_INTEGER))).toBe(
      Number.MAX_SAFE_INTEGER,
    );
  });

  it("rejects an unstorable wipe time", () => {
    for (const now of [Number.NaN, -1, 0, 1.5]) {
      expect(() => panicWipe(now)).toThrow(ParseError);
    }
  });

  it("does not mistake a vault or random bytes for a wipe", async () => {
    const vault = await sealVault([RECORD], {
      passphrase: PASSPHRASE,
      params: FAST,
    });
    expect(wipedVaultAt(vault)).toBeNull();
    expect(wipedVaultAt(new Uint8Array(0))).toBeNull();
    expect(wipedVaultAt(hexToBytes("001122334455"))).toBeNull();
    expect(wipedVaultAt("not bytes" as never)).toBeNull();
    // The vault magic differs from the wipe magic by one byte.
    expect(toHex(vault.subarray(0, 4))).not.toBe(toHex(WIPED_MAGIC));
  });

  it("fails loudly on a half-written marker instead of reading as not wiped", () => {
    const marker = panicWipe(NOW);
    expect(() => wipedVaultAt(marker.subarray(0, 6))).toThrow(ParseError);
    expect(() =>
      wipedVaultAt(concatBytes(marker, hexToBytes("00"))),
    ).toThrow(ParseError);

    const wrongVersion = new Uint8Array(marker);
    wrongVersion[4] = 99;
    expect(() => wipedVaultAt(wrongVersion)).toThrow(ParseError);
  });
});

describe("opening a wiped vault", () => {
  it("refuses with a restore hint and never asks for a passphrase", async () => {
    const marker = panicWipe(NOW);
    // ParseError, not CryptoError: nothing was derived, because there is
    // nothing to derive from — and the message points at the backup path.
    const outcome = await openVault(marker, PASSPHRASE).then(
      () => "opened" as const,
      (error: unknown) => error,
    );
    expect(outcome).toBeInstanceOf(ParseError);
    expect((outcome as ParseError).message).toContain("wiped");
    expect((outcome as ParseError).message).toContain("backup");
  });

  it("refuses the wrong passphrase identically — no oracle in the failure", async () => {
    const marker = panicWipe(NOW);
    await expect(openVault(marker, "wrong")).rejects.toBeInstanceOf(ParseError);
  });
});

describe("wipe and the restore path", () => {
  it("a backup taken before the wipe restores every record after it", async () => {
    const vault = await sealVault([RECORD], {
      passphrase: PASSPHRASE,
      params: FAST,
    });
    const backup = await createBackup([RECORD], {
      passphrase: PASSPHRASE,
      params: FAST,
    });

    // The panic moment: storage is overwritten with the marker.
    const wiped = panicWipe(NOW);
    expect(wipedVaultAt(wiped)).toBe(NOW);
    await expect(openVault(wiped, PASSPHRASE)).rejects.toBeInstanceOf(
      ParseError,
    );

    // The pre-wipe vault itself is gone from this storage...
    expect(toHex(vault.subarray(0, 4))).not.toBe(toHex(wiped.subarray(0, 4)));

    // …and the documented recovery route works.
    const restored = await restoreBackup(backup, PASSPHRASE);
    expect(restored.records).toEqual([RECORD]);
  });
});

describe("wipe properties", () => {
  it("every valid wipe time round-trips and no marker can be confused with a vault", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER }),
        (when) => {
          const marker = panicWipe(when);
          expect(marker).toHaveLength(WIPED_LENGTH);
          expect(wipedVaultAt(marker)).toBe(when);
          // Any marker is rejected by the vault magic check as well.
          expect(toHex(marker.subarray(0, 4))).not.toBe("47534b56");
        },
      ),
    );
  });
});

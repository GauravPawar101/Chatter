/**
 * Encrypted backup and restore (SPEC.md §4 "Gossip backup file", §5.1;
 * issue #3).
 *
 * The restore path is the user's only recovery route (THREAT_MODEL rules
 * out passphrase recovery), so what is pinned here is that a backup really
 * is the sealed vault — every record, byte for byte — and that every wrong
 * document fails *before* a derivation runs: a message armor block, random
 * text, or a well-armored non-vault are all ParseError, never a CryptoError
 * pretending to be a passphrase problem.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  ARMOR_BEGIN,
  BACKUP_ARMOR_BEGIN,
  BACKUP_ARMOR_END,
  CryptoError,
  ParseError,
  armor,
  createBackup,
  customArgon2id,
  parseBackup,
  restoreBackup,
  sealVault,
  type Argon2idParams,
  type VaultRecord,
} from "../src/index";
import { armorBlock, dearmor } from "../src/armor";
import { hexToBytes, toHex } from "../src/bytes";

const FAST: Argon2idParams = customArgon2id(64, 1, 1);
const PASSPHRASE = "correct horse battery staple";
const NOW = 1_734_000_000_000;

const RECORDS: readonly VaultRecord[] = [
  {
    id: "0123456789ABCDEF0123456789ABCDEF01234567",
    kind: "identity",
    address: "johndoe@gmail.com",
    createdAt: NOW,
    retiredAt: null,
    burnAt: null,
    secret: new TextEncoder().encode(
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic fixture\n",
    ),
  },
  {
    id: "retired-key",
    kind: "encryption",
    address: null,
    createdAt: NOW - 86_400_000,
    retiredAt: NOW,
    burnAt: null,
    secret: hexToBytes("cafebabe"),
  },
];

async function backup(records: readonly VaultRecord[] = RECORDS): Promise<string> {
  return createBackup(records, { passphrase: PASSPHRASE, params: FAST });
}

describe("createBackup", () => {
  it("produces a GOSSIP BACKUP armor block, not a message block", async () => {
    const text = await backup();
    expect(text.startsWith(`${BACKUP_ARMOR_BEGIN}\n`)).toBe(true);
    expect(text.trimEnd().endsWith(BACKUP_ARMOR_END)).toBe(true);
    // The delimiters differ from messages on purpose: a backup must not be
    // pasteable into a composer as mail, nor a message restorable as a key
    // file.
    expect(text).not.toContain(ARMOR_BEGIN);
    expect(text).not.toContain("BEGIN GOSSIP MESSAGE");
    expect(text).toContain("Version: 1");
  });

  it("round-trips every record through the full restore path", async () => {
    const restored = await restoreBackup(await backup(), PASSPHRASE);
    expect(restored.records).toHaveLength(2);
    expect(restored.records).toEqual(RECORDS);
    expect(toHex(restored.records[1]?.secret ?? new Uint8Array())).toBe(
      "cafebabe",
    );
  });

  it("round-trips an empty vault", async () => {
    const restored = await restoreBackup(await backup([]), PASSPHRASE);
    expect(restored.records).toEqual([]);
  });

  it("re-seals with a fresh salt, so two backups differ", async () => {
    const [first, second] = await Promise.all([backup(), backup()]);
    expect(first).not.toBe(second);
    expect(await restoreBackup(first, PASSPHRASE)).toEqual(
      await restoreBackup(second, PASSPHRASE),
    );
  });

  it("rejects the wrong passphrase with CryptoError", async () => {
    await expect(restoreBackup(await backup(), "wrong")).rejects.toBeInstanceOf(
      CryptoError,
    );
  });
});

describe("parseBackup", () => {
  it("rejects a message armor block — the kinds do not cross", async () => {
    const message = armor(hexToBytes("00112233"));
    expect(() => parseBackup(message)).toThrow(ParseError);
    expect(dearmor(message)).toEqual(hexToBytes("00112233"));
  });

  it("rejects non-armored and structurally broken documents", () => {
    for (const text of [
      "",
      "just some text",
      `${BACKUP_ARMOR_BEGIN}\nVersion: 1\n`,
      `${BACKUP_ARMOR_BEGIN}\n\nAAAA\n${BACKUP_ARMOR_END}`,
      `${BACKUP_ARMOR_BEGIN}\nVersion: 1\n\n!!!!\n${BACKUP_ARMOR_END}`,
      `${BACKUP_ARMOR_BEGIN}\nVersion: 1\n\nAAAA\n`,
    ]) {
      expect(() => parseBackup(text)).toThrow(ParseError);
    }
    expect(() => parseBackup(42 as never)).toThrow(ParseError);
  });

  it("rejects a well-armored document that is not a vault", async () => {
    // Armored correctly, delimiter right, body canonical — but the bytes
    // are not a vault. Must fail as a parse error, before any derivation.
    const notAVault = armorBlock(
      BACKUP_ARMOR_BEGIN,
      BACKUP_ARMOR_END,
      hexToBytes("deadbeef"),
      ["Version: 1"],
    );
    expect(() => parseBackup(notAVault)).toThrow(ParseError);
  });

  it("rejects hostile KDF parameters while parsing, not while deriving", async () => {
    // A structurally valid vault header claiming t = 65: the parse-time
    // bound check must fire here, so opening a backup file can never be
    // talked into an unbounded derivation.
    const blob = await sealVault(RECORDS, { passphrase: PASSPHRASE, params: FAST });
    const hostile = new Uint8Array(blob);
    hostile[13] = 65;
    const document = armorBlock(
      BACKUP_ARMOR_BEGIN,
      BACKUP_ARMOR_END,
      hostile,
      ["Version: 1"],
    );
    expect(() => parseBackup(document)).toThrow(ParseError);
  });

  it("reports a tampered body as a crypto failure", async () => {
    // Flip the last byte of the sealed blob (the tag): the header still
    // parses, so the failure can only come from authentication.
    const text = await backup();
    const blob = parseBackup(text);
    const tampered = new Uint8Array(blob);
    const last = tampered.length - 1;
    tampered[last] = (tampered[last] ?? 0) ^ 0x01;
    const document = armorBlock(
      BACKUP_ARMOR_BEGIN,
      BACKUP_ARMOR_END,
      tampered,
      ["Version: 1"],
    );
    await expect(restoreBackup(document, PASSPHRASE)).rejects.toBeInstanceOf(
      CryptoError,
    );
  });

  it("only ever throws ParseError for arbitrary text", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 512 }), async (text) => {
        const outcome = await restoreBackup(text, PASSPHRASE).then(
          () => "restored" as const,
          (error: unknown) => error,
        );
        if (outcome === "restored") {
          throw new Error("arbitrary text restored as a backup");
        }
        expect(outcome).toBeInstanceOf(ParseError);
      }),
    );
  });
});

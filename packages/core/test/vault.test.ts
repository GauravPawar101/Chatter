/**
 * The encrypted-at-rest vault (SPEC.md §5, §6; issues #3, #11).
 *
 * The properties under test are the ones a user's keys depend on: content
 * survives a seal/open round-trip, *nothing* else opens it, the cost
 * parameters travel with the blob rather than with the current setting, and
 * every rejection is the right typed error — ParseError for a malformed
 * blob, CryptoError for a wrong passphrase or a tampered one, never a bare
 * library exception.
 *
 * Derivations run with tiny custom costs so the suite stays fast; the
 * default preset itself is pinned by one test, and the KDF's correctness is
 * the RFC 9106 vector's job (`kat-argon2id.test.ts`).
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_ARGON2ID_PRESET,
  MAX_VAULT_RECORDS,
  ParseError,
  VAULT_HEADER_LENGTH,
  VAULT_MAGIC,
  VAULT_NONCE_LENGTH,
  VAULT_SALT_LENGTH,
  VAULT_VERSION,
  customArgon2id,
  deriveVaultKeyAsync,
  openVault,
  presetToId,
  readVaultHeader,
  sealVault,
  type Argon2idParams,
  type VaultRecord,
} from "../src/index";
import { XCHACHA20_POLY1305 } from "../src/aead";
import { concatBytes, hexToBytes, toHex, u16be, u32be } from "../src/bytes";

/** Cheap costs with the real shape; correctness of the KDF is the KAT's. */
const FAST: Argon2idParams = customArgon2id(64, 1, 1);
const PASSPHRASE = "correct horse battery staple";

const NOW = 1_734_000_000_000;

const IDENTITY: VaultRecord = {
  id: "0123456789ABCDEF0123456789ABCDEF01234567",
  kind: "identity",
  address: "johndoe@gmail.com",
  createdAt: NOW,
  retiredAt: null,
  burnAt: null,
  secret: new TextEncoder().encode(
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic fixture\n",
  ),
};

const RETIRED: VaultRecord = {
  id: "feedface",
  kind: "encryption",
  address: null,
  createdAt: NOW - 86_400_000,
  retiredAt: NOW,
  burnAt: null,
  secret: hexToBytes("cafebabe"),
};

async function seal(
  records: readonly VaultRecord[],
  params: Argon2idParams = FAST,
): Promise<Uint8Array> {
  return sealVault(records, { passphrase: PASSPHRASE, params });
}

/**
 * XOR one byte of a fixture in place.
 *
 * `bytes[i] ^= mask` reads the index first, which `noUncheckedIndexedAccess`
 * correctly refuses; the range check is explicit here because every call site
 * flips a byte at a fixed, deliberate offset.
 */
function flip(bytes: Uint8Array, index: number, mask = 0x01): void {
  const current = bytes[index];
  if (current === undefined) {
    throw new Error(`flip index ${index} out of range (length ${bytes.length})`);
  }
  bytes[index] = current ^ mask;
}

describe("sealVault / openVault", () => {
  it("round-trips every record field", async () => {
    const blob = await seal([IDENTITY, RETIRED]);
    const opened = await openVault(blob, PASSPHRASE);

    expect(opened.records).toHaveLength(2);
    expect(opened.records[0]).toEqual(IDENTITY);
    expect(opened.records[1]).toEqual(RETIRED);
    // The secret must come back byte-identical, not merely equal in length.
    expect(toHex(opened.records[0]?.secret ?? new Uint8Array())).toBe(
      toHex(IDENTITY.secret),
    );
  });

  it("round-trips an empty vault", async () => {
    const opened = await openVault(await seal([]), PASSPHRASE);
    expect(opened.records).toEqual([]);
  });

  it("defaults to the balanced preset and says so in the header", async () => {
    const blob = await sealVault([IDENTITY], { passphrase: PASSPHRASE });
    const header = readVaultHeader(blob);
    expect(header.params.preset).toBe(DEFAULT_ARGON2ID_PRESET);
    expect(header.version).toBe(VAULT_VERSION);
    expect(header.salt).toHaveLength(VAULT_SALT_LENGTH);
    expect(header.nonce).toHaveLength(VAULT_NONCE_LENGTH);

    const opened = await openVault(blob, PASSPHRASE);
    expect(opened.params.preset).toBe(DEFAULT_ARGON2ID_PRESET);
  });

  it("carries the sealing cost in the header, not the current setting", async () => {
    // SPEC.md §5: a vault sealed under one preset must open after the user
    // changes the preset, because the opener reads the parameters from the
    // blob rather than assuming today's configuration.
    const sealed = customArgon2id(4096, 3, 1);
    const blob = await seal([IDENTITY], sealed);
    expect(readVaultHeader(blob).params).toEqual(sealed);

    const opened = await openVault(blob, PASSPHRASE);
    expect(opened.params).toEqual(sealed);
    expect(opened.records[0]).toEqual(IDENTITY);
  });

  it("never reuses a salt or nonce across seals", async () => {
    const first = await seal([IDENTITY]);
    const second = await seal([IDENTITY]);
    expect(toHex(first)).not.toBe(toHex(second));

    const a = readVaultHeader(first);
    const b = readVaultHeader(second);
    expect(toHex(a.salt)).not.toBe(toHex(b.salt));
    expect(toHex(a.nonce)).not.toBe(toHex(b.nonce));

    // …while both still open to the same content.
    expect((await openVault(first, PASSPHRASE)).records).toEqual(
      (await openVault(second, PASSPHRASE)).records,
    );
  });

  it("opens with the right passphrase only", async () => {
    const blob = await seal([IDENTITY]);
    await expect(openVault(blob, "wrong passphrase")).rejects.toBeInstanceOf(
      CryptoError,
    );
    await expect(openVault(blob, "")).rejects.toBeInstanceOf(CryptoError);
  });

  it("reports a tampered ciphertext as a crypto failure", async () => {
    const blob = await seal([IDENTITY]);
    const tampered = new Uint8Array(blob);
    flip(tampered, tampered.length - 1);
    await expect(openVault(tampered, PASSPHRASE)).rejects.toBeInstanceOf(
      CryptoError,
    );
  });

  it("authenticates the header, so a downgraded cost cannot pass", async () => {
    const blob = await seal([IDENTITY]);

    // Flip a byte of the salt: structurally a perfect header, but it now
    // derives a different key — the header is bound as associated data.
    const movedSalt = new Uint8Array(blob);
    flip(movedSalt, 15);
    await expect(openVault(movedSalt, PASSPHRASE)).rejects.toBeInstanceOf(
      CryptoError,
    );

    // Patch the iterations field to a still-valid value (64): the header
    // parses, the derivation runs at the attacker's cost, and the tag fails.
    const relabelled = new Uint8Array(blob);
    const iterationsHigh = 10;
    expect(relabelled[iterationsHigh + 3]).toBe(1); // sealed with t=1
    relabelled[iterationsHigh + 3] = 64;
    await expect(openVault(relabelled, PASSPHRASE)).rejects.toBeInstanceOf(
      CryptoError,
    );
  });

  it("bounds the work a hostile header can demand", async () => {
    const blob = await seal([IDENTITY]);
    const hostile = new Uint8Array(blob);
    // t = 65 is above MAX_ITERATIONS: rejected while parsing, before a
    // single derivation block is computed.
    hostile[13] = 65;
    expect(() => readVaultHeader(hostile)).toThrow(ParseError);

    // p = 0 is equally invalid and equally cheap to reject.
    const zeroParallelism = new Uint8Array(blob);
    zeroParallelism[14] = 0;
    expect(() => readVaultHeader(zeroParallelism)).toThrow(ParseError);
  });
});

describe("readVaultHeader", () => {
  it("reads what sealVault wrote", async () => {
    const params = customArgon2id(1024, 2, 1);
    const blob = await seal([IDENTITY], params);
    const header = readVaultHeader(blob);
    expect(header.version).toBe(VAULT_VERSION);
    expect(header.params).toEqual(params);
    expect(header.salt).toHaveLength(VAULT_SALT_LENGTH);
    expect(header.nonce).toHaveLength(VAULT_NONCE_LENGTH);
    // The header is a prefix of the blob; the rest is ciphertext.
    expect(blob.length).toBeGreaterThan(VAULT_HEADER_LENGTH);
  });

  it.each([
    ["an empty blob", new Uint8Array(0)],
    ["random bytes", hexToBytes("00112233445566778899aabbccddeeff")],
    ["a truncated header", hexToBytes("47534b5601")],
  ])("rejects %s with ParseError", (_label, blob) => {
    expect(() => readVaultHeader(blob)).toThrow(ParseError);
  });

  it("rejects a bad magic, an unknown version, and an unknown preset", async () => {
    const blob = await seal([IDENTITY]);

    const badMagic = new Uint8Array(blob);
    flip(badMagic, 0, 0xff);
    expect(() => readVaultHeader(badMagic)).toThrow(ParseError);

    const badVersion = new Uint8Array(blob);
    badVersion[4] = 99;
    expect(() => readVaultHeader(badVersion)).toThrow(ParseError);

    const badPreset = new Uint8Array(blob);
    badPreset[5] = 42;
    expect(() => readVaultHeader(badPreset)).toThrow(ParseError);
  });

  it("rejects a truncated ciphertext", async () => {
    const blob = await seal([IDENTITY]);
    expect(() => readVaultHeader(blob.subarray(0, VAULT_HEADER_LENGTH + 4))).toThrow(
      ParseError,
    );
  });
});

describe("record validation at seal time", () => {
  const base = IDENTITY;

  it.each([
    ["a non-canonical address", { ...base, address: "John.Doe@gmail.com" }],
    ["an empty id", { ...base, id: "" }],
    ["an empty secret", { ...base, secret: new Uint8Array(0) }],
    ["a NaN timestamp", { ...base, createdAt: Number.NaN }],
    ["a negative timestamp", { ...base, retiredAt: -1 }],
    ["a zero timestamp", { ...base, createdAt: 0 }],
    ["an unknown kind", { ...base, kind: "session" as never }],
  ] as const)("rejects %s with ParseError", async (_label, bad) => {
    await expect(seal([bad])).rejects.toBeInstanceOf(ParseError);
  });

  it("accepts a canonical address and an absent one alike", async () => {
    const withAddress = await seal([IDENTITY]);
    const withoutAddress = await seal([{ ...IDENTITY, address: null }]);
    expect((await openVault(withAddress, PASSPHRASE)).records[0]?.address).toBe(
      "johndoe@gmail.com",
    );
    expect((await openVault(withoutAddress, PASSPHRASE)).records[0]?.address).toBe(
      null,
    );
  });

  it("refuses more records than the format allows", async () => {
    const tooMany: VaultRecord[] = Array.from(
      { length: MAX_VAULT_RECORDS + 1 },
      (_unused, index) => ({ ...RETIRED, id: `key-${index}` }),
    );
    await expect(seal(tooMany)).rejects.toBeInstanceOf(ParseError);
  });
});

describe("vault robustness", () => {
  it("throws only ParseError for arbitrary bytes", async () => {
    // The parser contract in miniature: whatever a hostile blob is, the
    // failure is typed. `opened` can only happen if random bytes forge the
    // magic, the version, the preset, and every KDF bound — which is the
    // point of failing closed everywhere else.
    await fc.assert(
      fc.asyncProperty(
        fc.uint8Array({ maxLength: 256 }),
        async (bytes): Promise<void> => {
          const outcome = await openVault(bytes, PASSPHRASE).then(
            () => "opened" as const,
            (error: unknown) => error,
          );
          if (outcome === "opened") {
            throw new Error("arbitrary bytes opened as a vault");
          }
          expect(outcome).toBeInstanceOf(ParseError);
        },
      ),
    );
  });

  it("round-trips generated records unchanged", async () => {
    // Burned records carry no secret (issue #11's tombstone invariant), so
    // the generator pairs burnAt with an empty secret instead of letting
    // fast-check invent the one combination sealVault must refuse.
    const record = fc
      .record({
        id: fc.stringMatching(/^[0-9a-f]{8,64}$/),
        kind: fc.constantFrom<"identity" | "encryption">("identity", "encryption"),
        address: fc.constantFrom<string | null>(null, "johndoe@gmail.com", "a.b@example.com"),
        createdAt: fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER }),
        retiredAt: fc.constantFrom<number | null>(null, NOW),
        burned: fc.boolean(),
        secret: fc.uint8Array({ minLength: 1, maxLength: 256 }),
      })
      .map(({ burned, secret, ...rest }) => ({
        ...rest,
        burnAt: burned ? NOW + 1 : null,
        secret: burned ? new Uint8Array(0) : secret,
      }));

    await fc.assert(
      fc.asyncProperty(record, async (generated): Promise<void> => {
        const blob = await seal([generated]);
        const opened = await openVault(blob, PASSPHRASE);
        expect(opened.records).toEqual([generated]);
      }),
    );
  });
});

describe("burned record tombstones (issue #11)", () => {
  const BURNED: VaultRecord = {
    id: "burned-key",
    kind: "encryption",
    address: null,
    createdAt: NOW - 86_400_000,
    retiredAt: NOW,
    burnAt: NOW + 86_400_000,
    secret: new Uint8Array(0),
  };

  it("round-trips a burned record as a tombstone with no secret", async () => {
    const blob = await seal([BURNED]);
    const opened = await openVault(blob, PASSPHRASE);
    expect(opened.records[0]).toEqual(BURNED);
    expect(opened.records[0]?.secret).toHaveLength(0);
    // The burn time is preserved so the UI can say when it happened.
    expect(opened.records[0]?.burnAt).toBe(BURNED.burnAt);
  });

  it("refuses to seal a burned record that still holds secret material", async () => {
    // The burn invariant at the seal boundary: burnAt set means the secret
    // must already be gone, or "burned" would be a lie the vault stores.
    await expect(
      seal([{ ...BURNED, secret: hexToBytes("cafebabe") }]),
    ).rejects.toBeInstanceOf(ParseError);
  });

  it("rejects a blob from a writer that violates the tombstone invariant", async () => {
    // sealVault cannot produce this blob, so it is forged: a structurally
    // perfect header and a valid authentication tag — only someone holding
    // the passphrase could make it — but a "burned" record that still
    // carries a secret. open must refuse it at the record layer instead of
    // handing back a destroyed key that still decrypts.
    const params = customArgon2id(64, 1, 1);
    const salt = new Uint8Array(VAULT_SALT_LENGTH).fill(0x77);
    const nonce = new Uint8Array(VAULT_NONCE_LENGTH).fill(0x88);

    const header = concatBytes(
      VAULT_MAGIC,
      Uint8Array.of(VAULT_VERSION, presetToId(params.preset)),
      u32be(params.memoryKiB),
      u32be(params.iterations),
      Uint8Array.of(params.parallelism),
      salt,
      nonce,
    );

    // The record layout exactly as encodeRecord writes it (SPEC.md §5.1):
    // idLen(2) id kind(1) addrLen(2) createdAt(8) retiredAt(8) burnAt(8)
    // secretLen(4) secret. Timestamps are 64-bit big-endian milliseconds.
    const id = new TextEncoder().encode("forged-key");
    const timestamp = (value: number): Uint8Array =>
      concatBytes(
        u32be(Math.floor(value / 0x1_0000_0000)),
        u32be(value % 0x1_0000_0000),
      );
    const record = concatBytes(
      u16be(id.length),
      id,
      Uint8Array.of(1), // kind: encryption
      u16be(0), // no address
      timestamp(NOW - 1),
      timestamp(NOW),
      timestamp(NOW + 1),
      u32be(4),
      Uint8Array.of(0xca, 0xfe, 0xba, 0xbe), // secret present while burned
    );

    const key = await deriveVaultKeyAsync(PASSPHRASE, salt, params);
    const forged = concatBytes(
      header,
      XCHACHA20_POLY1305.seal(key, nonce, header, concatBytes(u16be(1), record)),
    );
    key.fill(0);

    // The header itself is well-formed — the forgery is only detectable
    // after authentication, at the record layer.
    expect(() => readVaultHeader(forged)).not.toThrow();
    await expect(openVault(forged, PASSPHRASE)).rejects.toBeInstanceOf(
      ParseError,
    );
  });
});

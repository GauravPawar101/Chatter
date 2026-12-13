/**
 * Passphrase key derivation (SPEC.md §5, §6) — Gossip's own wrapper.
 *
 * Two things are tested that a round-trip alone would not catch: that every
 * input actually reaches Argon2id (a dropped option produces a *working*
 * key, just the wrong one), and that every rejection is a typed error rather
 * than a library exception escaping the contract.
 *
 * Derivations use tiny custom costs — the presets' real costs exist to slow
 * an attacker down, and paying them in CI would buy nothing. The preset
 * *values* are pinned instead, and the RFC vector in `kat-argon2id.test.ts`
 * proves the primitive itself.
 */

import { describe, expect, it } from "vitest";

import {
  ARGON2ID_PRESETS,
  DEFAULT_ARGON2ID_PRESET,
  MAX_MEMORY_KIB,
  VAULT_KEY_LENGTH,
  VAULT_SALT_LENGTH,
  argon2idPreset,
  customArgon2id,
  deriveVaultKey,
  deriveVaultKeyAsync,
  presetFromId,
  presetToId,
  validateArgon2id,
  CryptoError,
  ParseError,
  type Argon2idParams,
} from "../src/index";
import { toHex } from "../src/bytes";

/** Cheap parameters with the same *shape* the real presets have. */
const FAST_PARAMS: Argon2idParams = {
  preset: "custom",
  memoryKiB: 64,
  iterations: 1,
  parallelism: 1,
};

const SALT = new Uint8Array(16).fill(0xa5);

describe("preset table", () => {
  it("pins the documented costs", () => {
    // These numbers appear in the settings UI and in SPEC.md §5. Changing
    // one is a product decision about how expensive a guess must be, not a
    // refactor.
    expect(ARGON2ID_PRESETS.fast).toEqual({
      preset: "fast",
      memoryKiB: 8 * 1024,
      iterations: 1,
      parallelism: 1,
    });
    expect(ARGON2ID_PRESETS.balanced).toEqual({
      preset: "balanced",
      memoryKiB: 19 * 1024,
      iterations: 2,
      parallelism: 1,
    });
    expect(ARGON2ID_PRESETS.strong).toEqual({
      preset: "strong",
      memoryKiB: 64 * 1024,
      iterations: 3,
      parallelism: 1,
    });
    expect(ARGON2ID_PRESETS.paranoid).toEqual({
      preset: "paranoid",
      memoryKiB: 256 * 1024,
      iterations: 4,
      parallelism: 1,
    });
  });

  it("defaults a new vault to balanced", () => {
    expect(DEFAULT_ARGON2ID_PRESET).toBe("balanced");
    expect(argon2idPreset(DEFAULT_ARGON2ID_PRESET)).toEqual(
      ARGON2ID_PRESETS.balanced,
    );
  });

  it("orders the presets weakest-first", () => {
    const costs = ["fast", "balanced", "strong", "paranoid"] as const;
    for (let i = 1; i < costs.length; i += 1) {
      const previousName = costs[i - 1];
      const currentName = costs[i];
      if (previousName === undefined || currentName === undefined) continue;
      const previous = ARGON2ID_PRESETS[previousName];
      const current = ARGON2ID_PRESETS[currentName];
      expect(previous).toBeDefined();
      expect(current).toBeDefined();
      if (previous === undefined || current === undefined) continue;
      expect(previous.memoryKiB).toBeLessThan(current.memoryKiB);
      expect(previous.iterations).toBeLessThanOrEqual(current.iterations);
    }
  });

  it("is frozen, so a settings page cannot rewrite the costs at runtime", () => {
    expect(Object.isFrozen(ARGON2ID_PRESETS)).toBe(true);
    expect(Object.isFrozen(ARGON2ID_PRESETS.balanced)).toBe(true);
  });

  it("rejects an unknown preset name", () => {
    expect(() => argon2idPreset("tormented" as never)).toThrow(CryptoError);
  });
});

describe("preset header ids", () => {
  const presets = ["fast", "balanced", "strong", "paranoid", "custom"] as const;

  it.each(presets.map((p) => [p] as const))("round-trips %s", (preset) => {
    expect(presetFromId(presetToId(preset))).toBe(preset);
  });

  it("gives every preset a distinct id", () => {
    const ids = presets.map(presetToId);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("rejects an id the header may not carry", () => {
    // The id travels in the vault header; an unknown one means the blob was
    // not written by this build, which is a parse failure, not a crypto one.
    expect(() => presetFromId(-1)).toThrow(ParseError);
    expect(() => presetFromId(5)).toThrow(ParseError);
    expect(() => presetFromId(1.5)).toThrow(ParseError);
  });

  it("rejects a preset name it cannot encode", () => {
    expect(() => presetToId("someday" as never)).toThrow(ParseError);
  });
});

describe("custom cost parameters", () => {
  it("accepts parameters inside Argon2id's range", () => {
    expect(customArgon2id(1024, 2, 1)).toEqual({
      preset: "custom",
      memoryKiB: 1024,
      iterations: 2,
      parallelism: 1,
    });
  });

  it.each([
    ["memory below 8 × parallelism", { memoryKiB: 8, iterations: 1, parallelism: 2 }],
    ["memory above the 1 GiB cap", { memoryKiB: MAX_MEMORY_KIB + 1, iterations: 1, parallelism: 1 }],
    ["fractional memory", { memoryKiB: 64.5, iterations: 1, parallelism: 1 }],
    ["zero iterations", { memoryKiB: 64, iterations: 0, parallelism: 1 }],
    ["fractional iterations", { memoryKiB: 64, iterations: 1.5, parallelism: 1 }],
    ["zero parallelism", { memoryKiB: 64, iterations: 1, parallelism: 0 }],
    ["parallelism above 255", { memoryKiB: 64, iterations: 1, parallelism: 256 }],
    ["negative memory", { memoryKiB: -64, iterations: 1, parallelism: 1 }],
    ["iterations above the parse cap", { memoryKiB: 64, iterations: 65, parallelism: 1 }],
  ] as const)("rejects %s", (_label, bad) => {
    expect(() =>
      customArgon2id(bad.memoryKiB, bad.iterations, bad.parallelism),
    ).toThrow(CryptoError);
    expect(() => validateArgon2id({ preset: "custom", ...bad })).toThrow(
      CryptoError,
    );
  });
});

describe("deriveVaultKey", () => {
  it("is deterministic for the same inputs", () => {
    const a = deriveVaultKey("correct horse", SALT, FAST_PARAMS);
    const b = deriveVaultKey("correct horse", SALT, FAST_PARAMS);
    expect(toHex(a)).toBe(toHex(b));
  });

  it("produces a 32-byte key by default", () => {
    expect(VAULT_KEY_LENGTH).toBe(32);
    expect(VAULT_SALT_LENGTH).toBe(16);
    expect(deriveVaultKey("correct horse", SALT, FAST_PARAMS)).toHaveLength(32);
    expect(
      deriveVaultKey("correct horse", SALT, FAST_PARAMS, 64),
    ).toHaveLength(64);
  });

  it("changes with the passphrase, the salt, and every cost parameter", () => {
    // Each input must reach Argon2id. A wrapper that dropped one would still
    // produce a deterministic 32 bytes — just one derived from less than the
    // caller believes.
    const base = toHex(deriveVaultKey("correct horse", SALT, FAST_PARAMS));

    expect(toHex(deriveVaultKey("correct horsee", SALT, FAST_PARAMS))).not.toBe(base);
    expect(toHex(deriveVaultKey("correct horse", new Uint8Array(16).fill(0xa6), FAST_PARAMS))).not.toBe(base);
    expect(
      toHex(
        deriveVaultKey("correct horse", SALT, {
          ...FAST_PARAMS,
          memoryKiB: 128,
        }),
      ),
    ).not.toBe(base);
    expect(
      toHex(
        deriveVaultKey("correct horse", SALT, {
          ...FAST_PARAMS,
          iterations: 2,
        }),
      ),
    ).not.toBe(base);
    expect(
      toHex(
        deriveVaultKey("correct horse", SALT, {
          ...FAST_PARAMS,
          parallelism: 2,
        }),
      ),
    ).not.toBe(base);
  });

  it("binds the optional secret and context", () => {
    const base = toHex(deriveVaultKey("correct horse", SALT, FAST_PARAMS));
    const secret = toHex(
      deriveVaultKey("correct horse", SALT, FAST_PARAMS, VAULT_KEY_LENGTH, {
        secret: new Uint8Array(8).fill(3),
      }),
    );
    const context = toHex(
      deriveVaultKey("correct horse", SALT, FAST_PARAMS, VAULT_KEY_LENGTH, {
        context: new Uint8Array(12).fill(4),
      }),
    );
    expect(secret).not.toBe(base);
    expect(context).not.toBe(base);
    expect(secret).not.toBe(context);
  });

  it.each([
    ["an empty passphrase", () => deriveVaultKey("", SALT, FAST_PARAMS)],
    ["a non-string passphrase", () => deriveVaultKey(42 as never, SALT, FAST_PARAMS)],
    ["a salt shorter than 8 bytes", () => deriveVaultKey("x", new Uint8Array(7), FAST_PARAMS)],
    ["a non-array salt", () => deriveVaultKey("x", "salt" as never, FAST_PARAMS)],
    ["a key length below 4", () => deriveVaultKey("x", SALT, FAST_PARAMS, 3)],
    ["a fractional key length", () => deriveVaultKey("x", SALT, FAST_PARAMS, 32.5)],
    ["out-of-range costs", () => deriveVaultKey("x", SALT, { ...FAST_PARAMS, iterations: 0 })],
    ["a non-array secret", () =>
      deriveVaultKey("x", SALT, FAST_PARAMS, VAULT_KEY_LENGTH, {
        secret: "secret" as never,
      })],
    ["a non-array context", () =>
      deriveVaultKey("x", SALT, FAST_PARAMS, VAULT_KEY_LENGTH, {
        context: 12 as never,
      })],
  ] as const)("rejects %s with a typed error", (_label, run) => {
    expect(run).toThrow(CryptoError);
  });

  it("agrees with the async form byte for byte", async () => {
    const sync = deriveVaultKey("correct horse", SALT, FAST_PARAMS);
    const async = await deriveVaultKeyAsync("correct horse", SALT, FAST_PARAMS);
    expect(toHex(async)).toBe(toHex(sync));
  });

  it("rejects the same inputs asynchronously", async () => {
    await expect(deriveVaultKeyAsync("", SALT, FAST_PARAMS)).rejects.toBeInstanceOf(
      CryptoError,
    );
    await expect(
      deriveVaultKeyAsync("x", new Uint8Array(7), FAST_PARAMS),
    ).rejects.toBeInstanceOf(CryptoError);
  });
});

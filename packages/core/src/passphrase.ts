/**
 * Passphrase key derivation (SPEC.md §5, §6).
 *
 * The vault — and therefore every private key Gossip holds — is encrypted under
 * a key derived from the user's passphrase with **Argon2id** (RFC 9106),
 * chosen over PBKDF2 and scrypt because it is the memory-hard construction
 * with the best-reviewed ASIC resistance and a NIST selection.
 *
 * Cost is a named preset rather than a bare number so the setting can be
 * described in the UI ("Balanced") and so the parameters travel *with* the
 * encrypted blob: a vault sealed under "paranoid" still opens after the user
 * moves to "fast", because the memory/time cost is read from the header rather
 * than assumed from the current setting.
 *
 * Both a synchronous and an asynchronous entry point are provided. The async
 * one yields to the event loop during derivation, which matters in a Manifest V3
 * service worker where a two-second block can get the worker killed.
 */

import { argon2id, argon2idAsync } from "@noble/hashes/argon2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

import { CryptoError, ParseError } from "./errors.js";

/** Named cost presets, weakest first. */
export type Argon2idPreset = "fast" | "balanced" | "strong" | "paranoid" | "custom";

/** Argon2id cost parameters. `memoryKiB` is the `m` parameter in kibibytes. */
export interface Argon2idParams {
  readonly preset: Argon2idPreset;
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: number;
}

/**
 * The preset table.
 *
 * `balanced` follows OWASP's Argon2id recommendation (19 MiB, t=2, p=1), which
 * is the cheapest setting still considered a real defence against GPU attack.
 * `fast` is deliberately weaker and exists because a low-end machine that
 * cannot afford 350 ms will otherwise disable the lock entirely.
 */
export const ARGON2ID_PRESETS: Readonly<
  Record<Exclude<Argon2idPreset, "custom">, Argon2idParams>
> = Object.freeze({
  fast: Object.freeze({ preset: "fast", memoryKiB: 8 * 1024, iterations: 1, parallelism: 1 }),
  balanced: Object.freeze({
    preset: "balanced",
    memoryKiB: 19 * 1024,
    iterations: 2,
    parallelism: 1,
  }),
  strong: Object.freeze({
    preset: "strong",
    memoryKiB: 64 * 1024,
    iterations: 3,
    parallelism: 1,
  }),
  paranoid: Object.freeze({
    preset: "paranoid",
    memoryKiB: 256 * 1024,
    iterations: 4,
    parallelism: 1,
  }),
});

/**
 * Preset used for a new vault.
 *
 * Narrowed to the table's names on purpose: a new vault cannot default to
 * `custom`, because custom parameters have to be supplied by whoever chose
 * them — there is nothing sensible to default to.
 */
export const DEFAULT_ARGON2ID_PRESET: Exclude<Argon2idPreset, "custom"> = "balanced";

/** Bytes of derived vault key. */
export const VAULT_KEY_LENGTH = 32;

/** Bytes of Argon2id salt stored in a vault header. */
export const VAULT_SALT_LENGTH = 16;

/**
 * Optional Argon2id inputs (RFC 9106 §3.3, the `secret` and *associated data*
 * parameters).
 *
 * Neither is used by Gossip's default vault derivation. They are plumbed
 * through because Argon2id defines them as part of the function — a wrapper
 * that silently dropped them would be unable to reproduce the RFC's own
 * known-answer vector, and the vector is what proves the wrapper is wired to
 * the right primitive with the right options.
 */
export interface Argon2idInputs {
  /** Argon2id `secret` — mixed into initialization, before the password. */
  readonly secret?: Uint8Array;
  /** Argon2id associated data — bound into the tag, not hashed with the input. */
  readonly context?: Uint8Array;
}

/** Argon2id version written into every derivation (RFC 9106 `0x13`). */
const ARGON2ID_VERSION = 0x13;

/**
 * Upper bound on `memoryKiB`.
 *
 * noble's Argon2 caps its arena at 1 GiB by default; staying inside that means
 * a vault sealed on one machine can always be opened on another without the
 * opener having to guess a `maxmem`.
 */
export const MAX_MEMORY_KIB = 1024 * 1024;

/**
 * Upper bound on `iterations`.
 *
 * The cost parameters travel *in the vault header*, so opening a blob means
 * deriving with whatever the header claims — including a header written by
 * someone else, as in an imported backup. Memory is bounded by
 * {@link MAX_MEMORY_KIB}; this bounds time. 64 passes is far beyond any
 * legitimate preset (the strongest is 4) while still holding a hostile header
 * to a bounded, minutes-scale amount of work instead of an unbounded hang.
 */
export const MAX_ITERATIONS = 64;

/**
 * Build custom cost parameters.
 *
 * @throws {CryptoError} If any value is outside the range Argon2id allows.
 */
export function customArgon2id(
  memoryKiB: number,
  iterations: number,
  parallelism: number,
): Argon2idParams {
  const params: Argon2idParams = {
    preset: "custom",
    memoryKiB,
    iterations,
    parallelism,
  };
  validateArgon2id(params);
  return params;
}

/** Throw {@link CryptoError} unless the parameters are usable. */
export function validateArgon2id(params: Argon2idParams): void {
  const { memoryKiB, iterations, parallelism } = params;
  if (!Number.isSafeInteger(memoryKiB) || memoryKiB < 8 * parallelism) {
    throw new CryptoError(
      `Argon2id memory must be an integer of at least 8 * parallelism kibibytes, got ${memoryKiB}`,
    );
  }
  if (memoryKiB > MAX_MEMORY_KIB) {
    throw new CryptoError(
      `Argon2id memory ${memoryKiB} KiB exceeds the ${MAX_MEMORY_KIB} KiB maximum`,
    );
  }
  if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS) {
    throw new CryptoError(
      `Argon2id iterations must be an integer in 1..${MAX_ITERATIONS}, got ${iterations}`,
    );
  }
  if (!Number.isSafeInteger(parallelism) || parallelism < 1 || parallelism > 255) {
    throw new CryptoError(
      `Argon2id parallelism must be an integer in 1..255, got ${parallelism}`,
    );
  }
}

/** Look up a named preset; `custom` has no entry and must be supplied. */
export function argon2idPreset(name: Exclude<Argon2idPreset, "custom">): Argon2idParams {
  const params = ARGON2ID_PRESETS[name];
  if (params === undefined) {
    throw new CryptoError(`unknown Argon2id preset ${name}`);
  }
  return params;
}

function optionalBytes(value: Uint8Array | undefined, name: string): Uint8Array | undefined {
  if (value === undefined) return undefined;
  if (!(value instanceof Uint8Array)) {
    throw new CryptoError(`Argon2id ${name} must be a Uint8Array`);
  }
  return value;
}

function derive(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen: number,
  inputs?: Argon2idInputs,
): Uint8Array {
  if (typeof passphrase !== "string") {
    throw new CryptoError("passphrase must be a string");
  }
  if (passphrase.length === 0) {
    throw new CryptoError("passphrase must not be empty");
  }
  validateArgon2id(params);
  if (!Number.isSafeInteger(dkLen) || dkLen < 4) {
    throw new CryptoError(`vault key length must be an integer of at least 4, got ${dkLen}`);
  }
  if (!(salt instanceof Uint8Array) || salt.length < 8) {
    throw new CryptoError("Argon2id salt must be at least 8 bytes");
  }
  const secret = optionalBytes(inputs?.secret, "secret");
  const context = optionalBytes(inputs?.context, "context");
  return argon2id(utf8ToBytes(passphrase), salt, {
    t: params.iterations,
    m: params.memoryKiB,
    p: params.parallelism,
    dkLen,
    version: ARGON2ID_VERSION,
    ...(secret !== undefined ? { key: secret } : {}),
    ...(context !== undefined ? { personalization: context } : {}),
  });
}

/**
 * Derive the vault key from a passphrase.
 *
 * @throws {CryptoError} On empty passphrase or out-of-range parameters.
 */
export function deriveVaultKey(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen: number = VAULT_KEY_LENGTH,
  inputs?: Argon2idInputs,
): Uint8Array {
  return derive(passphrase, salt, params, dkLen, inputs);
}

/**
 * Async form of {@link deriveVaultKey}.
 *
 * Identical output; the underlying implementation yields to the event loop
 * between blocks so a background worker stays responsive.
 */
export async function deriveVaultKeyAsync(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen: number = VAULT_KEY_LENGTH,
  inputs?: Argon2idInputs,
): Promise<Uint8Array> {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new CryptoError("passphrase must be a non-empty string");
  }
  validateArgon2id(params);
  if (!Number.isSafeInteger(dkLen) || dkLen < 4) {
    throw new CryptoError(`vault key length must be an integer of at least 4, got ${dkLen}`);
  }
  if (!(salt instanceof Uint8Array) || salt.length < 8) {
    throw new CryptoError("Argon2id salt must be at least 8 bytes");
  }
  const secret = optionalBytes(inputs?.secret, "secret");
  const context = optionalBytes(inputs?.context, "context");
  return argon2idAsync(utf8ToBytes(passphrase), salt, {
    t: params.iterations,
    m: params.memoryKiB,
    p: params.parallelism,
    dkLen,
    version: ARGON2ID_VERSION,
    ...(secret !== undefined ? { key: secret } : {}),
    ...(context !== undefined ? { personalization: context } : {}),
  });
}

/**
 * Parse the preset byte stored in a vault header.
 *
 * @throws {ParseError} For an unrecognised id, which means the header was not
 *   written by this build.
 */
export function presetFromId(id: number): Argon2idPreset {
  switch (id) {
    case 0:
      return "fast";
    case 1:
      return "balanced";
    case 2:
      return "strong";
    case 3:
      return "paranoid";
    case 4:
      return "custom";
    default:
      throw new ParseError(`unknown Argon2id preset id ${id}`);
  }
}

/** Numeric id for a preset, as stored in a vault header. */
export function presetToId(preset: Argon2idPreset): number {
  switch (preset) {
    case "fast":
      return 0;
    case "balanced":
      return 1;
    case "strong":
      return 2;
    case "paranoid":
      return 3;
    case "custom":
      return 4;
    default:
      throw new ParseError(`unknown Argon2id preset ${String(preset)}`);
  }
}

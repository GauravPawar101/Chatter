/**
 * Retention lifecycle for private keys (SPEC.md §6; issues #3, #11).
 *
 * The product rule this module exists to enforce: **private keys are kept by
 * default and destruction is an explicit opt-in choice.** Rotation retires a
 * key — it does not delete one. Deleting happens only when the user picked an
 * auto-burn policy, or explicitly burns a retired key.
 *
 * ## What the operations do
 *
 * - {@link retireRecord} marks a key superseded. The secret is untouched, so
 *   mail already in flight still decrypts — that is the whole point of the
 *   grace period.
 * - {@link burnRecord} is the irreversible one: it *overwrites* the secret
 *   bytes with zeros and stores an empty secret under a `burnAt` tombstone.
 *   The tombstone survives so the UI can say "burned at T", while the key
 *   material does not.
 * - {@link burnDueKeys} applies an auto-burn policy on schedule. It can only
 *   ever burn records the policy allows, and the policy itself cannot be
 *   configured below the grace period ({@link MIN_GRACE_PERIOD_DAYS}).
 *
 * ## Error contract
 *
 * These functions take a records array, an id, and a time as *input*, so a
 * failure about that input — an unknown id, burning an active key, a
 * timestamp that cannot be stored — is a {@link ParseError}: the caller's
 * view of the vault is wrong for this operation, and the operation fails
 * closed rather than doing nothing quietly. A failure about the *policy* —
 * an auto-burn delay below the grace period — is a {@link CryptoError}, the
 * same class of security-relevant configuration parameter as the Argon2id
 * costs in `passphrase.ts`.
 */

import { CryptoError, ParseError } from "./errors.js";
import type { VaultRecord } from "./vault.js";

/** One day in milliseconds. */
const DAY_MS = 86_400_000;

/**
 * Minimum auto-burn delay, in days (SPEC.md §6: the grace period is at
 * least 14 days regardless of mode).
 *
 * This is what stops "auto-burn" from becoming "destroy keys early": a
 * policy that would burn a retired key sooner than the grace period is
 * rejected outright, so in-flight mail always has its window.
 */
export const MIN_GRACE_PERIOD_DAYS = 14;

/**
 * Largest auto-burn delay, in days. Beyond ten years an "auto" burn is a
 * keep-forever setting wearing a timer's clothes; the UI should offer keep
 * instead, and core refuses the confusing value.
 */
export const MAX_AUTO_BURN_DAYS = 3650;

/**
 * What happens to a retired private key (SPEC.md §5 "Retired keys", §6).
 *
 * - `keep` — the default: retired keys stay in the vault indefinitely.
 * - `autoBurn` — opt-in: retired keys are destroyed this many days after
 *   retirement. The delay is bounded by {@link MIN_GRACE_PERIOD_DAYS}.
 */
export type RetentionPolicy =
  | { readonly mode: "keep" }
  | { readonly mode: "autoBurn"; readonly afterDays: number };

/**
 * The default policy: keep retired keys.
 *
 * Frozen and a module constant because "keep by default" must not be
 * something a settings page can mutate into an auto-burn by accident.
 */
export const DEFAULT_RETENTION_POLICY: RetentionPolicy = Object.freeze({
  mode: "keep",
} as const);

/** Explicitly keep retired keys indefinitely — the default. */
export function keepRetiredKeys(): RetentionPolicy {
  return { mode: "keep" };
}

/**
 * Opt in to destroying retired keys `afterDays` after retirement.
 *
 * @param {number} afterDays Whole days, {@link MIN_GRACE_PERIOD_DAYS} to
 *   {@link MAX_AUTO_BURN_DAYS}.
 * @throws {CryptoError} Below the grace period, above the cap, or not a
 *   whole number — a misconfigured destruction timer is a security-relevant
 *   configuration error, so it fails closed instead of clamping.
 */
export function autoBurnAfter(afterDays: number): RetentionPolicy {
  if (
    !Number.isSafeInteger(afterDays) ||
    afterDays < MIN_GRACE_PERIOD_DAYS ||
    afterDays > MAX_AUTO_BURN_DAYS
  ) {
    throw new CryptoError(
      `auto-burn delay must be a whole number of days in ${MIN_GRACE_PERIOD_DAYS}..${MAX_AUTO_BURN_DAYS}, got ${afterDays}`,
    );
  }
  return { mode: "autoBurn", afterDays };
}

/** Records with no `retiredAt` — currently in use. */
export function activeRecords(
  records: readonly VaultRecord[],
): readonly VaultRecord[] {
  return records.filter((record) => record.retiredAt === null);
}

/** Records superseded by a rotation and not yet burned. */
export function retiredRecords(
  records: readonly VaultRecord[],
): readonly VaultRecord[] {
  return records.filter(
    (record) => record.retiredAt !== null && record.burnAt === null,
  );
}

/**
 * Records that can still decrypt mail: everything not burned.
 *
 * Retired-but-kept keys are included on purpose — under the default policy
 * they stay usable indefinitely, and even under auto-burn they remain usable
 * until the burn actually runs. Burn is what removes a key's ability to
 * decrypt, not the passage of the grace period.
 */
export function usableRecords(
  records: readonly VaultRecord[],
): readonly VaultRecord[] {
  return records.filter((record) => record.burnAt === null);
}

/** Epoch ms at which `record` becomes due for auto-burn, or null for never. */
export function retiredKeyBurnDueAt(
  record: VaultRecord,
  policy: RetentionPolicy,
): number | null {
  if (policy.mode !== "autoBurn") return null;
  // A record that was never retired is not on any burn schedule; the caller
  // (or a later burn attempt) would fail on it, and silently treating an
  // active key as "due" is exactly the direction that destroys keys early.
  if (record.retiredAt === null || record.burnAt !== null) return null;
  return record.retiredAt + policy.afterDays * DAY_MS;
}

function requireRecord(
  records: readonly VaultRecord[],
  id: string,
): VaultRecord {
  const record = records.find((candidate) => candidate.id === id);
  if (record === undefined) {
    throw new ParseError(`no vault record with id ${JSON.stringify(id)}`);
  }
  return record;
}

function requireWhen(now: number): number {
  // Same sentinel rule as the vault's encoder: a timestamp of 0 would come
  // back out of the vault as "absent", so it is rejected where it enters.
  if (!Number.isSafeInteger(now) || now < 1) {
    throw new ParseError(
      `time must be a positive integer (0 is reserved for "absent"), got ${now}`,
    );
  }
  return now;
}

/**
 * Mark a key superseded by a rotation, keeping its secret intact.
 *
 * Idempotent: retiring an already-retired record returns the list unchanged,
 * so a retry cannot shift the original retirement time (and with it the
 * auto-burn schedule) of a key that is already retired.
 *
 * @throws {ParseError} Unknown id or an unstorable `now`.
 */
export function retireRecord(
  records: readonly VaultRecord[],
  id: string,
  now: number,
): readonly VaultRecord[] {
  requireWhen(now);
  const record = requireRecord(records, id);
  if (record.retiredAt !== null) return records;
  return records.map((candidate) =>
    candidate.id === id ? { ...candidate, retiredAt: now } : candidate,
  );
}

/**
 * Destroy a retired key's secret — the manual, explicit burn (issue #11).
 *
 * The secret bytes are overwritten with zeros *in place* before the record is
 * replaced, so the material is gone even from the array the caller passed in;
 * the replacement record keeps only the `burnAt` tombstone. Idempotent: a
 * second burn of the same record is a no-op rather than an error, so a
 * retried confirmation dialog cannot fail halfway.
 *
 * @throws {ParseError} Unknown id, an unstorable `now`, or an attempt to
 *   burn a key that was never retired — destroying an *active* key would
 *   strand mail being written to it right now, and rotation is the only
 *   sanctioned path to a burnable key.
 */
export function burnRecord(
  records: readonly VaultRecord[],
  id: string,
  now: number,
): readonly VaultRecord[] {
  requireWhen(now);
  const record = requireRecord(records, id);
  if (record.burnAt !== null) return records;
  if (record.retiredAt === null) {
    throw new ParseError(
      `record ${JSON.stringify(id)} is still active; retire it before burning`,
    );
  }

  record.secret.fill(0);
  return records.map((candidate) =>
    candidate.id === id
      ? { ...candidate, burnAt: now, secret: new Uint8Array(0) }
      : candidate,
  );
}

/** Records the policy says are due for auto-burn as of `now`. */
export function dueForBurn(
  records: readonly VaultRecord[],
  now: number,
  policy: RetentionPolicy,
): readonly VaultRecord[] {
  if (policy.mode !== "autoBurn") return [];
  return records.filter((record) => {
    const dueAt = retiredKeyBurnDueAt(record, policy);
    return dueAt !== null && now >= dueAt;
  });
}

/**
 * Apply the auto-burn policy: destroy every retired key whose delay has
 * elapsed, leave everything else untouched.
 *
 * Under the default `keep` policy this returns the input unchanged — no
 * code path can destroy a key the user did not opt into destroying.
 *
 * @throws {ParseError} If `now` cannot be stored (only when a burn happens).
 */
export function burnDueKeys(
  records: readonly VaultRecord[],
  now: number,
  policy: RetentionPolicy,
): readonly VaultRecord[] {
  const due = dueForBurn(records, now, policy);
  if (due.length === 0) return records;
  requireWhen(now);
  let result = records;
  for (const record of due) {
    result = burnRecord(result, record.id, now);
  }
  return result;
}

/**
 * Panic wipe (SPEC.md §5 "Lock and storage", §5.1; THREAT_MODEL "JS memory
 * hygiene"; issue #3).
 *
 * Panic means the user may be under duress with no time to type a
 * passphrase, so the wipe needs **none**: it produces a fixed marker the
 * extension writes over the stored vault blob, destroying the ciphertext
 * that held every key. The marker is magic + version + timestamp — 13
 * bytes, structurally incapable of carrying key material.
 *
 * What core guarantees, and what the extension does with it:
 *
 * - {@link panicWipe} builds the marker; {@link wipedVaultAt} recognizes it.
 * - `openVault` refuses a wiped vault with a {@link ParseError} that points
 *   at the restore path — there is nothing left to open, and no passphrase
 *   is asked for because none is needed to *destroy*.
 * - Overwriting storage bytes and dropping in-memory records are the
 *   extension's side of the job (M7); a wiped vault can always be brought
 *   back from a backup file (`backup.ts`), which is the documented recovery
 *   path and the user's own responsibility.
 *
 * ## Error contract
 *
 * A marker with the wipe magic but a wrong length or version is a
 * {@link ParseError}: half a wipe marker means the storage is in a state
 * nobody intended, and that must surface loudly rather than read as "not
 * wiped".
 */

import { Reader, concatBytes, constantTimeEqual, u32be } from "./bytes.js";
import { ParseError } from "./errors.js";

/** Container magic for a wipe marker: `GSWP`. */
export const WIPED_MAGIC = Uint8Array.of(0x47, 0x53, 0x57, 0x50);

/** Format version written by this build and the only one it will read. */
export const WIPED_VERSION = 1;

/** Marker length: magic(4) + version(1) + wipedAt(8) = 13 bytes. */
export const WIPED_LENGTH = 13;

function requireWhen(now: number): number {
  if (!Number.isSafeInteger(now) || now < 1) {
    throw new ParseError(
      `wipe time must be a positive integer (0 is reserved for "absent"), got ${now}`,
    );
  }
  return now;
}

/**
 * Build the wipe marker to overwrite the stored vault with.
 *
 * Deliberately not sealed and not keyed: destruction must work while the
 * vault is locked, and the marker contains only when the wipe happened.
 *
 * @throws {ParseError} If `now` cannot be stored.
 */
export function panicWipe(now: number): Uint8Array {
  const when = requireWhen(now);
  const high = Math.floor(when / 0x1_0000_0000);
  const low = when - high * 0x1_0000_0000;
  return concatBytes(
    WIPED_MAGIC,
    Uint8Array.of(WIPED_VERSION),
    u32be(high),
    u32be(low),
  );
}

/**
 * When `blob` was wiped, or null if it is not a wipe marker.
 *
 * @throws {ParseError} If the blob carries the wipe magic but is not a
 *   well-formed marker of a version this build reads.
 */
export function wipedVaultAt(blob: Uint8Array): number | null {
  if (!(blob instanceof Uint8Array) || blob.length < WIPED_MAGIC.length) {
    return null;
  }
  if (!constantTimeEqual(blob.subarray(0, WIPED_MAGIC.length), WIPED_MAGIC)) {
    return null;
  }
  if (blob.length !== WIPED_LENGTH) {
    throw new ParseError(
      `wipe marker is corrupt: expected ${WIPED_LENGTH} bytes, found ${blob.length}`,
    );
  }
  const reader = new Reader(blob);
  reader.take(WIPED_MAGIC.length, "wipe magic");
  const version = reader.u8("wipe marker version");
  if (version !== WIPED_VERSION) {
    throw new ParseError(`unsupported wipe marker version ${version}`);
  }
  const high = reader.u32("wipe time");
  const low = reader.u32("wipe time");
  const when = high * 0x1_0000_0000 + low;
  if (!Number.isSafeInteger(when) || when < 1) {
    throw new ParseError("wipe marker has an unstorable timestamp");
  }
  return when;
}

/**
 * Email address normalization and canonicalization (SPEC.md §4, M4).
 *
 * The identity key is *bound* to an address, so two people who type the same
 * mailbox differently must end up with the same binding — otherwise a contact
 * who pins `John.Doe@gmail.com` will not recognize `johndoe@gmail.com`, and the
 * pin silently fails open.
 *
 * Gossip v1 is Gmail-only, so the Gmail rules apply: the local part is
 * case-insensitive, dots are ignored, and `+tag` is a sub-address. Those rules
 * hold for `@gmail.com` and `@googlemail.com` only — on a Google Workspace
 * domain dots are significant, and applying the rule there would merge two
 * different mailboxes into one identity.
 */

import { utf8ToBytes } from "@noble/hashes/utils.js";

import { ParseError } from "./errors.js";

/** RFC 5322 `dot-atom`, restricted to what Gmail actually accepts. */
const LOCAL_PART = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;

/** Domain labels: alphanumeric and hyphen, separated by dots, at least one dot. */
const DOMAIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

/** RFC 5321 total-length limit. */
export const MAX_ADDRESS_LENGTH = 254;

/** RFC 5321 local-part limit. */
export const MAX_LOCAL_PART_LENGTH = 64;

const GMAIL_DOMAINS = new Set(["gmail.com", "googlemail.com"]);

/**
 * Trim and lowercase an address, without applying Gmail's alias rules.
 *
 * @throws {ParseError} If the result is not a syntactically valid address.
 */
export function normalizeAddress(address: string): string {
  if (typeof address !== "string") {
    throw new ParseError("address must be a string");
  }
  const normalized = address.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > MAX_ADDRESS_LENGTH) {
    throw new ParseError(
      `address must be between 1 and ${MAX_ADDRESS_LENGTH} characters`,
    );
  }

  const at = normalized.indexOf("@");
  if (at <= 0 || at !== normalized.lastIndexOf("@")) {
    throw new ParseError("address must contain exactly one @");
  }
  const local = normalized.slice(0, at);
  const domain = normalized.slice(at + 1);

  if (local.length > MAX_LOCAL_PART_LENGTH) {
    throw new ParseError(
      `address local part exceeds ${MAX_LOCAL_PART_LENGTH} characters`,
    );
  }
  if (!LOCAL_PART.test(local)) {
    throw new ParseError(`address local part ${JSON.stringify(local)} is not valid`);
  }
  if (!DOMAIN.test(domain)) {
    throw new ParseError(`address domain ${JSON.stringify(domain)} is not valid`);
  }
  return normalized;
}

/**
 * Canonical form used to bind an identity: normalized, plus Gmail's
 * dot-stripping, `+tag` stripping, and `googlemail.com` → `gmail.com`.
 *
 * @throws {ParseError} If the address is not valid.
 */
export function canonicalizeAddress(address: string): string {
  const normalized = normalizeAddress(address);
  const at = normalized.lastIndexOf("@");
  const local = normalized.slice(0, at);
  const domain = normalized.slice(at + 1);

  if (!GMAIL_DOMAINS.has(domain)) {
    return normalized;
  }
  const plus = local.indexOf("+");
  const bare = (plus >= 0 ? local.slice(0, plus) : local).replace(/\./g, "");
  if (bare.length === 0) {
    throw new ParseError("address local part is empty after canonicalization");
  }
  return `${bare}@gmail.com`;
}

/** Whether {@link canonicalizeAddress} would accept `address`. */
export function isValidAddress(address: string): boolean {
  try {
    canonicalizeAddress(address);
    return true;
  } catch {
    return false;
  }
}

/** Canonical address as UTF-8 bytes — the identity binding input. */
export function addressBytes(address: string): Uint8Array {
  return utf8ToBytes(canonicalizeAddress(address));
}

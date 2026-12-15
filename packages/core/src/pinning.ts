/**
 * Contact pins and rotation acceptance (SPEC.md §7.2).
 *
 * A contact is a pin: the pair *(canonical address, key material)* plus a
 * `verified` flag only the user can set, by comparing fingerprints out of
 * the words/QR display (SPEC.md §7.3). An invite builds a pin; it never
 * grants one.
 *
 * This module is the one place that decides what an arriving invite does
 * to a pin, and it returns a *decision* instead of performing storage —
 * so the rule is a table that tests can walk, and the extension picks a
 * storage backend around it.
 *
 * The acceptance rule, made mechanical: an arriving invite's self-
 * signature verifies under the **pinned identity key** — the key the
 * user already pinned — so the new keys arrive with the identity's own
 * signature on them. That is the only condition under which a rotation
 * is accepted silently. Everything else that is not simply "same keys"
 * is a warning carrying no key material, because there is nothing to
 * store from an invite that failed, and nothing to pin from one whose
 * identity changed out from under the user.
 *
 * `receiveInvite` never throws for an invite *string* — malformed input
 * is a warning, not a crash — but it does throw when the caller hands it
 * a pin for a *different* address (`ParseError`) or invalid settings
 * (`CryptoError`), because those are caller bugs that must not be
 * papered over as warnings.
 */

import { canonicalizeAddress } from "./address.js";
import { CryptoError, ParseError, VerificationError } from "./errors.js";
import type { IdentityAlgorithm } from "./identity.js";
import {
  parseInvite,
  type ParsedInvite,
} from "./invite.js";

/** Why a pin exists: which import path put it there (SPEC.md §4.4, §4.5, §7.1). */
export type ContactSource =
  /** The user's own PGP key, installed through `importIdentityKey`. */
  | "own-pgp"
  /** A contact's PGP public key, imported through `importContactKey`. */
  | "pgp"
  /** A bundle-only contact, pinned from an invite (no PGP block). */
  | "invite"
  /** A PGP-only contact that later received a bundle through an invite. */
  | "invite-with-bundle";

/**
 * One pinned contact.
 *
 * The bundle and the PGP key are independent: either may be absent, and
 * a contact may start PGP-only (row 4, SPEC.md §4.5) and gain a bundle
 * later (SPEC.md §7.2). Both are what the pinning layer *stores* —
 * which of them an outgoing message is allowed to use is the separate
 * `contactProtection` policy (SPEC.md §4.6), not a property of the pin.
 */
export interface Contact {
  /** The contact's canonical mailbox (SPEC.md §4.1). */
  readonly address: string;
  /** Gossip bundle, or `null` for a PGP-only contact. */
  readonly bundle: {
    /** Identity algorithm whose key signs this contact's bundles. */
    readonly identityAlgorithm: IdentityAlgorithm;
    /** The contact's identity public key — what a rotation must be signed by. */
    readonly identityPublicKey: Uint8Array;
    /** Registered hybrid KEM component ID (SPEC.md §2). */
    readonly kemId: number;
    /** The contact's hybrid KEM public key. */
    readonly kemPublicKey: Uint8Array;
  } | null;
  /** Armored PGP public key, or `null` when none was imported. */
  readonly pgpPublicKey: string | null;
  /**
   * Whether the *user* has compared fingerprints out of band (SPEC.md
   * §7.3). Only the user can set this; no invite, rotation, or setting
   * changes it — except that it never survives an identity-key change.
   */
  readonly verified: boolean;
  /** How this pin came to exist (SPEC.md §4.4, §4.5, §7.1). */
  readonly source: ContactSource;
}

/**
 * What to do with an invite, given the pin it arrived for.
 *
 * - `pin` — no pin yet: first contact, TOFU, stored unverified.
 * - `unchanged` — the same keys as the pin; a re-send is not an event.
 * - `accept` — a rotation signed by the pinned identity key, auto-accept
 *   on: store the new keys, `verified` unchanged.
 * - `warn` — anything else: store nothing, tell the user.
 */
export type InviteDecision =
  | { readonly action: "pin"; readonly contact: Contact }
  | { readonly action: "unchanged"; readonly contact: Contact }
  | { readonly action: "accept"; readonly contact: Contact }
  | {
      readonly action: "warn";
      /**
       * Always `null`: a warning carries no key material — there is
       * nothing to store from an invite that failed, and nothing to pin
       * from one whose identity changed (SPEC.md §7.2).
       */
      readonly contact: null;
      readonly reason: WarnReason;
      /** Parsed fields, when the invite was well formed — for display only. */
      readonly invite: ParsedInvite | null;
    };

/** Why an invite was refused; the UI shows these to the user (SPEC.md §7.2). */
export type WarnReason =
  /** The invite's self-signature does not verify under any key involved. */
  | "not-identity-signed"
  /** The identity key is not the pinned one — `verified` cannot survive this. */
  | "identity-changed"
  /** The invite is malformed, or names an unregistered algorithm. */
  | "malformed"
  /** A valid rotation, but auto-accept is off — the user must confirm. */
  | "auto-accept-off";

/** Contact and trust settings (SPEC.md §5, "Contacts and trust"). */
export interface ContactSettings {
  /** Accept rotations signed by the pinned identity key without asking. */
  readonly autoAcceptSignedRotations: boolean;
  /** Warn when a message arrives from a contact that is not verified. */
  readonly warnOnUnverified: boolean;
  /** Refuse to send off-mail until the recipient's fingerprint is verified. */
  readonly requireVerificationBeforeSend: boolean;
  /** Allow falling back to classical encryption for a bundle-less contact. */
  readonly classicalFallback: boolean;
}

/**
 * The defaults, named so the settings page and the tests share one
 * source of truth (SPEC.md §5).
 */
export const DEFAULT_CONTACT_SETTINGS: Readonly<ContactSettings> =
  Object.freeze({
    autoAcceptSignedRotations: true,
    warnOnUnverified: true,
    requireVerificationBeforeSend: false,
    classicalFallback: false,
  });

/**
 * Validate contact settings, failing closed.
 *
 * @throws {CryptoError} On a non-object, a non-boolean flag, or a
 *   property this build does not know — the same rule as every other
 *   security-relevant settings validator: never clamp, never default.
 */
export function validateContactSettings(
  settings: ContactSettings,
): ContactSettings {
  if (settings === null || typeof settings !== "object") {
    throw new CryptoError(
      `contact settings must be an object, got ${String(settings)}`,
    );
  }
  const known = Object.keys(DEFAULT_CONTACT_SETTINGS);
  for (const key of Object.keys(settings)) {
    if (!(known as readonly string[]).includes(key)) {
      throw new CryptoError(`unknown contact setting ${JSON.stringify(key)}`);
    }
  }
  for (const key of known) {
    const value = (settings as unknown as Record<string, unknown>)[key];
    if (typeof value !== "boolean") {
      throw new CryptoError(
        `contact setting ${JSON.stringify(key)} must be a boolean, got ${String(value)}`,
      );
    }
  }
  return settings;
}

/**
 * Build a pin from an invite that already parsed and verified — the
 * first-contact path (SPEC.md §7.2, "no pin").
 *
 * The address on the wire is canonical by construction (`parseInvite`
 * refuses anything else), so this only normalizes what the caller gives.
 *
 * @throws {ParseError} If the address cannot be canonicalized.
 */
export function contactFromInvite(invite: ParsedInvite): Contact {
  if (invite === null || typeof invite !== "object") {
    throw new ParseError("gossip/core: contactFromInvite needs a parsed invite");
  }
  const address = canonicalizeAddress(invite.address);
  return {
    address,
    bundle: {
      identityAlgorithm: invite.identityAlgorithm,
      identityPublicKey: invite.identityPublicKey,
      kemId: invite.kemId,
      kemPublicKey: invite.kemPublicKey,
    },
    pgpPublicKey: invite.pgpPublicKey === "" ? null : invite.pgpPublicKey,
    verified: false,
    source: invite.pgpPublicKey === "" ? "invite" : "invite-with-bundle",
  };
}

/**
 * Build a pin from an imported PGP public key (SPEC.md §4.5, row 4) —
 * the other import path, landing in the same record type so both kinds
 * of contact flow through `receiveInvite` unchanged.
 *
 * A PGP-only contact has `bundle: null`: no identity key is pinned, so
 * a later bundle arriving for it warns rather than upgrading silently
 * (SPEC.md §7.2).
 *
 * @throws {ParseError} If the address cannot be canonicalized.
 */
export function contactFromPgpKey(
  address: string,
  pgpPublicKey: string,
  verified = false,
): Contact {
  if (typeof address !== "string") {
    throw new ParseError("gossip/core: contact address must be a string");
  }
  if (typeof pgpPublicKey !== "string" || pgpPublicKey === "") {
    throw new ParseError("gossip/core: a PGP contact needs an armored key");
  }
  if (typeof verified !== "boolean") {
    throw new ParseError("gossip/core: verified must be a boolean");
  }
  return {
    address: canonicalizeAddress(address),
    bundle: null,
    pgpPublicKey,
    verified,
    source: "pgp",
  };
}

/**
 * Decide what an arriving invite does to a pin.
 *
 * @param text - the armored invite (SPEC.md §7.1).
 * @param existing - the current pin for this address, or `null`.
 * @param settings - contact settings (SPEC.md §5); defaults apply when
 *   omitted.
 * @returns the decision — pin, unchanged, accept, or warn with a reason.
 * @throws {ParseError} If `existing` is for a *different* address than
 *   the invite claims — the caller mixed two contacts up, which is a
 *   bug, not a warning.
 * @throws {CryptoError} If `settings` are invalid.
 */
export function receiveInvite(
  text: string,
  existing: Contact | null,
  settings: ContactSettings = DEFAULT_CONTACT_SETTINGS,
): InviteDecision {
  const active = validateContactSettings(settings);
  if (existing !== null && typeof existing !== "object") {
    throw new ParseError("gossip/core: the existing contact must be a pin or null");
  }
  if (existing !== null && typeof existing.address !== "string") {
    throw new ParseError("gossip/core: the existing contact has no address");
  }

  // Malformed input is a warning, never a throw — but only *after* the
  // caller's own mistakes have been refused above. The two failure
  // kinds stay distinct so the UI can say which happened: a
  // well-formed invite whose self-signature failed is
  // "not-identity-signed" (SPEC §7.2), everything else is "malformed".
  let invite: ParsedInvite;
  try {
    invite = parseInvite(text);
  } catch (error) {
    if (error instanceof VerificationError) {
      return {
        action: "warn",
        contact: null,
        reason: "not-identity-signed",
        invite: null,
      };
    }
    if (error instanceof ParseError || error instanceof CryptoError) {
      return { action: "warn", contact: null, reason: "malformed", invite: null };
    }
    throw error;
  }

  // The invite claims one address; if a pin was supplied for another,
    // the caller mixed two contacts up — a bug to surface, not to warn on.
  if (existing !== null && existing.address !== invite.address) {
    throw new ParseError(
      `gossip/core: invite is for ${invite.address}, but the pin is for ${existing.address}`,
    );
  }

  const fresh = contactFromInvite(invite);

  if (existing === null) {
    // First contact: TOFU, stored unverified (SPEC.md §7.2).
    return { action: "pin", contact: fresh };
  }

  const pinnedBundle = existing.bundle;
  if (pinnedBundle === null) {
    // A PGP-only contact has no pinned identity key that could have
    // signed this bundle — there is nothing to authenticate a silent
    // upgrade against, so it always warns.
    return { action: "warn", contact: null, reason: "identity-changed", invite };
  }

  if (sameBytes(pinnedBundle.identityPublicKey, invite.identityPublicKey)) {
    const sameKeys =
      pinnedBundle.kemId === invite.kemId &&
      sameBytes(pinnedBundle.kemPublicKey, invite.kemPublicKey) &&
      (existing.pgpPublicKey ?? "") === (invite.pgpPublicKey || "");

    if (sameKeys) {
      // A re-send of the same keys is not an event (SPEC.md §7.2).
      return { action: "unchanged", contact: existing };
    }

    if (!active.autoAcceptSignedRotations) {
      return { action: "warn", contact: null, reason: "auto-accept-off", invite };
    }

    // The rotation is silent for exactly one reason: the arriving
    // invite verified under the pinned identity key — checked by
    // `parseInvite`, which only returns verified fields (SPEC.md §7.2).
    // The pin's *origin* does not change when its keys rotate.
    return {
      action: "accept",
      contact: {
        address: existing.address,
        bundle: fresh.bundle,
        pgpPublicKey: fresh.pgpPublicKey,
        verified: existing.verified,
        source: existing.source,
      },
    };
  }

  // A different identity key cannot have been signed by the pinned one
  // through this format: warn, and `verified` never survives (SPEC.md §7.2).
  return { action: "warn", contact: null, reason: "identity-changed", invite };
}

/**
 * Whether a pin counts as verified for the sending policy (SPEC.md §7.3).
 *
 * Kept as a function rather than a field read so the rule has one home:
 * a contact is verifiable only if the *user* said so.
 */
export function isVerified(contact: Contact): boolean {
  return contact.verified === true;
}

/** Byte equality for two key blobs; length-mismatched keys are never equal. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

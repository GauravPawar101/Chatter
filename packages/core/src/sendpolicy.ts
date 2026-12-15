/**
 * Send-time trust decisions (SPEC.md §7.4).
 *
 * Two §5 settings act when the user is about to send — **warn on
 * unverified contacts** and **require verification before sending** —
 * and one decides what happens when a pinned bundle stops being usable
 * — **classical fallback**. They are pure decisions, so the compose
 * path calls them and the tests walk the tables:
 *
 * - `verificationGate` answers "does this send need a warning, and is
 *   it allowed at all?" from the pin's `verified` flag and the two
 *   settings.
 * - `sendProtection` extends the §4.6 protection policy with the two
 *   facts it does not know — whether the bundle is *usable*, and
 *   whether the user permits a fallback — and produces either a send
 *   (possibly with `downgraded: true`, which the UI must show) or a
 *   refusal.
 *
 * The line this module holds: **no silent downgrade, ever**. With the
 * fallback off — the default — an unusable bundle refuses the send and
 * the compose path fails closed with an error naming the recipient
 * (SPEC.md §2, AGENTS §7). With it on, the send goes classical *and*
 * says so: the user turned the setting on, but a change of format is
 * never invisible.
 *
 * Errors follow the house split: a fact that is not a boolean, or a
 * contact that is not a pin, is `ParseError`; a security setting that
 * is not a boolean is `CryptoError`, never clamped (SPEC.md §7.2).
 */

import { CryptoError, ParseError } from "./errors.js";
import {
  contactProtection,
  type ContactBadge,
  type ProtectionMode,
} from "./contactpolicy.js";
import { identityAlgorithmId } from "./identity.js";
import { kemPublicKeyLength } from "./kem.js";
import {
  DEFAULT_CONTACT_SETTINGS,
  validateContactSettings,
  type Contact,
  type ContactSettings,
} from "./pinning.js";

/** What the compose path owes the user before sending (SPEC.md §7.4). */
export interface VerificationGate {
  /**
   * Show the unverified-contact warning: the contact is not verified
   * *and* the user asked to be warned (the default).
   */
  readonly warnUnverified: boolean;
  /**
   * Refuse to send until the fingerprint is verified out of band
   * (§7.3). Off by default: the fail-closed default here is the
   * warning, not the wall.
   */
  readonly blocked: boolean;
}

/**
 * Decide whether a send to this contact needs a warning or is blocked.
 *
 * A verified contact is never warned about and never blocked, whatever
 * the settings say — verification is the thing the settings ask for.
 *
 * @param contact - the pin (SPEC.md §7.2).
 * @param settings - contact settings; the §5 defaults apply when
 *   omitted.
 * @returns the warning and block decisions.
 * @throws {ParseError} If the contact is not a pin-shaped object, or
 *   its `verified` flag is not a boolean — a pin whose trust state is
 *   unreadable must not be treated as verified.
 * @throws {CryptoError} If the settings are invalid (§7.2).
 */
export function verificationGate(
  contact: Contact,
  settings: ContactSettings = DEFAULT_CONTACT_SETTINGS,
): VerificationGate {
  const active = validateContactSettings(settings);
  if (contact === null || typeof contact !== "object") {
    throw new ParseError("gossip/core: verificationGate needs a contact");
  }
  if (typeof contact.verified !== "boolean") {
    throw new ParseError(
      "gossip/core: the contact's verified flag must be a boolean",
    );
  }
  if (contact.verified) {
    return { warnUnverified: false, blocked: false };
  }
  return {
    warnUnverified: active.warnOnUnverified,
    blocked: active.requireVerificationBeforeSend,
  };
}

/** Inputs to {@link sendProtection} (SPEC.md §7.4). */
export interface SendProtectionInput {
  /**
   * Whether the contact has a Gossip bundle — the fact §4.6 keys its
   * table on.
   */
  readonly hasGossipBundle: boolean;
  /**
   * The per-contact **offer post-quantum** toggle (§4.6). Defaults to
   * `true`; inert when the contact has no bundle.
   */
  readonly offerPostQuantum?: boolean;
  /**
   * Whether the pinned bundle can actually be encrypted to — its KEM
   * id is registered and its keys are the lengths that id requires.
   * Defaults to `true` (the pin says so); `contactBundleUsable` is how
   * a caller gets the real fact. A wrong `true` cannot smuggle a
   * message out: envelope construction checks the same lengths and
   * fails closed there (§2).
   */
  readonly bundleUsable?: boolean;
  /**
   * The §5 **classical fallback** setting: may a send whose bundle is
   * unusable go out classically instead? `undefined` means the
   * default, **off** — a missing setting must refuse, not allow
   * (fail closed).
   */
  readonly classicalFallback: boolean;
}

/** The decision: send (maybe downgraded, maybe flagged) or refuse. */
export type SendDecision =
  | {
      readonly action: "send";
      readonly mode: ProtectionMode;
      /** The §4.6 badge the UI owes, if any. */
      readonly badge: ContactBadge | null;
      /**
       * `true` only when an unusable bundle was replaced by classical
       * encryption under an *enabled* fallback — a format change the
       * UI must surface (§7.4, never silently).
       */
      readonly downgraded: boolean;
    }
  | {
      readonly action: "refuse";
      readonly reason: "bundle-unusable";
      /** Carried so the UI can explain *why* (classical-only). */
      readonly badge: ContactBadge | null;
    };

/**
 * Decide how outgoing mail is protected, given the §4.6 facts plus
 * bundle usability and the fallback setting (SPEC.md §7.4).
 *
 * @param input - capability, choice, usability, and fallback.
 * @returns send or refuse, with the badge the UI owes.
 * @throws {ParseError} If a *fact* (`hasGossipBundle`, `offerPostQuantum`,
 *   `bundleUsable`) is not a boolean — nonsense is refused, never
 *   coerced toward the weaker or stronger mode.
 * @throws {CryptoError} If `classicalFallback` is not a boolean — it is
 *   a security setting, so it is validated like one (§7.2).
 *
 * @example
 * ```ts
 * // PGP-only contact: capability, not a downgrade.
 * sendProtection({ hasGossipBundle: false, classicalFallback: false });
 * // → { action: "send", mode: "classical", badge: "classical-only", downgraded: false }
 *
 * // Bundle pinned but unusable, fallback off (default): fail closed.
 * sendProtection({ hasGossipBundle: true, bundleUsable: false, classicalFallback: false });
 * // → { action: "refuse", reason: "bundle-unusable", badge: null }
 * ```
 */
export function sendProtection(input: SendProtectionInput): SendDecision {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: sendProtection needs an options object");
  }
  if (typeof input.hasGossipBundle !== "boolean") {
    throw new ParseError(
      "gossip/core: hasGossipBundle must be a boolean — a contact's bundle " +
        "status is a fact, not a default",
    );
  }
  const offer =
    input.offerPostQuantum === undefined ? true : input.offerPostQuantum;
  if (typeof offer !== "boolean") {
    throw new ParseError(
      "gossip/core: offerPostQuantum must be a boolean when given",
    );
  }
  const usable = input.bundleUsable === undefined ? true : input.bundleUsable;
  if (typeof usable !== "boolean") {
    throw new ParseError(
      "gossip/core: bundleUsable must be a boolean when given",
    );
  }
  const fallback =
    input.classicalFallback === undefined ? false : input.classicalFallback;
  if (typeof fallback !== "boolean") {
    throw new CryptoError(
      "gossip/core: classicalFallback must be a boolean — a security setting " +
        "is never guessed",
    );
  }

  // The §4.6 table answers the two cases it knows about: no bundle
  // (capability — classical and badge, no downgrade flag because
  // nothing was downgraded) and toggle off (choice — classical, no
  // badge).
  const base = contactProtection({
    hasGossipBundle: input.hasGossipBundle,
    offerPostQuantum: offer,
  });
  if (!input.hasGossipBundle || !offer) {
    return { action: "send", mode: base.mode, badge: base.badge, downgraded: false };
  }

  // Bundle present and wanted: usable → the post-quantum path.
  if (usable) {
    return { action: "send", mode: "post-quantum", badge: null, downgraded: false };
  }

  // The pinned bundle stopped working. Fail closed unless the user
  // explicitly allows the fallback — and even then, flag it: a format
  // change is never invisible (§7.4).
  if (!fallback) {
    return { action: "refuse", reason: "bundle-unusable", badge: base.badge };
  }
  return { action: "send", mode: "classical", badge: base.badge, downgraded: true };
}

/**
 * Whether a pin's bundle can actually be encrypted to (SPEC.md §7.4).
 *
 * Checks the facts envelope construction would check anyway — a
 * registered KEM id, key lengths that match it, a registered identity
 * algorithm — so the *decision* layer can refuse or downgrade before a
 * byte is built.
 *
 * An unregistered algorithm id is `CryptoError` from the registries;
 * here it means exactly one thing: **this bundle cannot be used**, so
 * it is reported as `false` — the input to a decision that either
 * refuses the send or performs a *flagged* downgrade. Nothing is
 * swallowed: the failure reaches the user either way.
 *
 * @param contact - the pin (SPEC.md §7.2).
 * @returns whether the bundle is complete and well formed.
 * @throws {ParseError} If the contact is not a pin-shaped object.
 */
export function contactBundleUsable(contact: Contact): boolean {
  if (contact === null || typeof contact !== "object") {
    throw new ParseError("gossip/core: contactBundleUsable needs a contact");
  }
  // Pin-shaped, not merely object-shaped: `{}` has no bundle either,
  // and answering `false` for it would turn a caller bug into a
  // plausible-looking decision (§7.4: nonsense is refused).
  if (
    typeof contact.address !== "string" ||
    typeof contact.verified !== "boolean"
  ) {
    throw new ParseError("gossip/core: contactBundleUsable needs a pin-shaped contact");
  }
  const bundle = contact.bundle;
  if (!bundle) {
    // A PGP-only contact has no bundle to use — that is the §4.6
    // capability row, answered by `sendProtection` without consulting
    // this fact at all.
    return false;
  }
  if (
    !(bundle.identityPublicKey instanceof Uint8Array) ||
    bundle.identityPublicKey.length === 0 ||
    !(bundle.kemPublicKey instanceof Uint8Array) ||
    bundle.kemPublicKey.length === 0
  ) {
    return false;
  }
  try {
    // Registered algorithms and exact lengths — the same checks the
    // envelope makes (§2, §4.2), asked early so the send decision can
    // happen before any encryption is attempted.
    identityAlgorithmId(bundle.identityAlgorithm);
    return bundle.kemPublicKey.length === kemPublicKeyLength(bundle.kemId);
  } catch (error) {
    if (error instanceof CryptoError) {
      // Unregistered id ⇒ cannot encrypt ⇒ not usable. This `false`
      // feeds a decision that refuses or flags — never a silent pass.
      return false;
    }
    throw error;
  }
}

/**
 * The per-contact protection policy (SPEC.md §4.6; import table follow-up
 * in issue #4).
 *
 * Two facts decide how mail to a contact is protected: whether they have a
 * **Gossip identity bundle** (the thing that can carry post-quantum
 * protection at all) and the user's per-contact **offer post-quantum**
 * toggle. The policy's job is to keep those two facts from being
 * confused with each other, in both directions:
 *
 * - **No bundle, no post-quantum — whatever the toggle says.** The toggle
 *   is a preference, not a capability. Where only a PGP key is known, the
 *   decision is permanently classical *and* says so (`classical-only`
 *   badge), so the UI never pretends a switch changed anything it could
 *   not. This is the fail-closed direction: the stronger mode is only
 *   ever chosen when the contact can actually receive it.
 * - **Bundle, toggle off, still classical.** The user's "no" is honoured
 *   too — but with no badge, because nothing is missing: that mail is
 *   classical by choice, not by capability.
 *
 * The result is a pure decision — no I/O, no key material, no clock — so
 * every branch is a table a test can walk cell by cell. Anything that is
 * not a well-typed input is `ParseError`: a policy fed nonsense must
 * refuse to decide rather than guess toward the weaker or stronger mode.
 */

import { ParseError } from "./errors.js";

/** How outgoing mail to a contact is protected. */
export type ProtectionMode = "post-quantum" | "classical";

/**
 * A badge the UI must show on a contact's mail. `classical-only` is
 * **permanent**: it marks a capability gap (no Gossip bundle), not a
 * setting, so no toggle can clear it.
 */
export type ContactBadge = "classical-only";

/** Inputs to {@link contactProtection}. */
export interface ContactProtectionInput {
  /**
   * Whether the contact has a Gossip identity bundle — the only thing
   * that can carry post-quantum protection (SPEC.md §4).
   */
  readonly hasGossipBundle: boolean;
  /**
   * The user's per-contact **offer post-quantum** toggle. Defaults to
   * `true` (SPEC.md §5: "on where they have a Gossip bundle"), and is
   * inert — not consulted — when the contact has no bundle.
   */
  readonly offerPostQuantum?: boolean;
}

/** The decision: a mode, and the badge the UI owes, if any. */
export interface ContactProtection {
  /** Which format outgoing mail uses for this contact. */
  readonly mode: ProtectionMode;
  /**
   * `classical-only` when the contact can never receive the
   * post-quantum format (no bundle) — permanent, toggle-proof — and
   * `null` otherwise.
   */
  readonly badge: ContactBadge | null;
}

/** The per-contact toggle's default: on (SPEC.md §5). */
export const DEFAULT_OFFER_POST_QUANTUM = true;

/**
 * Decide how mail to a contact is protected.
 *
 * @param input - whether they have a Gossip bundle, and the toggle.
 * @returns the mode to send in, and the badge the UI must show.
 * @throws {ParseError} If the input is not an object or either fact is
 *   not a boolean — nonsense is refused, never coerced toward one mode.
 *
 * @example
 * ```ts
 * // PGP-only contact: the toggle cannot promote this.
 * contactProtection({ hasGossipBundle: false, offerPostQuantum: true });
 * // → { mode: "classical", badge: "classical-only" }
 *
 * // Bundle present, toggle left at its default.
 * contactProtection({ hasGossipBundle: true });
 * // → { mode: "post-quantum", badge: null }
 * ```
 */
export function contactProtection(input: ContactProtectionInput): ContactProtection {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: contactProtection needs an options object");
  }
  if (typeof input.hasGossipBundle !== "boolean") {
    throw new ParseError(
      "gossip/core: hasGossipBundle must be a boolean — a contact's bundle " +
        "status is a fact, not a default",
    );
  }
  // `undefined` means "left at its default"; anything else — including
  // `null`, which JSON hands back for an explicit empty field — must be
  // a boolean in its own right, not silently promoted to the default.
  const offer =
    input.offerPostQuantum === undefined
      ? DEFAULT_OFFER_POST_QUANTUM
      : input.offerPostQuantum;
  if (typeof offer !== "boolean") {
    throw new ParseError(
      "gossip/core: offerPostQuantum must be a boolean when given",
    );
  }

  // Capability first: without a bundle there is no post-quantum format to
  // offer, so the answer is permanent classical — badge included — and the
  // toggle is not consulted at all.
  if (!input.hasGossipBundle) {
    return { mode: "classical", badge: "classical-only" };
  }
  // With a bundle, the user's choice decides: on → post-quantum, off →
  // classical by choice, with no badge because nothing is missing.
  return offer
    ? { mode: "post-quantum", badge: null }
    : { mode: "classical", badge: null };
}

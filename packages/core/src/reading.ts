/**
 * Reading-path decisions (SPEC.md §7.5).
 *
 * Every encrypted message the user opens produces two answers: *do I
 * decrypt this now, or ask?* — the §5 Reading setting, the remembered
 * per-thread choice, and the sender's verification state — and *what
 * does the user need to see about who sent it?* Both are pure
 * decisions here so the content script only renders what they say; the
 * banner itself (§7.5) is DOM work and lives in the extension.
 *
 * Two rules are the point of putting them in core:
 *
 * - **The `never` mode is a kill switch.** It wins over a remembered
 *   thread choice: a click from last week must not override a switch
 *   the user threw this week. Everywhere else the thread choice wins —
 *   that is what "remember choice per thread" means.
 * - **No corrupt value can cause an automatic decrypt.** A remembered
 *   choice that is not one of the two names is treated as *no* memory
 *   (worst case: the banner reappears), and an unknown *mode* is
 *   `CryptoError` — a security setting is refused, never defaulted
 *   into a permissive answer.
 *
 * The badge side holds the mirror-image rule: it never claims more
 * than was proven. A valid signature from a not-yet-verified contact
 * is still `unverified` — the signature proves the key in the pin made
 * the message, not that the pin is the right person — and a contact
 * with no bundle is permanently `classical-only` (§4.6).
 */

import { CryptoError, ParseError } from "./errors.js";

/** The §5 Reading modes. */
export type ReadingMode = "banner" | "auto-verified" | "never";

/** The default Reading mode: ask on every message (SPEC.md §5). */
export const DEFAULT_READING_MODE: ReadingMode = "banner";

/** A remembered per-thread choice (SPEC.md §7.5). */
export type ThreadChoice = "decrypt" | "plain";

/** What the reading path does with a message. */
export type ReadAction = "auto-decrypt" | "show-banner" | "leave-plain";

/** Why — every branch of {@link readingDecision} names itself. */
export type ReadReason =
  | "mode-never"
  | "thread-choice"
  | "mode-banner"
  | "verified-contact"
  | "unverified-contact";

/** The decision, with the reason the UI/tests can assert on. */
export interface ReadingDecision {
  readonly action: ReadAction;
  readonly reason: ReadReason;
}

/** Inputs to {@link readingDecision} (SPEC.md §7.5). */
export interface ReadingInput {
  /** The §5 Reading mode; an unknown one is `CryptoError`. */
  readonly mode: ReadingMode;
  /**
   * The remembered choice for this thread, if any. `undefined` means
   * no memory; a value that is not one of the two names is corrupt
   * storage and is treated as no memory — never as `decrypt`.
   */
  readonly threadChoice?: ThreadChoice | undefined;
  /** Whether the sender's fingerprint has been verified out of band (§7.3). */
  readonly contactVerified: boolean;
}

const READING_MODES: readonly ReadingMode[] = Object.freeze([
  "banner",
  "auto-verified",
  "never",
]);

/**
 * Decide whether to decrypt a message now, ask, or leave it alone
 * (SPEC.md §7.5).
 *
 * @param input - mode, remembered thread choice, sender verification.
 * @returns the action and the reason.
 * @throws {ParseError} If the input is not an object or
 *   `contactVerified` is not a boolean — a gate that cannot read its
 *   own inputs must not open.
 * @throws {CryptoError} If the mode is not one of the three §5 modes —
 *   never clamped, never defaulted.
 */
export function readingDecision(input: ReadingInput): ReadingDecision {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: readingDecision needs an options object");
  }
  const { mode, threadChoice, contactVerified } = input;
  if (!(READING_MODES as readonly string[]).includes(mode)) {
    throw new CryptoError(
      `gossip/core: reading mode must be one of ${READING_MODES.join(", ")}, ` +
        `got ${JSON.stringify(mode)}`,
    );
  }
  if (typeof contactVerified !== "boolean") {
    throw new ParseError(
      "gossip/core: contactVerified must be a boolean — a trust state is a " +
        "fact, not a default",
    );
  }

  // Kill switch first: `never` beats a remembered choice (SPEC §7.5).
  if (mode === "never") {
    return { action: "leave-plain", reason: "mode-never" };
  }

  // The remembered choice — only under its own two names. Anything
  // else (corrupt storage, a future third value this build does not
  // know) falls through to the mode, so no corrupt byte can ever be
  // read as "decrypt".
  if (threadChoice === "decrypt") {
    return { action: "auto-decrypt", reason: "thread-choice" };
  }
  if (threadChoice === "plain") {
    return { action: "leave-plain", reason: "thread-choice" };
  }

  if (mode === "banner") {
    return { action: "show-banner", reason: "mode-banner" };
  }

  // mode === "auto-verified": decrypt only the verified, ask about
  // everyone else — the unverified sender gets the banner, which is
  // the TOFU gap made visible at read time (§7.3, §7.5).
  return contactVerified
    ? { action: "auto-decrypt", reason: "verified-contact" }
    : { action: "show-banner", reason: "unverified-contact" };
}

/** What the message's signature check came back as (SPEC.md §7.5). */
export type SignatureState = "valid" | "invalid" | "none";

/** The three badges the reading path can show (SPEC.md §4.6, §7.5). */
export type SignatureBadge = "identity-signed" | "unverified" | "classical-only";

/** Inputs to {@link signatureBadge} (SPEC.md §7.5). */
export interface SignatureBadgeInput {
  /** Whether the contact has a Gossip bundle — the capability fact (§4.6). */
  readonly hasGossipBundle: boolean;
  /** The signature check's result for this message. */
  readonly signature: SignatureState;
  /** Whether the user has verified the contact's fingerprint (§7.3). */
  readonly contactVerified: boolean;
}

const SIGNATURE_STATES: readonly SignatureState[] = Object.freeze([
  "valid",
  "invalid",
  "none",
]);

/**
 * The badge owed next to a decrypted message (SPEC.md §7.5).
 *
 * @param input - capability, signature result, verification state.
 * @returns `identity-signed`, `unverified`, or `classical-only`.
 * @throws {ParseError} If the input is not an object, a boolean is not
 *   a boolean, or the signature state names no known check — a badge
 *   rendered from garbage would claim something that was never proven.
 *
 * @example
 * ```ts
 * signatureBadge({ hasGossipBundle: true, signature: "valid", contactVerified: true });
 * // → "identity-signed"
 *
 * // TOFU: valid signature, fingerprints not compared yet.
 * signatureBadge({ hasGossipBundle: true, signature: "valid", contactVerified: false });
 * // → "unverified"
 * ```
 */
export function signatureBadge(input: SignatureBadgeInput): SignatureBadge {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: signatureBadge needs an options object");
  }
  if (typeof input.hasGossipBundle !== "boolean") {
    throw new ParseError(
      "gossip/core: hasGossipBundle must be a boolean — capability is a fact",
    );
  }
  if (typeof input.contactVerified !== "boolean") {
    throw new ParseError(
      "gossip/core: contactVerified must be a boolean — a trust state is a fact",
    );
  }
  if (!(SIGNATURE_STATES as readonly string[]).includes(input.signature)) {
    throw new ParseError(
      `gossip/core: signature must be one of ${SIGNATURE_STATES.join(", ")}, ` +
        `got ${JSON.stringify(input.signature)}`,
    );
  }

  // Capability first, as everywhere (§4.6): no bundle means no Gossip
  // identity signature could exist, permanently — the badge is about
  // what this contact can send, not about this message's check.
  if (!input.hasGossipBundle) {
    return "classical-only";
  }
  // The badge never claims more than was proven: a valid signature
  // proves the pin's key made the message, and until the user
  // compares words (§7.3) the pin itself is still TOFU.
  return input.signature === "valid" && input.contactVerified
    ? "identity-signed"
    : "unverified";
}

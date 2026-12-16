/**
 * The compose send decision (SPEC.md §7.6).
 *
 * One pure function answers "can this message go, and in what
 * format?" for the whole recipient list at once — the compose
 * overlay renders whatever it says and never encrypts anything on
 * its own. The rules it holds, in order:
 *
 * 1. **Validate first.** Garbage settings are `CryptoError`, garbage
 *    shapes are `ParseError` (§7.2) — a decision computed from
 *    unreadable inputs is not a decision.
 * 2. **Encryption off means this is not a Gossip send.** The overlay
 *    declines (`decline`); there is no plaintext path *through*
 *    Gossip, silent or otherwise (§7.6).
 * 3. **`blockUnpinned` fails closed before any encryption.** A
 *    recipient with no pin refuses the send, named.
 * 4. **Sign-then-encrypt is unconditional** — an encrypted send with
 *    the signature toggle off is `CryptoError` (§2, via
 *    `assertSignedWhenEncrypted`).
 * 5. **Per recipient, §7.4's `sendProtection`** answers; any
 *    `refuse` refuses the *whole* message, naming that recipient —
 *    one message cannot be "fine except for one person".
 * 6. **The format is the strongest every recipient can open**: the
 *    post-quantum envelope only when *everyone* (self included) would
 *    get it; otherwise OpenPGP, with `downgraded: true` when the group
 *    cost somebody their envelope — shown, never silent (§7.6).
 * 7. **The verification gate (§7.4) runs per external recipient**:
 *    any `blocked` refuses the send, named; any warning aggregates
 *    into one `warnUnverified` the overlay must surface.
 *
 * Self is a real recipient: appended to the list with the sender's
 * own pin, deduplicated by canonical address if the sender typed
 * their own address, and skipped for the unpinned/verification checks
 * — your own key needs no pin and your own fingerprint needs no
 * out-of-band comparison.
 */

import { canonicalizeAddress } from "./address.js";
import { CryptoError, ParseError } from "./errors.js";
import {
  sendProtection,
  verificationGate,
  type SendDecision,
} from "./sendpolicy.js";
import type { ContactBadge, ProtectionMode } from "./contactpolicy.js";
import {
  validateContactSettings,
  type Contact,
  type ContactSettings,
} from "./pinning.js";
import {
  assertSignedWhenEncrypted,
  validateComposeSettings,
  type ComposeSettings,
} from "./composesettings.js";
import type { MessageFormat } from "./detect.js";

/** One recipient as the overlay knows it. */
export interface ComposeRecipient {
  /** The address as typed; canonicalized before anything keys on it. */
  readonly address: string;
  /** The pin, or null when Gossip has no pin for this address. */
  readonly contact: Contact | null;
  /** The §4.6 per-contact offer-post-quantum toggle. */
  readonly offerPostQuantum?: boolean;
  /**
   * Whether the pinned bundle can be encrypted to (§7.4). Defaults
   * to `true`; `contactBundleUsable` produces the real fact.
   */
  readonly bundleUsable?: boolean;
}

/** Inputs to {@link composeDecision}. */
export interface ComposeInput {
  /** The To/Cc list, before self is appended. */
  readonly recipients: readonly ComposeRecipient[];
  /** The sender, for the self-copy — null when the account has no pin yet. */
  readonly self: ComposeRecipient | null;
  /** The compose settings (§7.6). */
  readonly settings: ComposeSettings;
  /** The §5 contact settings (verification gate, classical fallback). */
  readonly contactSettings: ContactSettings;
  /**
   * The per-message encrypt toggle the overlay shows — initialized
   * from `settings.encryptByDefault`, and the user's to flip.
   */
  readonly encrypt: boolean;
}

/** Why a send did not go (§7.6). */
export type ComposeRefusalReason =
  | "no-recipients"
  | "unpinned-recipient"
  | "bundle-unusable"
  | "verification-blocked";

/** What one recipient gets, for the overlay to render. */
export interface ResolvedRecipient {
  readonly address: string;
  readonly mode: ProtectionMode;
  readonly badge: ContactBadge | null;
  readonly verified: boolean;
}

/** The decision (§7.6). */
export type ComposeDecision =
  | {
      /** Not a Gossip send: encryption is off, so the overlay backs out. */
      readonly action: "decline";
      readonly reason: "encryption-off";
    }
  | {
      readonly action: "send";
      readonly format: MessageFormat;
      readonly recipients: readonly ResolvedRecipient[];
      /** Some recipient lost their envelope to the group (§7.6). */
      readonly downgraded: boolean;
      /** The overlay must show the unverified-recipient warning (§7.4). */
      readonly warnUnverified: boolean;
    }
  | {
      readonly action: "refuse";
      readonly reason: ComposeRefusalReason;
      /** The recipient the refusal is about, when there is one. */
      readonly address: string | null;
      /** A sentence naming the party and the problem (§2, §7.6). */
      readonly detail: string;
    };

/** The "send" half of §7.4's decision — what the group vote reads. */
type SendRow = Extract<SendDecision, { action: "send" }>;

function hasBundle(recipient: ComposeRecipient): boolean {
  return recipient.contact !== null && recipient.contact.bundle !== null;
}

function canonical(recipient: ComposeRecipient): string {
  // Malformed addresses are ParseError by contract (§4.1) — typed
  // bad input, not a decision.
  return canonicalizeAddress(recipient.address);
}

/**
 * Decide whether and how a composed message may be sent
 * (SPEC.md §7.6).
 *
 * @param input - recipients, self, settings, and the encrypt toggle.
 * @returns decline, send (format, per-recipient rows, downgrade flag,
 *   warning), or refuse (reason, address, sentence).
 * @throws {ParseError} If the input shape or an address is unusable.
 * @throws {CryptoError} If a setting is invalid (§7.2), or the
 *   message would be encrypted unsigned (§2).
 */
export function composeDecision(input: ComposeInput): ComposeDecision {
  if (input === null || typeof input !== "object") {
    throw new ParseError("gossip/core: composeDecision needs an options object");
  }
  const { recipients, self, settings, contactSettings, encrypt } = input;
  if (!Array.isArray(recipients)) {
    throw new ParseError("gossip/core: recipients must be an array");
  }
  if (typeof encrypt !== "boolean") {
    throw new ParseError("gossip/core: encrypt must be a boolean");
  }
  // Validate both settings stores before computing anything from them.
  validateComposeSettings(settings);
  validateContactSettings(contactSettings);

  // Not a Gossip send — validation above still ran, so a garbage
  // setting is refused even on this path (a typo must not be
  // laundered into "the user chose plain").
  if (!encrypt) {
    return { action: "decline", reason: "encryption-off" };
  }
  // §2: sign-then-encrypt is unconditional.
  assertSignedWhenEncrypted(settings, true);

  // Resolve and dedupe by canonical address: the sender typing their
  // own address must not produce two rows or two key wraps. The self
  // address is known first so the checks below can exempt it no
  // matter how it arrived (typed or appended).
  const selfAddress = self === null ? null : canonical(self);
  const external: { readonly row: ComposeRecipient; readonly address: string }[] = [];
  const seen = new Set<string>();
  for (const recipient of recipients) {
    if (recipient === null || typeof recipient !== "object") {
      throw new ParseError("gossip/core: each recipient needs an address and pin");
    }
    const address = canonical(recipient);
    if (seen.has(address)) {
      continue;
    }
    seen.add(address);
    external.push({ row: recipient, address });
  }

  if (external.length === 0 && selfAddress === null) {
    return {
      action: "refuse",
      reason: "no-recipients",
      address: null,
      detail: "gossip: the message has no recipients",
    };
  }

  // Fail closed before any encryption: an unpinned recipient blocks
  // the send, named (§7.6). Self is exempt — your own key needs no
  // pin, however the address arrived.
  if (settings.blockUnpinned) {
    for (const { row, address } of external) {
      if (address === selfAddress) {
        continue;
      }
      if (row.contact === null) {
        return {
          action: "refuse",
          reason: "unpinned-recipient",
          address,
          detail:
            `gossip: ${address} has no pinned key — verify them out of band ` +
            `(or turn off "block unpinned recipients") before sending`,
        };
      }
    }
  }

  // Per recipient, §7.4's answer; any refusal refuses the message.
  const decisions = new Map<string, SendRow>();
  for (const { row, address } of external) {
    const decision = sendProtection({
      hasGossipBundle: hasBundle(row),
      ...(row.offerPostQuantum !== undefined
        ? { offerPostQuantum: row.offerPostQuantum }
        : {}),
      ...(row.bundleUsable !== undefined ? { bundleUsable: row.bundleUsable } : {}),
      classicalFallback: contactSettings.classicalFallback,
    });
    if (decision.action === "refuse") {
      return {
        action: "refuse",
        reason: "bundle-unusable",
        address,
        detail:
          `gossip: ${address}'s pinned Gossip key cannot be encrypted to and ` +
          `classical fallback is off — nothing is sent until the pin is ` +
          `repaired or the setting is changed`,
      };
    }
    decisions.set(address, decision);
  }
  // Self's own row (needed for the format vote below); self's bundle
  // is the sender's — unusable here would fail at envelope build time
  // anyway, so it votes with the same function for one answer. When
  // the sender typed their own address it is already in `external`
  // (with the exemptions above) — do not vote or count it twice.
  let selfDecision: SendRow | null = null;
  if (self !== null && selfAddress !== null && !seen.has(selfAddress)) {
    const selfVote = sendProtection({
      hasGossipBundle: hasBundle(self),
      ...(self.offerPostQuantum !== undefined
        ? { offerPostQuantum: self.offerPostQuantum }
        : {}),
      ...(self.bundleUsable !== undefined ? { bundleUsable: self.bundleUsable } : {}),
      classicalFallback: contactSettings.classicalFallback,
    });
    if (selfVote.action === "refuse") {
      return {
        action: "refuse",
        reason: "bundle-unusable",
        address: selfAddress,
        detail:
          `gossip: your own Gossip key (${selfAddress}) cannot be encrypted to ` +
          `and classical fallback is off — the self-copy would be unreadable`,
      };
    }
    selfDecision = selfVote;
  }

  // The verification gate, per external recipient: self needs no
  // out-of-band check, and an unpinned recipient (allowed only when
  // blockUnpinned is off) has no pin to verify — it inherits the
  // settings' worst honest answer: warn when warning, block when
  // requiring verification (§7.4).
  let warnUnverified = false;
  for (const { row, address } of external) {
    if (address === selfAddress) {
      continue;
    }
    const gate =
      row.contact === null
        ? {
            warnUnverified: contactSettings.warnOnUnverified,
            blocked: contactSettings.requireVerificationBeforeSend,
          }
        : verificationGate(row.contact, contactSettings);
    if (gate.blocked) {
      return {
        action: "refuse",
        reason: "verification-blocked",
        address,
        detail:
          row.contact === null
            ? `gossip: ${address} is not pinned and "require verification before ` +
              `sending" is on — nothing is sent until their key is verified (§7.3)`
            : `gossip: ${address}'s fingerprint has not been verified (§7.3) and ` +
              `"require verification before sending" is on — nothing is sent`,
      };
    }
    if (gate.warnUnverified) {
      warnUnverified = true;
    }
  }

  // The format vote: the envelope only when everyone would get it.
  // External rows vote; self votes too (the self-copy must be openable),
  // whether appended here or typed into the To list. For the downgrade
  // *flag*, self is excluded — the sender chose the group, and their
  // own capability is not a loss the flag reports (§7.6).
  const externalVotes = [...decisions.entries()]
    .filter(([address]) => address !== selfAddress)
    .map(([, decision]) => decision.mode);
  let selfMode: ProtectionMode | null = null;
  if (selfDecision !== null) {
    selfMode = selfDecision.mode;
  } else if (selfAddress !== null) {
    const typed = decisions.get(selfAddress);
    if (typed !== undefined) {
      selfMode = typed.mode;
    }
  }
  const groupVotes =
    selfMode === null ? externalVotes : [...externalVotes, selfMode];
  const allPostQuantum =
    groupVotes.length > 0 && groupVotes.every((m) => m === "post-quantum");
  const format: MessageFormat = allPostQuantum ? "gossip" : "openpgp";
  const downgraded =
    format === "openpgp" && externalVotes.some((m) => m === "post-quantum");

  // Rows report what the recipient *actually gets* — the message's
  // format, not their individual vote. The vote decides the format;
  // showing alice "post-quantum" on a message that went OpenPGP would
  // be the overlay lying about the wire. The loss itself is carried
  // by the message-level `downgraded` flag, and the badge is each
  // recipient's capability (§4.6).
  const messageMode: ProtectionMode = format === "gossip" ? "post-quantum" : "classical";
  const resolved: ResolvedRecipient[] = external.map(({ row, address }) => {
    const decision = decisions.get(address);
    // decisions has an entry for every external row — set above in
    // the same loop — but noUncheckedIndexedAccess still wants the
    // guard, and a missing entry is a bug worth naming.
    if (decision === undefined) {
      throw new CryptoError(
        `gossip/core: internal: no send decision for ${address}`,
      );
    }
    return {
      address,
      mode: messageMode,
      badge: decision.badge,
      // Self is trusted by construction — your own fingerprint needs
      // no out-of-band comparison (§7.3), however it arrived.
      verified: address === selfAddress && self !== null ? true : row.contact?.verified ?? false,
    };
  });
  if (self !== null && selfAddress !== null && selfDecision !== null) {
    resolved.push({
      address: selfAddress,
      mode: messageMode,
      badge: selfDecision.badge,
      verified: true,
    });
  }

  return {
    action: "send",
    format,
    recipients: resolved,
    downgraded,
    warnUnverified,
  };
}

/**
 * The decryption banner (SPEC.md §7.5, issue #6 deliverables 2 and 5).
 *
 * When `readingDecision` answers `show-banner`, the content script
 * calls {@link renderBanner}: a small control strip inserted between
 * the message header and the body, carrying the sender's badge and the
 * two actions — **Decrypt** and **Leave plain**.
 *
 * Two properties are structural rather than incidental:
 *
 * - **It builds elements, never markup.** No `innerHTML`, no string
 *   concatenation into the page: every node is created with
 *   `createElement` and every piece of text with `textContent`, so
 *   nothing from a message (or a sender's name) can ever be parsed as
 *   HTML. The banner contains buttons and a badge, and *only* those —
 *   a test asserts it never carries message text, because plaintext
 *   belongs in the sandboxed iframe (SPEC.md §3), not in a node the
 *   content script can read.
 * - **It anchors through the canary's selectors.** The insertion point
 *   comes from `GMAIL_SELECTORS`, and a missing anchor is a typed
 *   failure naming the selector — Gmail's DOM shifting must surface as
 *   a loud, specific error, never as a banner quietly rendered
 *   somewhere the user will not see it (THREAT_MODEL risk #1).
 *
 * Rendering is idempotent: re-rendering a banner for a message
 * replaces the previous one, so a settings change or a re-render loop
 * cannot stack controls on one message.
 */

import { ParseError, type SignatureBadge } from "@gossip/core";

import { GMAIL_SELECTORS } from "./selectors.js";

/** Our own class — not a Gmail one, so it lives here, not in `selectors.ts`. */
const BANNER_CLASS = "gossip-banner";

/** Our own class for the badge span. */
const BADGE_CLASS = "gossip-badge";

/** Badge labels, one per §7.5 answer. */
const BADGE_TEXT: Readonly<Record<SignatureBadge, string>> = Object.freeze({
  "identity-signed": "Identity-signed",
  unverified: "Unverified sender",
  "classical-only": "Classical only",
});

const BADGES = Object.freeze(Object.keys(BADGE_TEXT) as SignatureBadge[]);

/** What the banner needs to render and wire up. */
export interface BannerOptions {
  /** The §7.5 badge for this message. */
  readonly badge: SignatureBadge;
  /** Invoked by the Decrypt button. */
  readonly onDecrypt: () => void;
  /** Invoked by the Leave plain button. */
  readonly onLeavePlain: () => void;
}

/** The banner currently inside a message root, if any. */
export function findBanner(messageRoot: Element): HTMLElement | null {
  if (messageRoot === null || typeof messageRoot !== "object") {
    throw new ParseError("gossip: findBanner needs a message root element");
  }
  return messageRoot.querySelector<HTMLElement>(`.${BANNER_CLASS}`);
}

/** Remove a message's banner; reports whether one was there. */
export function removeBanner(messageRoot: Element): boolean {
  const existing = findBanner(messageRoot);
  if (existing === null) {
    return false;
  }
  existing.remove();
  return true;
}

/**
 * Update the badge on an existing banner — the post-decryption path,
 * when the frame's status ack reports the signature verdict (§7.5:
 * `identity-signed` is only ever claimed *after* a check came back
 * valid).
 *
 * @returns true when a banner was present and updated; false when
 *   there is no banner to update (the caller re-renders instead).
 */
export function updateBannerBadge(
  messageRoot: Element,
  badge: SignatureBadge,
): boolean {
  if (messageRoot === null || typeof messageRoot !== "object") {
    throw new ParseError("gossip: updateBannerBadge needs a message root element");
  }
  if (!(BADGES as readonly string[]).includes(badge)) {
    throw new ParseError(
      `gossip: badge must be one of ${BADGES.join(", ")}, got ${JSON.stringify(badge)}`,
    );
  }
  const span = findBanner(messageRoot)?.querySelector<HTMLElement>(`.${BADGE_CLASS}`);
  if (span === null || span === undefined) {
    return false;
  }
  span.setAttribute("data-gossip-badge", badge);
  span.textContent = BADGE_TEXT[badge];
  return true;
}

/**
 * Render (or re-render) the banner for one message.
 *
 * @param messageRoot - the `messageRoot` element from
 *   `GMAIL_SELECTORS` — one per message.
 * @param options - badge and the two action handlers.
 * @returns the inserted banner element.
 * @throws {ParseError} If the element, badge, or handlers are not the
 *   right shapes, or if Gmail's DOM no longer contains the anchor the
 *   canary guards — the message names the selector that went missing.
 */
export function renderBanner(
  messageRoot: Element,
  options: BannerOptions,
): HTMLElement {
  if (messageRoot === null || typeof messageRoot !== "object") {
    throw new ParseError("gossip: renderBanner needs a message root element");
  }
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip: renderBanner needs options");
  }
  const { badge, onDecrypt, onLeavePlain } = options;
  if (!(BADGES as readonly string[]).includes(badge)) {
    throw new ParseError(
      `gossip: badge must be one of ${BADGES.join(", ")}, got ${JSON.stringify(badge)}`,
    );
  }
  if (typeof onDecrypt !== "function" || typeof onLeavePlain !== "function") {
    throw new ParseError("gossip: banner actions must be functions");
  }

  // Anchored through the canary's selector: if this throws, Gmail's
  // DOM has moved and the canary's fixture is stale — exactly the
  // loud failure risk #1 asks for.
  const anchor = messageRoot.querySelector(GMAIL_SELECTORS.bannerAnchor);
  if (anchor === null) {
    throw new ParseError(
      `gossip: Gmail DOM shifted — no element matches ` +
        `${GMAIL_SELECTORS.bannerAnchor} inside the message root`,
    );
  }

  const document = messageRoot.ownerDocument;

  // Re-render replaces: a settings change must not stack banners.
  removeBanner(messageRoot);

  const banner = document.createElement("div");
  banner.className = BANNER_CLASS;
  banner.setAttribute("data-gossip-banner", "1");
  banner.setAttribute("role", "group");
  banner.setAttribute("aria-label", "Gossip message controls");

  const badgeSpan = document.createElement("span");
  badgeSpan.className = BADGE_CLASS;
  badgeSpan.setAttribute("data-gossip-badge", badge);
  // Text, not markup: a sender's name can never be parsed as HTML.
  badgeSpan.textContent = BADGE_TEXT[badge];
  banner.appendChild(badgeSpan);

  const decrypt = document.createElement("button");
  decrypt.type = "button";
  decrypt.setAttribute("data-gossip-action", "decrypt");
  decrypt.textContent = "Decrypt";
  decrypt.addEventListener("click", onDecrypt);
  banner.appendChild(decrypt);

  const leavePlain = document.createElement("button");
  leavePlain.type = "button";
  leavePlain.setAttribute("data-gossip-action", "leave-plain");
  leavePlain.textContent = "Leave plain";
  leavePlain.addEventListener("click", onLeavePlain);
  banner.appendChild(leavePlain);

  // Between the header and the body, where Gmail's own notices sit.
  anchor.insertAdjacentElement("beforebegin", banner);
  return banner;
}

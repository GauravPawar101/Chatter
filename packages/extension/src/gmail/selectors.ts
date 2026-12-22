/**
 * Every Gmail DOM selector Gossip uses, in one file (SPEC.md §3,
 * THREAT_MODEL.md risk #1 "Gmail DOM drift").
 *
 * Gmail's class names are obfuscated, undocumented, and change without
 * notice. Two rules keep that from becoming an unmaintainable mess
 * spread across the codebase:
 *
 * 1. **One file.** No other module may contain a Gmail class name,
 *    attribute, or selector string — when Gmail's DOM shifts, the fix
 *    happens here and nowhere else. `test/selectors.test.ts` enforces
 *    this by reading every other source file and failing if one of
 *    these strings appears outside this module.
 * 2. **A canary.** The same test matches each selector against a
 *    checked-in, synthetic snapshot of Gmail's markup
 *    (`test/fixtures/*.html`). The snapshot is the contract: when a
 *    refreshed snapshot stops matching, the canary fails loudly and
 *    the selectors must be re-derived before anyone ships a reading
 *    path built on them.
 *
 * The snapshot is synthetic on purpose (AGENTS.md §1.1: no real user
 * mail in fixtures) and carries a marker the canary checks for, so a
 * real Gmail page pasted in by accident fails the suite rather than
 * quietly becoming a fixture.
 *
 * Selectors are written as literal strings — the isolation check
 * compares text — and each one carries the Gmail class it depends on,
 * so the next reader can search Gmail's markup for it directly.
 */

/**
 * The selector table. Every key is a landmark the reading or
 * composing path needs; `null`-free by construction, so a caller
 * cannot forget to look something up.
 */
export const GMAIL_SELECTORS = Object.freeze({
  /**
   * One element per message in a conversation. `data-legacy-message-id`
   * is Gmail's own stable id attribute — prefer it over class names
   * where a choice exists, because attributes outlive obfuscated classes.
   */
  messageRoot: "div.adn[data-legacy-message-id]",

  /**
   * The rendered message body: ciphertext text (and, after decryption,
   * the banner's target) lives here. Gmail swaps classes when it
   * re-renders a message, so this is the selector most likely to drift —
   * hence the canary.
   */
  messageBody: "div.a3s.aiL",

  /** Subject line in conversation view (`h3.h7`). */
  subject: "h3.h7",

  /** Sender's address chip (`span.gD`) — feeds the per-contact lookup. */
  senderAddress: "span.gD",

  /**
   * Where the decryption banner is inserted: immediately *before* the
   * message body, inside the message root, so it sits between the
   * header and the content the way Gmail's own notices do.
   */
  bannerAnchor: "div.a3s",

  // --- Compose window (the overlay's landmarks, SPEC.md §7.6) ---
  // Compose markup is documented by attribute rather than obfuscated
  // class: Gmail's ARIA labels and `name` attributes are stable
  // because Google's own tests and screen-reader support depend on
  // them, while compose classes churn. Feature code must scope every
  // one of these to {@link composeRoot} — the selectors themselves
  // are deliberately unscoped so they read as the documented
  // landmarks they are, and an unscoped query that matches a
  // minimized draft is a bug the compose tests own.

  /**
   * The compose dialog: Gmail keeps several stacked (minimized drafts
   * too), so every other compose selector is queried *inside* this.
   * `role="dialog"` is the documented stable handle.
   */
  composeRoot: "div[role=\"dialog\"]",

  /** The To/Cc recipient entry field (`aria-label="To recipients"`). */
  composeTo: "[aria-label=\"To recipients\"]",

  /** The subject input — Gmail's own `name="subjectbox"`, long-stable. */
  composeSubject: "input[name=\"subjectbox\"]",

  /**
   * The compose body: `aria-label="Message Body"` on the editable
   * div (`g_editable`, `role="textbox"` in real markup — the label
   * is the part that is documented and versioned by Google).
   */
  composeBody: "div[aria-label=\"Message Body\"]",

  /**
   * The send button — an `aria-label` that *starts with* `Send`
   * (localized text follows: "Send (Ctrl+Enter)"), scoped to the
   * dialog so a toolbar button elsewhere cannot match.
   */
  composeSend: "[role=\"button\"][aria-label^=\"Send\"]",

  /**
   * A committed recipient chip. Gmail puts every address the user
   * committed to To/Cc in a chip carrying the same hovercard id
   * attribute the conversation view uses for senders — the overlay
   * reads recipients from chips *inside* the dialog, never from the
   * free-text field, because only chips are addresses Gmail has
   * accepted.
   */
  composeRecipient: "[data-hovercard-id]",
});

/** The keys of {@link GMAIL_SELECTORS}, for iterating in tests and UI code. */
export const GMAIL_SELECTOR_NAMES = Object.freeze(
  Object.keys(GMAIL_SELECTORS) as (keyof typeof GMAIL_SELECTORS)[],
);

/**
 * The class tokens and attribute clauses each selector depends on,
 * derived once from the table itself so the isolation check cannot
 * drift from the selectors it guards.
 *
 * `div.adn[data-legacy-message-id]` → `adn`, `data-legacy-message-id`.
 * `div[role="dialog"]` → `role="dialog"` — an attribute with a value
 * keeps its whole clause, because the *value* is the Gmail-specific
 * knowledge (`subjectbox`, `Message Body`); the bare attribute name
 * (`role`, `aria-label`) is web vocabulary any file may use, and
 * flagging it would make the isolation check cry wolf until someone
 * turned it off.
 */
export function selectorTokens(selector: string): string[] {
  const tokens = new Set<string>();
  // Class names: any `.name` that is not a pseudo-class (`:hover`).
  for (const match of selector.matchAll(/\.([A-Za-z][\w-]*)/g)) {
    const token = match[1];
    if (token !== undefined) {
      tokens.add(token);
    }
  }
  // Attribute clauses: everything inside `[...]`, so a valueless
  // attribute yields its name and a valued one yields name+value.
  for (const match of selector.matchAll(/\[([^\]]+)\]/g)) {
    const token = match[1]?.trim();
    if (token !== undefined && token !== "") {
      tokens.add(token);
    }
  }
  return [...tokens];
}

/**
 * The thread id for a message root — Gmail's own stable attribute.
 *
 * This reads the attribute *here*, not in `reader.ts`, because the
 * attribute name is Gmail DOM knowledge and the one-file rule (the
 * canary) checks every other source file for it. When Gmail renames
 * the attribute, this function and the `messageRoot` selector are the
 * only places to fix.
 *
 * @returns the id, or null when the element is not a message root —
 *   a caller that passes the wrong element gets "no thread", never an
 *   exception it might swallow into a wrong-but-plausible id.
 */
export function threadIdOf(messageRoot: Element): string | null {
  if (messageRoot === null || typeof messageRoot !== "object") {
    return null;
  }
  return messageRoot.getAttribute("data-legacy-message-id");
}

/**
 * The subject line for a message root — Gmail renders one heading per
 * message in conversation view, and it is the subject the §8 index
 * entry carries beside the body. Like {@link threadIdOf}, the Gmail
 * selector lives here so the isolation check keeps holding.
 *
 * @returns the trimmed subject, or null when the element is not a
 *   message root, the heading is missing, or its text is blank — a
 *   caller treats null as "no subject", never as the empty string a
 *   stored entry could be keyed by.
 */
export function subjectOf(messageRoot: Element): string | null {
  if (messageRoot === null || typeof messageRoot !== "object") {
    return null;
  }
  const heading = messageRoot.querySelector(GMAIL_SELECTORS.subject);
  if (heading === null) {
    return null;
  }
  const subject = (heading.textContent ?? "").trim();
  return subject === "" ? null : subject;
}

/**
 * The sender's address for a message root — the chip Gmail renders
 * with the hovercard id. Like {@link threadIdOf}, the Gmail attribute
 * lives here so the isolation check keeps holding.
 *
 * @returns the address, or null when the chip is missing or empty —
 *   an unknown sender must look like an unknown sender to the contact
 *   lookup, never like the empty string matching some stored entry.
 */
export function senderAddressOf(messageRoot: Element): string | null {
  if (messageRoot === null || typeof messageRoot !== "object") {
    return null;
  }
  const chip = messageRoot.querySelector(GMAIL_SELECTORS.senderAddress);
  if (chip === null) {
    return null;
  }
  return hovercardAddressOf(chip);
}

/**
 * The address on any hovercard chip — senders in the conversation
 * (§7.5) and committed recipients in the compose dialog (§7.6) carry
 * the same Gmail attribute, so the attribute literal lives here
 * exactly once, under the one-file rule.
 *
 * @returns the address, or null when the chip has no usable value —
 *   a caller treats null as "this chip is not an address", never as
 *   the empty string matching some stored entry.
 */
export function hovercardAddressOf(chip: Element): string | null {
  if (chip === null || typeof chip !== "object") {
    return null;
  }
  const address = chip.getAttribute("data-hovercard-id");
  return address === null || address === "" ? null : address;
}

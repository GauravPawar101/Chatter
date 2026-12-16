/**
 * Message-format detection (SPEC.md §2.5).
 *
 * The reading path must know which format it is looking at before it
 * can do anything with it: the OpenPGP default — the common case — or
 * a Gossip envelope. This module answers that over raw message text
 * and deliberately does the *least* work that can be called an answer:
 *
 * - **Locate, never parse.** Find the earliest `BEGIN` of either kind,
 *   then the matching `END` of that same kind after it. No base64, no
 *   packets, no verification — those belong to the parsers, which run
 *   only once a format is known. The OpenPGP delimiters are plain text
 *   here: `@gossip/core` has no `openpgp` dependency and gains no PGP
 *   knowledge beyond these two strings.
 * - **Three answers, not two.** `encrypted` (a complete block, with
 *   its exact text and offsets so the caller can lift it out
 *   verbatim), `truncated` (a `BEGIN` with no matching `END` — raw
 *   ciphertext must be *warned about*, not rendered as if it were
 *   plain), and `none`.
 * - **Earliest wins.** If both formats appear, the first `BEGIN` is
 *   the message's own ciphertext; later ones are quoted history.
 *
 * Detection runs over arbitrary third-party text on every message the
 * user opens, so for a *string* input it never throws: hostile or
 * malformed text produces one of the three answers. Only a non-string
 * — a caller bug — is `ParseError`.
 */

import { ARMOR_BEGIN, ARMOR_END } from "./armor.js";
import { ParseError } from "./errors.js";

/** The two formats the reading path must tell apart (SPEC.md §2.5). */
export type MessageFormat = "openpgp" | "gossip";

/** OpenPGP message delimiters — text constants only, no PGP knowledge. */
export const PGP_MESSAGE_BEGIN = "-----BEGIN PGP MESSAGE-----";
export const PGP_MESSAGE_END = "-----END PGP MESSAGE-----";

/** Gossip envelope message delimiters (SPEC.md §2.3). */
export const GOSSIP_MESSAGE_BEGIN = ARMOR_BEGIN;
export const GOSSIP_MESSAGE_END = ARMOR_END;

/** A complete ciphertext block located in a message body. */
export interface DetectedBlock {
  /** Which format the block is in. */
  readonly format: MessageFormat;
  /** The block's exact text, delimiters included, byte for byte. */
  readonly text: string;
  /** Index of the first character of the `BEGIN` line (inclusive). */
  readonly start: number;
  /** Index just past the `END` line's newline, if present (exclusive). */
  readonly end: number;
}

/** The answer: complete block, unterminated block, or nothing. */
export type MessageDetection =
  | { readonly state: "none" }
  | { readonly state: "encrypted"; readonly block: DetectedBlock }
  | { readonly state: "truncated"; readonly format: MessageFormat };

const FORMATS: readonly {
  readonly format: MessageFormat;
  readonly begin: string;
  readonly end: string;
}[] = Object.freeze([
  { format: "openpgp", begin: PGP_MESSAGE_BEGIN, end: PGP_MESSAGE_END },
  { format: "gossip", begin: GOSSIP_MESSAGE_BEGIN, end: GOSSIP_MESSAGE_END },
]);

/**
 * Detect the first ciphertext block in a message body (SPEC.md §2.5).
 *
 * @param text - the message body, as Gmail rendered it.
 * @returns `encrypted` with the block's text and offsets, `truncated`
 *   when a `BEGIN` has no matching `END` after it, or `none`.
 * @throws {ParseError} If `text` is not a string — a caller bug, and
 *   the only error this function ever raises. Any *string*, however
 *   hostile, yields one of the three answers without throwing.
 *
 * @example
 * ```ts
 * detectMessage("Hi!\n-----BEGIN PGP MESSAGE-----\n...\n-----END PGP MESSAGE-----");
 * // → { state: "encrypted", block: { format: "openpgp", … } }
 *
 * detectMessage("-----BEGIN GOSSIP MESSAGE-----\nbroken");
 * // → { state: "truncated", format: "gossip" }
 * ```
 */
export function detectMessage(text: string): MessageDetection {
  if (typeof text !== "string") {
    throw new ParseError("gossip/core: detectMessage needs a string");
  }

  // Earliest BEGIN of either format — the message's own ciphertext
  // comes before anything it quotes.
  let earliest: { format: MessageFormat; begin: string; end: string; index: number } | null =
    null;
  for (const entry of FORMATS) {
    const index = text.indexOf(entry.begin);
    if (index < 0) {
      continue;
    }
    if (earliest === null || index < earliest.index) {
      earliest = { ...entry, index };
    }
  }
  if (earliest === null) {
    return { state: "none" };
  }

  // The matching END of the *same* kind, searched only after the BEGIN
  // — an END that precedes it belongs to a different block.
  const bodyStart = earliest.index + earliest.begin.length;
  const endIndex = text.indexOf(earliest.end, bodyStart);
  if (endIndex < 0) {
    return { state: "truncated", format: earliest.format };
  }

  let end = endIndex + earliest.end.length;
  // Include the newline that terminates the END line, so the lifted
  // text is exactly what a parser would consume.
  if (text.charCodeAt(end) === 10 /* \n */) {
    end += 1;
  } else if (text.charCodeAt(end) === 13 /* \r */ && text.charCodeAt(end + 1) === 10) {
    end += 2;
  }

  return {
    state: "encrypted",
    block: {
      format: earliest.format,
      text: text.slice(earliest.index, end),
      start: earliest.index,
      end,
    },
  };
}

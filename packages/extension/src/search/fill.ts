/**
 * Turning decrypted plaintext into an indexable record (SPEC.md
 * §8; issue #9 deliverable 2's content half).
 *
 * The split decides what a search hit will show, so it follows the
 * same rule the renderer does (§7.5): try the §7.6 payload — it
 * carries the real subject — and fall back to reading the whole
 * text as body with Gmail's own subject beside it. Two details are
 * deliberate:
 *
 * - **Only `ParseError` falls back.** A payload this build cannot
 *   read is either OpenPGP mail (no payload — the expected case) or
 *   a future/corrupt version; both render and index the raw text,
 *   which is the *more* data, never less. Any other error escaping
 *   `decodeComposePayload` would be a contract violation in core —
 *   swallowed here it would hide a bug behind a silently different
 *   index, so it propagates.
 * - **Gmail's subject is fair input.** For OpenPGP mail the real
 *   subject is plaintext in the page's own Subject header — the
 *   content script legitimately reads it and passes it along; the
 *   index seals it like everything else, but there is no secret
 *   being given away by using it.
 */

import { ParseError, decodeComposePayload } from "@gossip/core";

/** What one decrypted message becomes in the index. */
export interface IndexableText {
  /** The subject to search on — payload subject, else Gmail's. */
  readonly subject: string;
  /** The body — the payload's, or the whole text for raw mail. */
  readonly body: string;
}

/**
 * Split decrypted plaintext into subject and body for indexing.
 *
 * @param plaintext - what the frame decrypted.
 * @param gmailSubject - Gmail's own Subject header text for this
 *   message, or `null` when the page did not expose one.
 */
export function splitIndexable(
  plaintext: string,
  gmailSubject: string | null,
): IndexableText {
  const fallbackSubject = (gmailSubject ?? "").trim();
  let payload;
  try {
    payload = decodeComposePayload(new TextEncoder().encode(plaintext));
  } catch (error) {
    if (error instanceof ParseError) {
      // Not a §7.6 payload: OpenPGP mail (or a version this build
      // does not know). The whole text is the body; the subject is
      // what the page already shows in the clear.
      return { subject: fallbackSubject, body: plaintext };
    }
    // Anything else is a contract violation in core — surface it.
    throw error;
  }
  const payloadSubject =
    payload.subject !== null && payload.subject.trim() !== ""
      ? payload.subject.trim()
      : fallbackSubject;
  return { subject: payloadSubject, body: payload.body };
}

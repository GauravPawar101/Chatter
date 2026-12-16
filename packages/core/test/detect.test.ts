/**
 * Message-format detection (SPEC.md §2.5).
 *
 * The reading path trusts this to say which parser to hand a message
 * to, so the tests hold it to the §2.5 rules: the block is located,
 * not parsed (the lifted text and offsets are asserted against the
 * input directly, not round-tripped through our own parser), the three
 * answers are exhaustive and distinct, earliest wins when both formats
 * appear, and — because this runs over arbitrary third-party text on
 * every message the user opens — a string of anything at all produces
 * an answer rather than an exception.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  GOSSIP_MESSAGE_BEGIN,
  GOSSIP_MESSAGE_END,
  PGP_MESSAGE_BEGIN,
  PGP_MESSAGE_END,
  ParseError,
  dearmorBlock,
  detectMessage,
} from "../src/index";

const PGP_BLOCK = [
  PGP_MESSAGE_BEGIN,
  "",
  "hQIMA8xY0vTestNotARealCiphertextAQoQFakeBase64Body",
  "=AbCd",
  PGP_MESSAGE_END,
  "",
].join("\n");

const GOSSIP_BLOCK = [
  GOSSIP_MESSAGE_BEGIN,
  "Version: 1",
  "Suite: gossip-default",
  "",
  "R0NJb3kxMHwxfDQwOTYyfFh8YWJj",
  GOSSIP_MESSAGE_END,
  "",
].join("\n");

describe("detectMessage — the three answers", () => {
  it("answers none for a plain message", () => {
    expect(detectMessage("Hi Alice, see you Thursday.")).toEqual({
      state: "none",
    });
    expect(detectMessage("")).toEqual({ state: "none" });
    // A *mention* of a delimiter is not a block: detection requires
    // the full BEGIN line, so prose cannot trip the reading path.
    expect(detectMessage("watch out for BEGIN PGP MESSAGE someday")).toEqual({
      state: "none",
    });
  });

  it("answers encrypted for a complete OpenPGP block", () => {
    const text = `Hi!\n\n${PGP_BLOCK}`;
    const detection = detectMessage(text);
    expect(detection.state).toBe("encrypted");
    if (detection.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(detection.block.format).toBe("openpgp");
    // The lifted block is the input's own bytes at the reported
    // offsets — asserted against the string, not through a parser.
    expect(detection.block.text).toBe(PGP_BLOCK);
    expect(text.slice(detection.block.start, detection.block.end)).toBe(
      PGP_BLOCK,
    );
    expect(text[detection.block.start]).toBe("-");
  });

  it("answers encrypted for a complete Gossip envelope block", () => {
    const text = `Works for me.\n\n${GOSSIP_BLOCK}`;
    const detection = detectMessage(text);
    expect(detection.state).toBe("encrypted");
    if (detection.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(detection.block.format).toBe("gossip");
    expect(detection.block.text).toBe(GOSSIP_BLOCK);
    expect(text.slice(detection.block.start, detection.block.end)).toBe(
      GOSSIP_BLOCK,
    );
    // The block this lifts is a real Gossip armor block — it dearmors
    // through the same machinery the parser uses.
    expect(() =>
      dearmorBlock(GOSSIP_MESSAGE_BEGIN, GOSSIP_MESSAGE_END, detection.block.text),
    ).not.toThrow();
  });

  it("answers truncated when a BEGIN has no matching END", () => {
    expect(detectMessage(`${PGP_MESSAGE_BEGIN}\nhQIMAbroken`)).toEqual({
      state: "truncated",
      format: "openpgp",
    });
    expect(
      detectMessage(`${GOSSIP_MESSAGE_BEGIN}\nVersion: 1\nhalf a block`),
    ).toEqual({ state: "truncated", format: "gossip" });
    // An END of the *other* kind does not close this block: pairing
    // BEGIN PGP with END GOSSIP would hand the wrong bytes to a
    // parser.
    expect(
      detectMessage(`${PGP_MESSAGE_BEGIN}\nbody\n${GOSSIP_MESSAGE_END}`),
    ).toEqual({ state: "truncated", format: "openpgp" });
  });

  it("lets an END that precedes the BEGIN belong to a different block", () => {
    // Quoted history: an old block's END, then a fresh BEGIN with no
    // END of its own — the answer must be about the fresh BEGIN.
    const text = `${PGP_MESSAGE_END}\nsome text\n${GOSSIP_MESSAGE_BEGIN}\nno end`;
    expect(detectMessage(text)).toEqual({
      state: "truncated",
      format: "gossip",
    });
  });

  it("picks the earliest BEGIN when both formats appear", () => {
    const gossipFirst = detectMessage(`${GOSSIP_BLOCK}\n\nquoted:\n${PGP_BLOCK}`);
    expect(gossipFirst.state).toBe("encrypted");
    if (gossipFirst.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(gossipFirst.block.format).toBe("gossip");
    expect(gossipFirst.block.text).toBe(GOSSIP_BLOCK);

    const pgpFirst = detectMessage(`${PGP_BLOCK}\n\nquoted:\n${GOSSIP_BLOCK}`);
    expect(pgpFirst.state).toBe("encrypted");
    if (pgpFirst.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(pgpFirst.block.format).toBe("openpgp");
    expect(pgpFirst.block.text).toBe(PGP_BLOCK);
  });

  it("keeps the delimiters and their line endings byte for byte", () => {
    // CRLF input: the block text must be the input's own slice, CRLF
    // and all — the caller lifts bytes out, it does not re-serialize.
    const crlf = `${PGP_MESSAGE_BEGIN}\r\n\r\nbody\r\n${PGP_MESSAGE_END}\r\n`;
    const detection = detectMessage(crlf);
    expect(detection.state).toBe("encrypted");
    if (detection.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(detection.block.text).toBe(crlf);
    expect(crlf.slice(detection.block.start, detection.block.end)).toBe(crlf);
  });

  it("includes the END line's newline in the lifted block", () => {
    const withNewline = `${PGP_BLOCK}`;
    const without = withNewline.replace(/\n$/, "");
    const a = detectMessage(withNewline);
    const b = detectMessage(without);
    expect(a.state).toBe("encrypted");
    expect(b.state).toBe("encrypted");
    if (a.state !== "encrypted" || b.state !== "encrypted") {
      throw new Error("unreachable");
    }
    // One block ends with the newline after END, one at END itself —
    // both are complete; only the trailing whitespace differs.
    expect(a.block.text.endsWith(PGP_MESSAGE_END + "\n")).toBe(true);
    expect(b.block.text.endsWith(PGP_MESSAGE_END)).toBe(true);
    expect(withNewline.slice(a.block.start, a.block.end)).toBe(a.block.text);
    expect(without.slice(b.block.start, b.block.end)).toBe(b.block.text);
  });

  it("refuses a non-string with ParseError, and only that", () => {
    expect(() => detectMessage(null as never)).toThrow(ParseError);
    expect(() => detectMessage(42 as never)).toThrow(ParseError);
    expect(() => detectMessage({} as never)).toThrow(ParseError);
    expect(() => detectMessage(new Uint8Array(4) as never)).toThrow(ParseError);
  });

  it("never throws for any string — detection runs over hostile text", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 400 }), async (text) => {
        // The contract (SPEC §2.5): any string yields one of the three
        // answers. A thrown error here would be an uncaught exception
        // in the content script, on someone else's message.
        const detection = detectMessage(text);
        expect(["none", "encrypted", "truncated"]).toContain(detection.state);
        if (detection.state === "encrypted") {
          // The reported offsets always slice back to the block.
          expect(text.slice(detection.block.start, detection.block.end)).toBe(
            detection.block.text,
          );
          expect(detection.block.text).toContain(
            detection.block.format === "openpgp"
              ? PGP_MESSAGE_BEGIN
              : GOSSIP_MESSAGE_BEGIN,
          );
        }
        if (detection.state === "truncated") {
          expect(text).toContain(
            detection.format === "openpgp" ? PGP_MESSAGE_BEGIN : GOSSIP_MESSAGE_BEGIN,
          );
        }
      }),
    );
  });

  it("distinguishes a truncated block from a complete one on real-shaped input", async () => {
    // Cutting a complete block anywhere before its END must yield
    // `truncated` — never `encrypted` with a block that reaches past
    // the input — and must never throw.
    const endStart = GOSSIP_BLOCK.indexOf(GOSSIP_MESSAGE_END);
    expect(endStart).toBeGreaterThan(0);
    await fc.assert(
      fc.property(
        fc.integer({
          min: GOSSIP_MESSAGE_BEGIN.length,
          max: endStart,
        }),
        (cut) => {
          const detection = detectMessage(GOSSIP_BLOCK.slice(0, cut));
          expect(detection.state).toBe("truncated");
        },
      ),
    );
  });
});

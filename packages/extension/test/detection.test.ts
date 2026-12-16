/**
 * Format detection over the Gmail snapshot (SPEC.md §2.5, issue #6
 * deliverable 1).
 *
 * `detectMessage` is pure text logic; this suite closes the gap between
 * it and the reading path: the message bodies must be *extracted
 * through the canary's selectors* from the checked-in Gmail snapshot,
 * and each must be identified as the format its fixture message
 * carries — OpenPGP in the first message (the default, so the common
 * case), the Gossip envelope in the second.
 *
 * If either layer drifts — Gmail's DOM so the body selector stops
 * matching, or detection so a complete block stops being recognized —
 * this fails, which is the deliverable's actual claim: encrypted mail
 * is detected *in both formats, from Gmail's markup*, not merely in a
 * unit test's input string.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import { detectMessage, type MessageFormat } from "@gossip/core";

import { GMAIL_SELECTORS } from "../src/gmail/selectors";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

function messageBodies(): string[] {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`canary fixture ${FIXTURE_PATH} is missing`);
  }
  const document = new JSDOM(html).window.document;
  return [...document.querySelectorAll(GMAIL_SELECTORS.messageBody)].map(
    (body) => body.textContent ?? "",
  );
}

describe("detecting formats in Gmail's markup", () => {
  it("identifies each fixture message's format", () => {
    const bodies = messageBodies();
    expect(bodies.length).toBe(2);

    const formats = bodies.map((body): MessageFormat | null => {
      const detection = detectMessage(body);
      return detection.state === "encrypted" ? detection.block.format : null;
    });
    // Message 1 is OpenPGP — the default format, so the common case —
    // and message 2 is the Gossip envelope.
    expect(formats).toEqual(["openpgp", "gossip"]);
  });

  it("lifts the exact ciphertext out of the message body", () => {
    // What the content script hands to the background worker is the
    // block text: asserted against the body it came from, so no
    // re-serialization can slip in between extraction and detection.
    for (const body of messageBodies()) {
      const detection = detectMessage(body);
      expect(detection.state).toBe("encrypted");
      if (detection.state !== "encrypted") {
        throw new Error("unreachable");
      }
      expect(body.slice(detection.block.start, detection.block.end)).toBe(
        detection.block.text,
      );
      expect(detection.block.text.startsWith("-----BEGIN ")).toBe(true);
      expect(detection.block.text).toContain("-----END ");
    }
  });
});

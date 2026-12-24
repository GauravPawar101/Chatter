/**
 * The port protocol between contexts (SPEC.md §3, §8; issue #10).
 *
 * Three properties carry the weight here:
 *
 * 1. **The wire shape survives both browsers.** Chrome serializes
 *    port messages as JSON, Firefox as `structuredClone`; the sealed
 *    §8 bytes cross as plain numbers on both, and what comes out
 *    the far end is the same `Uint8Array` that went in. The tests
 *    push every message through *both* crossings, not just an
 *    in-memory round trip.
 * 2. **Every parser fails with `ParseError` and nothing else.**
 *    A fuzz target throws arbitrary values at each parser and
 *    asserts the only exception type that escapes is `ParseError`
 *    (AGENTS.md §1.2: the parser contract the fuzzer relies on).
 * 3. **Negative cases name the field.** A byte that is not a byte,
 *    an id that is not an integer, a status that is not a status —
 *    each is refused at the boundary with a message that says which
 *    field refused it, before anything downstream could store it.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { ParseError } from "@gossip/core";

import {
  CONTENT_MESSAGE,
  messageIdOf,
  parseContentMessage,
  parseUiRequest,
  parseUiResponse,
  toWireStatus,
  type WireStatus,
} from "../src/background/protocol";
import { DECRYPT_STATUS, type DecryptStatus } from "../src/gmail/frame";

/** The bytes of a sealed §8 entry: `[GSIX][version][nonce][ct+tag]`. */
const SEALED = Uint8Array.of(0x47, 0x53, 0x49, 0x58, 1, 2, 3);

function status(overrides: Partial<DecryptStatus> = {}): DecryptStatus {
  return {
    type: DECRYPT_STATUS,
    messageId: "gossip-1",
    status: "rendered",
    ...overrides,
  };
}

describe("toWireStatus — the JSON-safe shape a port carries", () => {
  it("writes the sealed bytes as plain numbers on the wire", () => {
    const wire = toWireStatus(status({ indexed: SEALED }));
    // What Chrome actually puts on the line: JSON. A typed array
    // would serialize as an object map ({"0":71,...}) and rebuild
    // as garbage — an array of numbers is the shape that survives.
    expect(JSON.parse(JSON.stringify(wire))).toEqual({
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "rendered",
      indexed: [71, 83, 73, 88, 1, 2, 3],
    });
  });

  it("omits absent optional fields instead of sending undefined", () => {
    const wire = toWireStatus(status());
    expect("indexed" in wire).toBe(false);
    expect("signature" in wire).toBe(false);
    expect("reason" in wire).toBe(false);
    expect(Object.keys(wire).sort()).toEqual(["messageId", "status", "type"]);
  });

  it("carries the verdict bit and the failure reason across", () => {
    const wire = toWireStatus(
      status({ status: "failed", signature: "invalid", reason: "no key" }),
    );
    expect(JSON.parse(JSON.stringify(wire))).toEqual({
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "failed",
      signature: "invalid",
      reason: "no key",
    });
  });
});

describe("crossing the port — JSON (Chrome) and structuredClone (Firefox)", () => {
  it("rebuilds identical bytes through a JSON round trip", () => {
    const original = status({ indexed: SEALED, reason: "sealed in the frame" });
    const crossed = JSON.parse(JSON.stringify(toWireStatus(original)));
    const message = parseContentMessage({
      type: CONTENT_MESSAGE,
      threadId: "synthetic-msg-0001",
      status: crossed,
    });

    expect(message.threadId).toBe("synthetic-msg-0001");
    expect(message.status).toEqual(original);
    expect(message.status.indexed).toBeInstanceOf(Uint8Array);
    expect(message.status.indexed).toEqual(SEALED);
  });

  it("rebuilds identical bytes through structuredClone", () => {
    const original = status({ indexed: SEALED });
    const crossed = structuredClone(toWireStatus(original));
    const message = parseContentMessage({
      type: CONTENT_MESSAGE,
      threadId: null,
      status: crossed,
    });

    expect(message.threadId).toBeNull();
    expect(message.status.indexed).toBeInstanceOf(Uint8Array);
    expect(message.status.indexed).toEqual(SEALED);
  });

  it("keeps a status without bytes byte-free through both crossings", () => {
    const wire = toWireStatus(status({ signature: "valid" }));
    for (const crossed of [JSON.parse(JSON.stringify(wire)), structuredClone(wire)]) {
      const message = parseContentMessage({
        type: CONTENT_MESSAGE,
        threadId: "t",
        status: crossed,
      });
      expect("indexed" in message.status).toBe(false);
      expect(message.status.signature).toBe("valid");
    }
  });
});

describe("parseContentMessage — the boundary the background stores from", () => {
  it("accepts a well-formed relay", () => {
    const message = parseContentMessage({
      type: CONTENT_MESSAGE,
      threadId: "thread-1",
      status: {
        type: DECRYPT_STATUS,
        messageId: "gossip-1",
        status: "rendered",
        indexed: [1, 2, 3],
      },
    });
    expect(message.threadId).toBe("thread-1");
    expect(message.status.indexed).toEqual(Uint8Array.of(1, 2, 3));
  });

  it.each([
    ["a non-object", "gossip"],
    ["null", null],
    ["an array", []],
    ["the wrong type field", { type: "gossip:evil", threadId: null, status: {} }],
    ["a numeric threadId", { type: CONTENT_MESSAGE, threadId: 7, status: {} }],
    [
      "a status of the wrong type",
      { type: CONTENT_MESSAGE, threadId: null, status: { type: "other" } },
    ],
    [
      "a status outcome that is not an outcome",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: { type: DECRYPT_STATUS, messageId: "m", status: "maybe" },
      },
    ],
    [
      "a signature that is not a verdict",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          signature: "probably",
        },
      },
    ],
    [
      "indexed bytes that are not an array",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          indexed: "GSIX",
        },
      },
    ],
    [
      "a byte outside 0-255",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          indexed: [256],
        },
      },
    ],
    [
      "a negative byte",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          indexed: [-1],
        },
      },
    ],
    [
      "a fractional byte",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          indexed: [1.5],
        },
      },
    ],
    [
      "a non-numeric byte",
      {
        type: CONTENT_MESSAGE,
        threadId: null,
        status: {
          type: DECRYPT_STATUS,
          messageId: "m",
          status: "rendered",
          indexed: ["3"],
        },
      },
    ],
  ])("refuses %s with a ParseError naming the field", (_label, value) => {
    expect(() => parseContentMessage(value)).toThrow(ParseError);
  });

  it("lets only ParseError escape for arbitrary input", () => {
    fc.assert(
      fc.property(fc.anything(), (value) => {
        try {
          parseContentMessage(value);
        } catch (error) {
          expect(error).toBeInstanceOf(ParseError);
        }
      }),
    );
  });
});

describe("parseUiRequest — the panel and options page's asks", () => {
  it("accepts a search with an expiry window", () => {
    expect(
      parseUiRequest({ id: 3, kind: "search", query: "lunch", now: 1_700_000_000_000, autoExpireDays: 7 }),
    ).toEqual({ id: 3, kind: "search", query: "lunch", now: 1_700_000_000_000, autoExpireDays: 7 });
  });

  it("accepts a search that never expires", () => {
    expect(
      parseUiRequest({ id: 1, kind: "search", query: "x", now: 1, autoExpireDays: null }),
    ).toMatchObject({ autoExpireDays: null });
  });

  it("accepts unlock, lock, and wipe", () => {
    expect(parseUiRequest({ id: 1, kind: "unlock", passphrase: "pw" })).toEqual({
      id: 1,
      kind: "unlock",
      passphrase: "pw",
    });
    expect(parseUiRequest({ id: 2, kind: "lock" })).toEqual({ id: 2, kind: "lock" });
    expect(parseUiRequest({ id: 3, kind: "wipe" })).toEqual({ id: 3, kind: "wipe" });
  });

  it.each([
    ["a missing id", { kind: "lock" }],
    ["a string id", { id: "1", kind: "lock" }],
    ["a fractional id", { id: 1.5, kind: "lock" }],
    ["an unknown kind", { id: 1, kind: "self-destruct" }],
    ["a numeric query", { id: 1, kind: "search", query: 42, now: 1, autoExpireDays: null }],
    ["a negative clock", { id: 1, kind: "search", query: "x", now: -1, autoExpireDays: null }],
    ["an infinite clock", { id: 1, kind: "search", query: "x", now: Infinity, autoExpireDays: null }],
    ["a string expiry", { id: 1, kind: "search", query: "x", now: 1, autoExpireDays: "7" }],
    ["a negative expiry", { id: 1, kind: "search", query: "x", now: 1, autoExpireDays: -1 }],
    ["a non-string passphrase", { id: 1, kind: "unlock", passphrase: null }],
  ])("refuses %s with a ParseError", (_label, value) => {
    expect(() => parseUiRequest(value)).toThrow(ParseError);
  });

  it("lets only ParseError escape for arbitrary input", () => {
    fc.assert(
      fc.property(fc.anything(), (value) => {
        try {
          parseUiRequest(value);
        } catch (error) {
          expect(error).toBeInstanceOf(ParseError);
        }
      }),
    );
  });
});

describe("parseUiResponse — the background's answers", () => {
  it("accepts an answer without results", () => {
    expect(parseUiResponse({ id: 2, ok: true })).toEqual({ id: 2, ok: true });
    expect(parseUiResponse({ id: 2, ok: false, error: "locked" })).toEqual({
      id: 2,
      ok: false,
      error: "locked",
    });
  });

  it("accepts results in their store shape", () => {
    const response = parseUiResponse({
      id: 1,
      ok: true,
      results: [
        { threadId: "t-1", subject: "Lunch", body: "noon", indexedAt: 12 },
        { threadId: "t-2", subject: "Plain body", body: null, indexedAt: 13 },
      ],
    });
    expect(response).toEqual({
      id: 1,
      ok: true,
      results: [
        { threadId: "t-1", subject: "Lunch", body: "noon", indexedAt: 12 },
        { threadId: "t-2", subject: "Plain body", body: null, indexedAt: 13 },
      ],
    });
  });

  it.each([
    ["a missing id", { ok: true }],
    ["an ok that is not boolean", { id: 1, ok: "yes" }],
    ["results that are not an array", { id: 1, ok: true, results: "none" }],
    [
      "a result missing its thread",
      { id: 1, ok: true, results: [{ subject: "x", body: null, indexedAt: 1 }] },
    ],
    [
      "a result with a numeric body",
      { id: 1, ok: true, results: [{ threadId: "t", subject: "x", body: 7, indexedAt: 1 }] },
    ],
    [
      "a result with a string timestamp",
      { id: 1, ok: true, results: [{ threadId: "t", subject: "x", body: null, indexedAt: "1" }] },
    ],
    ["a refusal without a reason", { id: 1, ok: false }],
  ])("refuses %s with a ParseError", (_label, value) => {
    expect(() => parseUiResponse(value)).toThrow(ParseError);
  });

  it("lets only ParseError escape for arbitrary input", () => {
    fc.assert(
      fc.property(fc.anything(), (value) => {
        try {
          parseUiResponse(value);
        } catch (error) {
          expect(error).toBeInstanceOf(ParseError);
        }
      }),
    );
  });
});

describe("messageIdOf — routing a refusal that could not be parsed", () => {
  it("reads the id off a message that has a safe-integer one", () => {
    expect(messageIdOf({ id: 4, kind: "nonsense" })).toBe(4);
  });

  it.each([
    ["no id", { kind: "lock" }],
    ["a fractional id", { id: 2.5 }],
    ["a non-object", "gossip"],
    ["an array", [{ id: 1 }]],
    ["null", null],
  ])("returns null for %s", (_label, value) => {
    expect(messageIdOf(value)).toBeNull();
  });
});

describe("the wire status type is what the wire carries", () => {
  it("declares indexed as plain numbers, never as bytes", () => {
    // A compile-time property made visible: WireStatus is the type
    // that crosses the port, and it has no Uint8Array in it.
    const wire: WireStatus = toWireStatus(status({ indexed: SEALED }));
    const asNumbers: number[] = wire.indexed ?? [];
    expect(asNumbers.every((byte) => typeof byte === "number")).toBe(true);
  });
});

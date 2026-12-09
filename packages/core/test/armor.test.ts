/**
 * Armor and the strict base64 codec underneath it.
 *
 * The decoder is the front door for attacker-controlled text, so the tests
 * here are about what it refuses: wrong block sizes, stray characters,
 * misplaced padding, and non-canonical trailing bits.
 */

import { describe, expect, it } from "vitest";
import fc from "fast-check";

import {
  ARMOR_BEGIN,
  ARMOR_END,
  ParseError,
  armor,
  base64Decode,
  base64Encode,
  dearmor,
} from "../src/index";

const utf8 = new TextEncoder();

describe("base64", () => {
  it("matches RFC 4648 §10 vectors", () => {
    const cases: readonly (readonly [string, string])[] = [
      ["", ""],
      ["f", "Zg=="],
      ["fo", "Zm8="],
      ["foo", "Zm9v"],
      ["foob", "Zm9vYg=="],
      ["fooba", "Zm9vYmE="],
      ["foobar", "Zm9vYmFy"],
    ];
    for (const [input, expected] of cases) {
      expect(base64Encode(utf8.encode(input), 0)).toBe(expected);
      expect(new TextDecoder().decode(base64Decode(expected))).toBe(input);
    }
  });

  it("wraps at the requested line length", () => {
    // 72 bytes encode to 96 characters, so the block splits 64 / 32.
    const encoded = base64Encode(new Uint8Array(72), 64);
    const lines = encoded.split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toHaveLength(64);
    expect(lines[1]).toHaveLength(32);
  });

  it("round-trips every length across a block boundary", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 200 }), (bytes) => {
        const encoded = base64Encode(bytes, 0);
        expect(base64Decode(encoded)).toEqual(bytes);
        // With line breaks and stray whitespace, too — that is what a mail
        // client does to the block on its way through.
        const wrapped = base64Encode(bytes, 64).replace(/\n/g, "\n  ");
        expect(base64Decode(wrapped)).toEqual(bytes);
      }),
      { numRuns: 300 },
    );
  });

  it("rejects non-canonical encodings", () => {
    // 'Zg==' is canonical for "f"; 'Zh==' sets bits that must be zero.
    expect(() => base64Decode("Zh==")).toThrow(ParseError);
    expect(() => base64Decode("Zm9vYmE")).toThrow(ParseError); // not a multiple of 4
    expect(() => base64Decode("Zm9v!")).toThrow(ParseError); // stray character
    expect(() => base64Decode("Zm=9")).toThrow(ParseError); // padding in the middle
    expect(() => base64Decode("Zm9vYmFy==")).toThrow(ParseError); // too much padding
    expect(() => base64Decode("=m9v")).toThrow(ParseError); // padding at the start
  });
});

describe("armor", () => {
  const envelope = new Uint8Array([0x47, 0x53, 0x50, 0x31, 1, 2, 3, 4, 5]);

  it("round-trips with and without a suite header", () => {
    for (const text of [armor(envelope), armor(envelope, "gossip-default")]) {
      expect(text.startsWith(ARMOR_BEGIN)).toBe(true);
      expect(text.trimEnd().endsWith(ARMOR_END)).toBe(true);
      expect(dearmor(text)).toEqual(envelope);
    }
  });

  it("accepts CRLF line endings and surrounding whitespace", () => {
    const text = armor(envelope, "gossip-default").replace(/\n/g, "\r\n");
    expect(dearmor(`  \n${text}\n\n`)).toEqual(envelope);
  });

  it("records the suite name it was given", () => {
    expect(armor(envelope, "gossip-paranoid")).toContain(
      "Suite: gossip-paranoid",
    );
    expect(armor(envelope)).not.toContain("Suite:");
  });

  it("rejects a block that is not a Gossip message", () => {
    expect(() => dearmor("just some text")).toThrow(ParseError);
    expect(() => dearmor(ARMOR_BEGIN)).toThrow(ParseError);
    expect(() => dearmor(`${ARMOR_BEGIN}\nVersion: 1\n`)).toThrow(ParseError);
    expect(() => dearmor(`${ARMOR_BEGIN}\n\nAAAA\n${ARMOR_END}`)).toThrow(
      ParseError,
    ); // no header section
    expect(() => dearmor(`${ARMOR_BEGIN}\nSuite: x\n\nAAAA\n${ARMOR_END}`)).toThrow(
      ParseError,
    ); // no Version header
    expect(() =>
      dearmor(`${ARMOR_BEGIN}\nVersion: 1\n\n!!!!\n${ARMOR_END}`),
    ).toThrow(ParseError); // not base64
  });

  it("rejects a block with no closing delimiter", () => {
    expect(() => dearmor(`${ARMOR_BEGIN}\nVersion: 1\n\nAAAA\n`)).toThrow(
      ParseError,
    );
  });

  it("rejects malformed header lines", () => {
    expect(() =>
      dearmor(`${ARMOR_BEGIN}\nVersion 1\n\nAAAA\n${ARMOR_END}`),
    ).toThrow(ParseError);
    expect(() =>
      dearmor(`${ARMOR_BEGIN}\nVersion: 1\nnot a header\n\nAAAA\n${ARMOR_END}`),
    ).toThrow(ParseError);
  });
});

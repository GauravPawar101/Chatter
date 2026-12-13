/**
 * Address normalization and canonicalization (SPEC.md §4).
 *
 * The identity key is bound to a canonical address, so this is the function
 * that decides whether two spellings are the same person. Get it wrong in
 * the permissive direction and a pin covers a mailbox it should not; get it
 * wrong in the strict direction and a contact's pin silently fails to match
 * and their mail falls back to looking unverified. The Gmail-specific rules
 * (dots, `+tag`, googlemail) are therefore tested against the cases that
 * actually differ from generic RFC 5322 behaviour.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  MAX_ADDRESS_LENGTH,
  MAX_LOCAL_PART_LENGTH,
  ParseError,
  addressBytes,
  canonicalizeAddress,
  isValidAddress,
  normalizeAddress,
} from "../src/index";
import { toHex } from "../src/bytes";
import { utf8ToBytes } from "@noble/hashes/utils.js";

describe("normalizeAddress", () => {
  it("trims and lowercases", () => {
    expect(normalizeAddress("  John.Doe@Gmail.COM  ")).toBe(
      "john.doe@gmail.com",
    );
  });

  it("keeps the local part's case-insensitive characters intact", () => {
    // Normalization must not strip anything: `+` and `.` are significant
    // until canonicalization decides otherwise.
    expect(normalizeAddress("john.doe+news@gmail.com")).toBe(
      "john.doe+news@gmail.com",
    );
  });

  it.each([
    ["an empty string", ""],
    ["whitespace only", "   "],
    ["no @", "johndoe"],
    ["two @s", "a@b@gmail.com"],
    ["a leading @", "@gmail.com"],
    ["a trailing @", "johndoe@"],
    ["a leading dot", ".johndoe@gmail.com"],
    ["a trailing dot", "johndoe.@gmail.com"],
    ["a doubled dot", "john..doe@gmail.com"],
    ["a space in the local part", "john doe@gmail.com"],
    ["an @ in the local part", "john@doe@gmail.com"],
    ["no domain dot", "johndoe@mailhost"],
    ["an empty domain label", "johndoe@exa..mple.com"],
    ["a hyphen-led domain label", "johndoe@-example.com"],
    ["a non-ASCII local part", "jöhn@gmail.com"],
  ] as const)("rejects %s", (_label, bad) => {
    expect(() => normalizeAddress(bad)).toThrow(ParseError);
  });

  it("rejects an address over the RFC 5321 limits", () => {
    const local = "a".repeat(MAX_LOCAL_PART_LENGTH);
    const overLocal = `${local}a@gmail.com`;
    expect(overLocal.length).toBeGreaterThan(MAX_LOCAL_PART_LENGTH);
    expect(() => normalizeAddress(overLocal)).toThrow(ParseError);

    // Over the 254-char total while both parts stay legal on their own, so
    // the failure can only come from the total-length rule.
    const domain = `${"d".repeat(100)}.${"d".repeat(93)}`;
    const local60 = "c".repeat(60);
    const overTotal = `${local60}@${domain}`;
    const at = overTotal.indexOf("@");
    expect(overTotal.length).toBeGreaterThan(MAX_ADDRESS_LENGTH);
    expect(overTotal.slice(0, at)).toHaveLength(local60.length);
    expect(local60.length).toBeLessThanOrEqual(MAX_LOCAL_PART_LENGTH);
    expect(() => normalizeAddress(overTotal)).toThrow(ParseError);
  });

  it("rejects a non-string", () => {
    expect(() => normalizeAddress(42 as never)).toThrow(ParseError);
  });
});

describe("canonicalizeAddress", () => {
  it("strips dots in a Gmail local part", () => {
    expect(canonicalizeAddress("john.doe@gmail.com")).toBe("johndoe@gmail.com");
  });

  it("strips the +tag", () => {
    // Everything from `+` onward is the tag and is discarded whole — so
    // "john+news" is the mailbox `john`, not `johnnews`.
    expect(canonicalizeAddress("john+news@gmail.com")).toBe(
      "john@gmail.com",
    );
  });

  it("strips dots and tags, with the tag winning over the dots", () => {
    // Gmail discards the tag *before* ignoring dots, so the order matters:
    // dots inside the tag are discarded with it, not merged into the mailbox.
    expect(canonicalizeAddress("john.doe+news@gmail.com")).toBe(
      "johndoe@gmail.com",
    );
    expect(canonicalizeAddress("john+news.doe@gmail.com")).toBe(
      "john@gmail.com",
    );
  });

  it("treats googlemail.com as gmail.com", () => {
    expect(canonicalizeAddress("a.b@googlemail.com")).toBe("ab@gmail.com");
    expect(canonicalizeAddress("a.b@GoogleMail.com")).toBe("ab@gmail.com");
  });

  it("keeps dots and tags on a non-Gmail domain", () => {
    // Google Workspace and every other provider treat dots as significant;
    // applying the Gmail rule there would merge two different mailboxes into
    // one identity — the dangerous direction of error.
    expect(canonicalizeAddress("first.last@example.com")).toBe(
      "first.last@example.com",
    );
    expect(canonicalizeAddress("first+tag@example.com")).toBe(
      "first+tag@example.com",
    );
  });

  it("does not mistake a lookalike domain for Gmail", () => {
    expect(canonicalizeAddress("a.b@notgmail.com")).toBe("a.b@notgmail.com");
    expect(canonicalizeAddress("a.b@gmail.com.evil.example")).toBe(
      "a.b@gmail.com.evil.example",
    );
  });

  it("rejects a local part that becomes empty", () => {
    expect(() => canonicalizeAddress("+only@gmail.com")).toThrow(ParseError);
    expect(() => canonicalizeAddress(".+tag@gmail.com")).toThrow(ParseError);
  });

  it("rejects what normalizeAddress rejects", () => {
    expect(() => canonicalizeAddress("not an address")).toThrow(ParseError);
  });

  it("is idempotent", () => {
    // A canonical form that changes on a second pass would make the binding
    // depend on how many times the code happened to call it.
    const once = canonicalizeAddress("John.Doe+news@GoogleMail.com");
    expect(canonicalizeAddress(once)).toBe(once);
  });
});

describe("isValidAddress", () => {
  it.each([
    ["johndoe@gmail.com", true],
    ["John.Doe+tag@GoogleMail.com", true],
    ["first.last@example.com", true],
    ["johndoe@mailhost", false],
    ["not an address", false],
    ["", false],
    ["a@b@c.com", false],
  ])("%s → %s", (address, expected) => {
    expect(isValidAddress(address)).toBe(expected);
  });

  it("never throws, whatever it is handed", () => {
    fc.assert(
      fc.property(fc.string(), (value) => {
        expect(() => isValidAddress(value)).not.toThrow();
      }),
    );
  });
});

describe("addressBytes", () => {
  it("is the UTF-8 encoding of the canonical address", () => {
    const address = "John.Doe+news@GoogleMail.com";
    const canonical = canonicalizeAddress(address);
    expect(toHex(addressBytes(address))).toBe(
      toHex(utf8ToBytes(canonical)),
    );
    expect(canonical).toBe("johndoe@gmail.com");
  });

  it("gives the same bytes to every spelling of one mailbox", () => {
    // The property the identity pin actually depends on.
    const spellings = [
      "johndoe@gmail.com",
      "John.Doe@gmail.com",
      "john.doe@gmail.com",
      "JOHN.DOE+newsletter@GMAIL.COM",
      "john.doe+tag@googlemail.com",
    ];
    const first = toHex(addressBytes(spellings[0] as string));
    for (const spelling of spellings) {
      expect(toHex(addressBytes(spelling))).toBe(first);
    }
  });
});

describe("canonicalization properties", () => {
  /** A syntactically valid address built from the allowed character sets. */
  const localPart = fc
    .stringMatching(/^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+$/)
    // Must start alphanumeric: a local part beginning with `+` canonicalizes
    // to an empty string, which is rejected — a real address shape, but not
    // one this property is about.
    .filter((s) => /^[A-Za-z0-9]/.test(s) && s.length <= 32);
  const label = fc
    .stringMatching(/^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/)
    .filter((s) => s.length >= 1 && s.length <= 20);
  const address = fc
    .tuple(localPart, label, label)
    .map(([local, a, b]) => `${local}@${a}.${b}`);

  it("normalize is idempotent", () => {
    fc.assert(
      fc.property(address, (value) => {
        const once = normalizeAddress(value);
        expect(normalizeAddress(once)).toBe(once);
      }),
    );
  });

  it("canonicalize is idempotent", () => {
    fc.assert(
      fc.property(address, (value) => {
        const once = canonicalizeAddress(value);
        expect(canonicalizeAddress(once)).toBe(once);
      }),
    );
  });

  it("never canonicalizes an address into an invalid one", () => {
    fc.assert(
      fc.property(address, (value) => {
        expect(isValidAddress(canonicalizeAddress(value))).toBe(true);
      }),
    );
  });
});

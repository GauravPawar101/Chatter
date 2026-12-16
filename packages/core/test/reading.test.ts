/**
 * Reading-path decisions (SPEC.md §7.5).
 *
 * The tables are the deliverable — banner / auto-decrypt verified /
 * never auto, remember choice per thread, and a badge that is correct
 * about what was proven — so these tests walk every cell. The rules
 * worth defending with more than a table row are the two that keep a
 * decision from becoming a hole: `never` beats a remembered choice,
 * and no corrupt remembered value can ever be read as "decrypt".
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_READING_MODE,
  ParseError,
  readingDecision,
  signatureBadge,
  type ReadingInput,
  type SignatureState,
} from "../src/index";

const input = (overrides: Partial<ReadingInput>): ReadingInput => ({
  mode: "banner",
  contactVerified: false,
  ...overrides,
});

describe("readingDecision — the §7.5 table", () => {
  it("banner mode asks on every message", () => {
    expect(readingDecision(input({ mode: "banner" }))).toEqual({
      action: "show-banner",
      reason: "mode-banner",
    });
    // Verified sender too: `banner` never decrypts on its own — that
    // is what the mode means, and the default is this one (§5).
    expect(readingDecision(input({ mode: "banner", contactVerified: true }))).toEqual({
      action: "show-banner",
      reason: "mode-banner",
    });
    expect(DEFAULT_READING_MODE).toBe("banner");
  });

  it("auto-verified decrypts verified contacts and asks about the rest", () => {
    expect(
      readingDecision(input({ mode: "auto-verified", contactVerified: true })),
    ).toEqual({ action: "auto-decrypt", reason: "verified-contact" });
    expect(
      readingDecision(input({ mode: "auto-verified", contactVerified: false })),
    ).toEqual({ action: "show-banner", reason: "unverified-contact" });
  });

  it("never is a kill switch: no decrypt, no banner, no exceptions", () => {
    for (const contactVerified of [true, false]) {
      for (const threadChoice of ["decrypt", "plain", undefined] as const) {
        expect(
          readingDecision(input({ mode: "never", contactVerified, threadChoice })),
        ).toEqual({ action: "leave-plain", reason: "mode-never" });
      }
    }
  });

  it("never beats a remembered thread choice", () => {
    // A click from last week must not override a switch thrown this
    // week (SPEC §7.5) — the one precedence inversion in the table.
    expect(
      readingDecision(input({ mode: "never", threadChoice: "decrypt" })),
    ).toEqual({ action: "leave-plain", reason: "mode-never" });
    // …while everywhere else the memory wins over the mode.
    expect(
      readingDecision(input({ mode: "banner", threadChoice: "decrypt" })),
    ).toEqual({ action: "auto-decrypt", reason: "thread-choice" });
    expect(
      readingDecision(
        input({ mode: "auto-verified", threadChoice: "plain", contactVerified: true }),
      ),
    ).toEqual({ action: "leave-plain", reason: "thread-choice" });
    // The remembered "leave plain" survives a verified sender: the
    // user said not in this thread, and that stands.
    expect(
      readingDecision(
        input({ mode: "auto-verified", threadChoice: "plain", contactVerified: true }),
      ).action,
    ).toBe("leave-plain");
  });

  it("a corrupt remembered choice is never read as decrypt", () => {
    // Storage can hold anything. Every garbage value must fall
    // through to the mode — the worst case is the banner reappearing,
    // never an automatic decrypt.
    const garbage: unknown[] = [
      "DECRYPT",
      "decrypt ",
      " true",
      "",
      null,
      42,
      true,
      { action: "decrypt" },
      ["decrypt"],
    ];
    for (const threadChoice of garbage) {
      expect(
        readingDecision(input({ mode: "banner", threadChoice: threadChoice as never })),
      ).toEqual({ action: "show-banner", reason: "mode-banner" });
      expect(
        readingDecision(
          input({
            mode: "auto-verified",
            contactVerified: false,
            threadChoice: threadChoice as never,
          }),
        ),
      ).toEqual({ action: "show-banner", reason: "unverified-contact" });
      // And it never *suppresses* the kill switch either.
      expect(
        readingDecision(input({ mode: "never", threadChoice: threadChoice as never })),
      ).toEqual({ action: "leave-plain", reason: "mode-never" });
    }
    // Omitting the choice is the same as corrupt storage: no memory.
    expect(readingDecision(input({ mode: "banner" }))).toEqual(
      readingDecision(input({ mode: "banner", threadChoice: undefined })),
    );
  });

  it("refuses a mode that is not one of the three, with CryptoError", () => {
    // A security setting is never clamped or defaulted into a
    // permissive answer (SPEC §7.2) — an unknown mode means the
    // settings were tampered with or mistyped, and the answer must be
    // a typed failure, not a lucky guess at `banner`.
    for (const mode of ["auto", "never ", "AUTO-DECRYPT", "", "yes"] as const) {
      expect(() => readingDecision(input({ mode: mode as never }))).toThrow(
        CryptoError,
      );
    }
    expect(() => readingDecision(input({ mode: null as never }))).toThrow(
      CryptoError,
    );
    expect(() => readingDecision(input({ mode: 7 as never }))).toThrow(
      /banner, auto-verified, never/,
    );
    // The valid modes are accepted.
    for (const mode of ["banner", "auto-verified", "never"] as const) {
      expect(() => readingDecision(input({ mode }))).not.toThrow();
    }
  });

  it("refuses unreadable inputs with ParseError", () => {
    expect(() => readingDecision(null as never)).toThrow(ParseError);
    expect(() => readingDecision({} as never)).toThrow(CryptoError);
    expect(() =>
      readingDecision(input({ contactVerified: "yes" as never })),
    ).toThrow(/trust state is a fact/);
    // A gate that cannot read its own trust state must not open.
    expect(() =>
      readingDecision(input({ contactVerified: undefined as never })),
    ).toThrow(ParseError);
  });

  it("only ever answers with an action from the §7.5 set", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom("banner", "auto-verified", "never"),
        fc.constantFrom("decrypt", "plain", "corrupt", 42, null),
        fc.boolean(),
        async (mode, threadChoice, contactVerified) => {
          const decision = readingDecision({
            mode: mode as ReadingInput["mode"],
            threadChoice: threadChoice as ReadingInput["threadChoice"],
            contactVerified,
          });
          expect(["auto-decrypt", "show-banner", "leave-plain"]).toContain(
            decision.action,
          );
          // No automatic decrypt can come from anything but the two
          // named sources: the mode rules or an exact thread choice.
          if (
            decision.action === "auto-decrypt" &&
            decision.reason !== "thread-choice" &&
            decision.reason !== "verified-contact"
          ) {
            throw new Error(`unexpected auto-decrypt reason ${decision.reason}`);
          }
        },
      ),
    );
  });
});

describe("signatureBadge — the §7.5 table", () => {
  it("a PGP-only contact is permanently classical-only", () => {
    // Capability beats everything (§4.6): no bundle means no Gossip
    // identity signature could exist, whatever this message's check
    // said and whatever the user verified.
    for (const signature of ["valid", "invalid", "none"] as const) {
      for (const contactVerified of [true, false]) {
        expect(
          signatureBadge({
            hasGossipBundle: false,
            signature,
            contactVerified,
          }),
        ).toBe("classical-only");
      }
    }
  });

  it("identity-signed requires a valid signature AND a verified contact", () => {
    expect(
      signatureBadge({
        hasGossipBundle: true,
        signature: "valid",
        contactVerified: true,
      }),
    ).toBe("identity-signed");
    // TOFU: the signature proves the pin's key made the message, not
    // that the pin is the right person — so the badge still says
    // unverified until the user compares words (§7.3).
    expect(
      signatureBadge({
        hasGossipBundle: true,
        signature: "valid",
        contactVerified: false,
      }),
    ).toBe("unverified");
  });

  it("never claims more than was proven", () => {
    for (const signature of ["invalid", "none"] as const) {
      for (const contactVerified of [true, false]) {
        // Even a fingerprint-verified contact whose message failed its
        // signature check gets `unverified`, not a free pass.
        expect(
          signatureBadge({ hasGossipBundle: true, signature, contactVerified }),
        ).toBe("unverified");
      }
    }
  });

  it("refuses inputs it cannot answer for, with ParseError", () => {
    expect(() => signatureBadge(null as never)).toThrow(ParseError);
    expect(() => signatureBadge({} as never)).toThrow(ParseError);
    expect(() =>
      signatureBadge({
        hasGossipBundle: "yes" as never,
        signature: "valid",
        contactVerified: true,
      }),
    ).toThrow(ParseError);
    expect(() =>
      signatureBadge({
        hasGossipBundle: true,
        signature: "valid",
        contactVerified: "yes" as never,
      }),
    ).toThrow(ParseError);
    // A signature state that names no known check is not a third
    // answer — a badge rendered from it would claim something unproven.
    expect(() =>
      signatureBadge({
        hasGossipBundle: true,
        signature: "maybe" as never,
        contactVerified: true,
      }),
    ).toThrow(/valid, invalid, none/);
    expect(() =>
      signatureBadge({
        hasGossipBundle: true,
        signature: null as never,
        contactVerified: true,
      }),
    ).toThrow(ParseError);
    // The valid states are accepted.
    for (const signature of ["valid", "invalid", "none"] as const) {
      expect(
        signatureBadge({
          hasGossipBundle: true,
          signature: signature as SignatureState,
          contactVerified: true,
        }),
      ).toBeTruthy();
    }
  });
});

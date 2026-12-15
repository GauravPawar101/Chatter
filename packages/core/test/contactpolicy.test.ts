/**
 * The per-contact protection policy (SPEC.md §4.6).
 *
 * The policy exists to stop two different kinds of fact — what a contact
 * *can* receive and what the user *wants* to send — from being confused
 * in either direction, so the tests walk the decision table cell by cell
 * and then hold the two invariants against every well-typed input: no
 * bundle never yields post-quantum, and the classical-only badge only
 * ever appears where the gap is real. Anything that is not a well-typed
 * input must be refused (`ParseError`), never coerced toward a mode.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_OFFER_POST_QUANTUM,
  ParseError,
  contactProtection,
} from "../src/index";

describe("contactProtection", () => {
  it("keeps a PGP-only contact classical whatever the toggle says", () => {
    // The toggle is a preference, not a capability: with no Gossip
    // bundle there is no post-quantum format to offer, so both settings
    // give the same answer — and the answer admits it, with the
    // permanent badge.
    for (const offerPostQuantum of [true, false]) {
      expect(contactProtection({ hasGossipBundle: false, offerPostQuantum })).toEqual({
        mode: "classical",
        badge: "classical-only",
      });
    }
  });

  it("protects a bundle contact while the toggle is on", () => {
    // Explicit on, and the default — SPEC §5 ships the toggle on where
    // a bundle exists.
    expect(contactProtection({ hasGossipBundle: true, offerPostQuantum: true })).toEqual({
      mode: "post-quantum",
      badge: null,
    });
    expect(contactProtection({ hasGossipBundle: true })).toEqual({
      mode: "post-quantum",
      badge: null,
    });
    expect(DEFAULT_OFFER_POST_QUANTUM).toBe(true);
  });

  it("honours toggle-off for a bundle contact without inventing a badge", () => {
    // Classical by choice: nothing is missing, so nothing is marked.
    expect(contactProtection({ hasGossipBundle: true, offerPostQuantum: false })).toEqual({
      mode: "classical",
      badge: null,
    });
  });

  it("answers every well-typed pair with an in-schema decision", () => {
    // Both facts, both toggle states, offered and omitted: the whole
    // input space is four cells, and every one must be one of the two
    // modes with a badge or none — never a third state.
    const offerValues = [undefined, true, false] as const;
    for (const hasGossipBundle of [true, false]) {
      for (const offerPostQuantum of offerValues) {
        const decision = contactProtection({
          hasGossipBundle,
          ...(offerPostQuantum === undefined ? {} : { offerPostQuantum }),
        });
        expect(["post-quantum", "classical"]).toContain(decision.mode);
        expect([null, "classical-only"]).toContain(decision.badge);
      }
    }
  });

  it("holds both safety invariants for arbitrary well-typed inputs", () => {
    fc.assert(
      fc.property(
        fc.boolean(),
        fc.option(fc.boolean(), { nil: undefined }),
        (hasGossipBundle, offerPostQuantum) => {
          const decision = contactProtection({
            hasGossipBundle,
            ...(offerPostQuantum === undefined ? {} : { offerPostQuantum }),
          });
          // Invariant 1 (fail-closed): the stronger mode is only ever
          // chosen for a contact that can receive it.
          if (decision.mode === "post-quantum") {
            expect(hasGossipBundle).toBe(true);
          }
          // Invariant 2 (the badge is honest): it marks a real capability
          // gap, and a gap is always classical mail.
          if (decision.badge !== null) {
            expect(decision.badge).toBe("classical-only");
            expect(decision.mode).toBe("classical");
            expect(hasGossipBundle).toBe(false);
          }
          // No bundle means the answer is permanent classical, badge
          // included — the toggle cannot upgrade or unmark it.
          if (!hasGossipBundle) {
            expect(decision).toEqual({ mode: "classical", badge: "classical-only" });
          }
        },
      ),
    );
  });

  it("refuses input that is not a well-typed decision", () => {
    // Nonsense must not be coerced toward either mode: the policy
    // refuses to decide.
    expect(() => contactProtection(null as never)).toThrow(ParseError);
    expect(() => contactProtection(undefined as never)).toThrow(ParseError);
    expect(() => contactProtection("yes" as never)).toThrow(ParseError);
    expect(() => contactProtection(42 as never)).toThrow(ParseError);
    expect(() => contactProtection({} as never)).toThrow(ParseError);
    expect(() =>
      contactProtection({ hasGossipBundle: "yes" as never }),
    ).toThrow(ParseError);
    expect(() =>
      contactProtection({ hasGossipBundle: true, offerPostQuantum: "on" as never }),
    ).toThrow(ParseError);
    // JSON's explicit `null` is not "left at its default" — it is a
    // malformed fact and must not be promoted to the default (on).
    expect(() =>
      contactProtection({ hasGossipBundle: true, offerPostQuantum: null as never }),
    ).toThrow(ParseError);
    expect(() =>
      contactProtection({ hasGossipBundle: 1 as never }),
    ).toThrow(ParseError);
    // The messages name the field, so a caller can see which fact was
    // malformed without reading the source.
    expect(() => contactProtection({ hasGossipBundle: "yes" as never })).toThrow(
      /hasGossipBundle/,
    );
    expect(() =>
      contactProtection({ hasGossipBundle: true, offerPostQuantum: "on" as never }),
    ).toThrow(/offerPostQuantum/);
  });

  it("never leaks a decision for garbage input", async () => {
    // The property-level version of the refusal above: whatever a
    // caller passes, the outcome is a decision or a ParseError — never
    // a bare Error, never a wrong-typed object.
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 64 }), async (raw) => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw) as unknown;
        } catch {
          // Not even JSON: still must be refused as input, not crash.
          parsed = raw;
        }
        try {
          const decision = contactProtection(parsed as never);
          expect(["post-quantum", "classical"]).toContain(decision.mode);
          expect([null, "classical-only"]).toContain(decision.badge);
        } catch (error) {
          expect(error).toBeInstanceOf(ParseError);
        }
      }),
    );
  });
});

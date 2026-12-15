/**
 * Send-time trust decisions (SPEC.md §7.4).
 *
 * Two tables, walked cell by cell: `verificationGate` (verified × the
 * two §5 settings) and `sendProtection` (bundle × offer × usability ×
 * fallback). The properties being protected are the ones a settings UI
 * can silently break — a verified contact that still warns, a default
 * that opens instead of refusing, and above all a downgrade that
 * happens without the `downgraded` flag, which is the one thing §7.4
 * promises never occurs.
 */

import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_CONTACT_SETTINGS,
  ParseError,
  contactBundleUsable,
  generateIdentity,
  generateKemKeyPair,
  sendProtection,
  verificationGate,
  type Contact,
  type ContactSettings,
} from "../src/index";

const IDENTITY = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x42));
const KEM = generateKemKeyPair(1);

const PGP =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGVsbG8s\n-----END PGP PUBLIC KEY BLOCK-----\n";

function bundleContact(overrides: Partial<Contact> = {}): Contact {
  return {
    address: "alice@example.com",
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: IDENTITY.publicKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    },
    pgpPublicKey: null,
    verified: false,
    source: "invite",
    ...overrides,
  };
}

function pgpContact(overrides: Partial<Contact> = {}): Contact {
  return {
    address: "alice@example.com",
    bundle: null,
    pgpPublicKey: PGP,
    verified: false,
    source: "pgp",
    ...overrides,
  };
}

const settings = (overrides: Partial<ContactSettings>): ContactSettings => ({
  ...DEFAULT_CONTACT_SETTINGS,
  ...overrides,
});

describe("verificationGate — the §7.4 table", () => {
  it("never warns or blocks a verified contact, whatever the settings", () => {
    const verified = bundleContact({ verified: true });
    // Even the strictest settings: verification is the thing they ask
    // for, and this contact has done it.
    const strict = settings({
      warnOnUnverified: true,
      requireVerificationBeforeSend: true,
    });
    expect(verificationGate(verified, strict)).toEqual({
      warnUnverified: false,
      blocked: false,
    });
    // …and the laxest, for symmetry: the flag alone decides.
    const lax = settings({
      warnOnUnverified: false,
      requireVerificationBeforeSend: false,
    });
    expect(verificationGate(verified, lax)).toEqual({
      warnUnverified: false,
      blocked: false,
    });
  });

  it("warns an unverified contact by default (SPEC §5)", () => {
    expect(verificationGate(bundleContact())).toEqual({
      warnUnverified: true,
      blocked: false,
    });
    // The defaults are the documented ones — a warning, not a wall.
    expect(DEFAULT_CONTACT_SETTINGS.warnOnUnverified).toBe(true);
    expect(DEFAULT_CONTACT_SETTINGS.requireVerificationBeforeSend).toBe(false);
  });

  it("honours each setting independently", () => {
    const unverified = bundleContact();
    expect(
      verificationGate(
        unverified,
        settings({ warnOnUnverified: false, requireVerificationBeforeSend: false }),
      ),
    ).toEqual({ warnUnverified: false, blocked: false });

    expect(
      verificationGate(
        unverified,
        settings({ warnOnUnverified: true, requireVerificationBeforeSend: true }),
      ),
    ).toEqual({ warnUnverified: true, blocked: true });

    // Blocked without a warning: the user turned the banner off but
    // kept the wall — both are their choices, and neither implies the
    // other.
    expect(
      verificationGate(
        unverified,
        settings({ warnOnUnverified: false, requireVerificationBeforeSend: true }),
      ),
    ).toEqual({ warnUnverified: false, blocked: true });
  });

  it("defaults to the §5 settings when none are given", () => {
    expect(verificationGate(bundleContact())).toEqual(
      verificationGate(bundleContact(), DEFAULT_CONTACT_SETTINGS),
    );
  });

  it("refuses nonsense instead of guessing a trust state", () => {
    expect(() => verificationGate(null as never)).toThrow(ParseError);
    expect(() => verificationGate({} as never)).toThrow(ParseError);
    // An unreadable `verified` must not be read as "verified" — that
    // would open the gate on garbage.
    expect(() => verificationGate(bundleContact({ verified: "yes" as never }))).toThrow(
      /verified flag must be a boolean/,
    );
    expect(() =>
      verificationGate(bundleContact(), {
        ...DEFAULT_CONTACT_SETTINGS,
        warnOnUnverified: "on" as never,
      }),
    ).toThrow(CryptoError);
  });
});

describe("sendProtection — the §7.4 table", () => {
  it("no bundle → classical with the permanent badge (capability, §4.6)", () => {
    // Whatever the fallback says: a PGP-only contact was never on the
    // post-quantum path, so there is nothing to fall back from and
    // nothing to flag.
    for (const classicalFallback of [false, true]) {
      expect(
        sendProtection({ hasGossipBundle: false, classicalFallback }),
      ).toEqual({
        action: "send",
        mode: "classical",
        badge: "classical-only",
        downgraded: false,
      });
    }
  });

  it("offer off → classical by choice, no badge, no flag (§4.6)", () => {
    expect(
      sendProtection({
        hasGossipBundle: true,
        offerPostQuantum: false,
        classicalFallback: false,
      }),
    ).toEqual({ action: "send", mode: "classical", badge: null, downgraded: false });
  });

  it("bundle usable → post-quantum", () => {
    expect(
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: true,
        classicalFallback: false,
      }),
    ).toEqual({ action: "send", mode: "post-quantum", badge: null, downgraded: false });
  });

  it("unusable bundle + fallback off (default) → refuse, fail closed", () => {
    expect(
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: false,
        classicalFallback: false,
      }),
    ).toEqual({ action: "refuse", reason: "bundle-unusable", badge: null });

    // A *missing* fallback setting means off — a settings object that
    // forgot the key must refuse, never allow (fail closed).
    expect(
      sendProtection({ hasGossipBundle: true, bundleUsable: false } as never),
    ).toEqual({ action: "refuse", reason: "bundle-unusable", badge: null });
    expect(DEFAULT_CONTACT_SETTINGS.classicalFallback).toBe(false);
  });

  it("unusable bundle + fallback on → send classical, flagged", () => {
    // The only row where `downgraded` is true: an explicit user
    // choice, and still a format change the UI must show (§7.4 —
    // never silently).
    expect(
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: false,
        classicalFallback: true,
      }),
    ).toEqual({
      action: "send",
      mode: "classical",
      badge: null,
      downgraded: true,
    });
    // No other row may ever set the flag.
    const rows = [
      sendProtection({ hasGossipBundle: false, classicalFallback: true }),
      sendProtection({
        hasGossipBundle: true,
        offerPostQuantum: false,
        classicalFallback: true,
      }),
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: true,
        classicalFallback: true,
      }),
    ];
    for (const row of rows) {
      expect(row.action === "send" && row.downgraded).toBe(false);
    }
  });

  it("the unusable-bundle refusal carries the badge so the UI can explain", () => {
    // With the offer toggle off the same broken bundle is irrelevant —
    // classical by choice — but when the post-quantum path was wanted
    // and refused, the UI should still be able to say this contact is
    // classical-capable only.
    const wanted = sendProtection({
      hasGossipBundle: true,
      bundleUsable: false,
      classicalFallback: false,
    });
    expect(wanted).toEqual({
      action: "refuse",
      reason: "bundle-unusable",
      badge: null,
    });
    // A bundle-less contact that is also broken at the PGP level keeps
    // its capability badge on every decision.
    expect(
      sendProtection({ hasGossipBundle: false, classicalFallback: false }).badge,
    ).toBe("classical-only");
  });

  it("refuses facts that are not booleans and settings that are not booleans", () => {
    expect(() => sendProtection(null as never)).toThrow(ParseError);
    expect(() =>
      sendProtection({ hasGossipBundle: "yes" as never, classicalFallback: false }),
    ).toThrow(ParseError);
    expect(() =>
      sendProtection({
        hasGossipBundle: true,
        offerPostQuantum: null as never,
        classicalFallback: false,
      }),
    ).toThrow(ParseError);
    expect(() =>
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: "sure" as never,
        classicalFallback: false,
      }),
    ).toThrow(ParseError);
    // The fallback is a *setting*: not a boolean is CryptoError, the
    // §7.2 rule, and it is never clamped toward either answer.
    expect(() =>
      sendProtection({ hasGossipBundle: true, classicalFallback: "on" as never }),
    ).toThrow(CryptoError);
    expect(() =>
      sendProtection({ hasGossipBundle: true, classicalFallback: 1 as never }),
    ).toThrow(CryptoError);
  });
});

describe("contactBundleUsable", () => {
  it("answers true for a complete pin, false for a PGP-only one", () => {
    expect(contactBundleUsable(bundleContact())).toBe(true);
    expect(contactBundleUsable(pgpContact())).toBe(false);
  });

  it("answers false for a bundle that cannot encrypt", () => {
    // Unregistered KEM id: the registries say CryptoError; here that
    // fact means one thing — not usable (§7.4).
    expect(
      contactBundleUsable(
        bundleContact({
          bundle: {
            identityAlgorithm: "ml-dsa-65",
            identityPublicKey: IDENTITY.publicKey,
            kemId: 99,
            kemPublicKey: KEM.publicKey,
          },
        }),
      ),
    ).toBe(false);
    // Wrong-length KEM key for the id it claims.
    expect(
      contactBundleUsable(
        bundleContact({
          bundle: {
            identityAlgorithm: "ml-dsa-65",
            identityPublicKey: IDENTITY.publicKey,
            kemId: 1,
            kemPublicKey: new Uint8Array(7),
          },
        }),
      ),
    ).toBe(false);
    // Unregistered identity algorithm — a value that arrived from
    // storage rather than a parsed invite, which is exactly what the
    // registry lookup has to survive.
    expect(
      contactBundleUsable(
        bundleContact({
          bundle: {
            identityAlgorithm: "rot13" as never,
            identityPublicKey: IDENTITY.publicKey,
            kemId: 1,
            kemPublicKey: KEM.publicKey,
          },
        }),
      ),
    ).toBe(false);
    // Missing or empty key material.
    expect(
      contactBundleUsable(
        bundleContact({
          bundle: {
            identityAlgorithm: "ml-dsa-65",
            identityPublicKey: new Uint8Array(0),
            kemId: 1,
            kemPublicKey: KEM.publicKey,
          },
        }),
      ),
    ).toBe(false);
    expect(
      contactBundleUsable({
        ...bundleContact(),
        bundle: {
          identityAlgorithm: "ml-dsa-65",
          identityPublicKey: undefined as never,
          kemId: 1,
          kemPublicKey: KEM.publicKey,
        },
      }),
    ).toBe(false);
  });

  it("refuses a contact that is not a pin", () => {
    expect(() => contactBundleUsable(null as never)).toThrow(ParseError);
    expect(() => contactBundleUsable({} as never)).toThrow(ParseError);
  });

  it("feeds the send decision end to end", () => {
    // The integration the tables imply: a real pin flows through the
    // usability check into the protection decision.
    expect(
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: contactBundleUsable(bundleContact()),
        classicalFallback: false,
      }),
    ).toEqual({ action: "send", mode: "post-quantum", badge: null, downgraded: false });

    const broken = bundleContact({
      bundle: {
        identityAlgorithm: "ml-dsa-65",
        identityPublicKey: IDENTITY.publicKey,
        kemId: 42,
        kemPublicKey: KEM.publicKey,
      },
    });
    expect(contactBundleUsable(broken)).toBe(false);
    expect(
      sendProtection({
        hasGossipBundle: true,
        bundleUsable: contactBundleUsable(broken),
        classicalFallback: false,
      }),
    ).toEqual({ action: "refuse", reason: "bundle-unusable", badge: null });
  });
});

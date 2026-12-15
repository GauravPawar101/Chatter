/**
 * Contact pins and rotation acceptance (SPEC.md §7.2).
 *
 * The issue's rule — a rotation is accepted silently *only* when it
 * carries a valid identity signature, otherwise the user gets an
 * explicit warning — is a table, so these tests walk the table: every
 * state × arriving-invite pair, asserting the decision, that warnings
 * carry no key material, and that `verified` survives exactly what it
 * should (a same-identity rotation) and nothing else.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_CONTACT_SETTINGS,
  INVITE_ARMOR_BEGIN,
  INVITE_ARMOR_END,
  ParseError,
  VerificationError,
  armorBlock,
  contactFromInvite,
  contactFromPgpKey,
  createInvite,
  dearmorBlock,
  generateIdentity,
  generateKemKeyPair,
  isVerified,
  parseInvite,
  receiveInvite,
  validateContactSettings,
  type Contact,
  type ContactSettings,
} from "../src/index";

const IDENTITY = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x42));
const OTHER_IDENTITY = generateIdentity(
  "ml-dsa-65",
  new Uint8Array(32).fill(0x11),
);
const KEM = generateKemKeyPair(1);
const SECOND_KEM = generateKemKeyPair(1);

const PGP =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGVsbG8sIHRoaXMgaXMgc3ludGhldGlj\n-----END PGP PUBLIC KEY BLOCK-----\n";

interface InviteOverrides {
  readonly identitySecretKey?: Uint8Array;
  readonly kemId?: number;
  readonly kemPublicKey?: Uint8Array;
  readonly pgpPublicKey?: string;
}

function inviteFor(address: string, overrides: InviteOverrides = {}): string {
  return createInvite({
    address,
    identityAlgorithm: "ml-dsa-65",
    identitySecretKey: overrides.identitySecretKey ?? IDENTITY.secretKey,
    kemId: overrides.kemId ?? 1,
    kemPublicKey: overrides.kemPublicKey ?? KEM.publicKey,
    ...(overrides.pgpPublicKey === undefined
      ? {}
      : { pgpPublicKey: overrides.pgpPublicKey }),
  });
}

/** A pinned contact built from a real invite, as the pin path does it. */
function pinnedFrom(address: string, overrides: InviteOverrides = {}): Contact {
  return contactFromInvite(parseInvite(inviteFor(address, overrides)));
}

const SETTINGS: ContactSettings = {
  ...DEFAULT_CONTACT_SETTINGS,
};

describe("receiveInvite — the decision table", () => {
  it("no pin + valid invite → pin, unverified (first contact is TOFU)", () => {
    const decision = receiveInvite(inviteFor("alice@example.com"), null, SETTINGS);
    expect(decision.action).toBe("pin");
    if (decision.action !== "pin") {
      throw new Error("unreachable");
    }
    expect(decision.contact.address).toBe("alice@example.com");
    expect(decision.contact.verified).toBe(false);
    expect(decision.contact.bundle?.identityPublicKey).toEqual(
      IDENTITY.publicKey,
    );
    expect(decision.contact.source).toBe("invite");
  });

  it("pinned + same keys → unchanged; a re-send is not an event", () => {
    const pin = pinnedFrom("alice@example.com");
    const decision = receiveInvite(inviteFor("alice@example.com"), pin, SETTINGS);
    expect(decision.action).toBe("unchanged");
    if (decision.action !== "unchanged") {
      throw new Error("unreachable");
    }
    // The very same pin object — nothing was rebuilt, nothing changed.
    expect(decision.contact).toBe(pin);
  });

  it("pinned + different KEM key, same identity → accept silently", () => {
    const pin = pinnedFrom("alice@example.com");
    expect(pin.verified).toBe(false);
    const decision = receiveInvite(
      inviteFor("alice@example.com", {
        kemId: 1,
        kemPublicKey: SECOND_KEM.publicKey,
      }),
      pin,
      SETTINGS,
    );
    expect(decision.action).toBe("accept");
    if (decision.action !== "accept") {
      throw new Error("unreachable");
    }
    expect(decision.contact.bundle?.kemPublicKey).toEqual(SECOND_KEM.publicKey);
    // Nothing about the pin's trust state moved: same identity, so the
    // user's out-of-band verification still describes this contact.
    expect(decision.contact.verified).toBe(pin.verified);
    expect(decision.contact.address).toBe(pin.address);
    // A rotation rewrites keys, not provenance: the pin still came into
    // existence the way it did.
    expect(decision.contact.source).toBe(pin.source);
  });

  it("a verified pin stays verified across a signed rotation", () => {
    const pin: Contact = { ...pinnedFrom("alice@example.com"), verified: true };
    const decision = receiveInvite(
      inviteFor("alice@example.com", { kemPublicKey: SECOND_KEM.publicKey }),
      pin,
      SETTINGS,
    );
    expect(decision.action).toBe("accept");
    if (decision.action !== "accept") {
      throw new Error("unreachable");
    }
    expect(decision.contact.verified).toBe(true);
  });

  it("pinned + different identity key → warn identity-changed, store nothing", () => {
    const pin = pinnedFrom("alice@example.com");
    const decision = receiveInvite(
      inviteFor("alice@example.com", {
        identitySecretKey: OTHER_IDENTITY.secretKey,
      }),
      pin,
      SETTINGS,
    );
    expect(decision).toMatchObject({
      action: "warn",
      reason: "identity-changed",
      contact: null,
    });
    // The parsed fields ride along for display — but no pin does.
    if (decision.action !== "warn") {
      throw new Error("unreachable");
    }
    expect(decision.invite?.identityPublicKey).toEqual(OTHER_IDENTITY.publicKey);
  });

  it("pinned + byte-flipped invite → warn not-identity-signed, store nothing", () => {
    const pin = pinnedFrom("alice@example.com");
    // Armor intact, one byte of the body flipped: the structure still
    // parses and every length still agrees, so the failure is exactly
    // the self-signature — the reason the UI shows must say so.
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, inviteFor("alice@example.com"));
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x40;
    const flipped = armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, [
      "Version: 1",
    ]);
    const decision = receiveInvite(flipped, pin, SETTINGS);
    expect(decision).toMatchObject({
      action: "warn",
      reason: "not-identity-signed",
      contact: null,
      invite: null,
    });
  });

  it("pinned + structurally broken invite → warn malformed, store nothing", () => {
    const pin = pinnedFrom("alice@example.com");
    const good = inviteFor("alice@example.com");
    // The END delimiter is gone: this is not an invite at all.
    const broken = `${good.slice(0, -6)}AAAAAA\n`;
    const decision = receiveInvite(broken, pin, SETTINGS);
    expect(decision).toMatchObject({
      action: "warn",
      reason: "malformed",
      contact: null,
      invite: null,
    });
  });

  it("pinned + auto-accept off → warn auto-accept-off, even when signed", () => {
    const pin = pinnedFrom("alice@example.com");
    const off: ContactSettings = {
      ...DEFAULT_CONTACT_SETTINGS,
      autoAcceptSignedRotations: false,
    };
    const decision = receiveInvite(
      inviteFor("alice@example.com", { kemPublicKey: SECOND_KEM.publicKey }),
      pin,
      off,
    );
    expect(decision).toMatchObject({
      action: "warn",
      reason: "auto-accept-off",
      contact: null,
    });
  });

  it("a rotation is silent only when it carries the pinned identity signature", () => {
    // The rule from the issue, tested as its two halves: the same
    // identity key (which, in this format, can only have signed the
    // invite itself — `parseInvite` verifies under the key the invite
    // carries) is accepted; any invite whose signature does not verify
    // under the pinned key warns.
    const pin = pinnedFrom("alice@example.com");

    // Same identity key, new KEM key: the arriving invite verified
    // under the pinned identity key, because it *is* that key's invite.
    const signed = receiveInvite(
      inviteFor("alice@example.com", { kemPublicKey: SECOND_KEM.publicKey }),
      pin,
      SETTINGS,
    );
    expect(signed.action).toBe("accept");

    // Signature does not verify under any key: warn, no silent path.
    const good = inviteFor("alice@example.com", {
      kemPublicKey: SECOND_KEM.publicKey,
    });
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, good);
    bytes[bytes.length - 2] = (bytes[bytes.length - 2] ?? 0) ^ 0x20;
    const broken = armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, [
      "Version: 1",
    ]);
    expect(receiveInvite(broken, pin, SETTINGS)).toMatchObject({
      action: "warn",
      reason: "not-identity-signed",
    });
  });

  it("warn decisions never carry key material", () => {
    const pin = pinnedFrom("alice@example.com");
    const bytes = dearmorBlock(
      INVITE_ARMOR_BEGIN,
      INVITE_ARMOR_END,
      inviteFor("alice@example.com"),
    );
    bytes[bytes.length - 3] = (bytes[bytes.length - 3] ?? 0) ^ 0x10;
    const cases: string[] = [
      inviteFor("alice@example.com", {
        identitySecretKey: OTHER_IDENTITY.secretKey,
      }),
      armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, ["Version: 1"]),
      "not an invite at all",
    ];
    for (const text of cases) {
      const decision = receiveInvite(text, pin, SETTINGS);
      expect(decision.action).toBe("warn");
      if (decision.action === "warn") {
        expect(decision.contact).toBeNull();
      }
    }
  });

  it("a pin for a different address than the invite is a caller bug, not a warning", () => {
    const pin = pinnedFrom("alice@example.com");
    expect(() => receiveInvite(inviteFor("bob@example.com"), pin, SETTINGS)).toThrow(
      ParseError,
    );
    // The message names both addresses, so the mistake is findable.
    expect(() => receiveInvite(inviteFor("bob@example.com"), pin, SETTINGS)).toThrow(
      /alice@example\.com/,
    );
  });
});

describe("contact construction", () => {
  it("contactFromInvite canonicalizes and defaults to unverified", () => {
    const invite = parseInvite(inviteFor("Alice@example.com"));
    const contact = contactFromInvite(invite);
    expect(contact.address).toBe("alice@example.com");
    expect(contact.verified).toBe(false);
    expect(contact.pgpPublicKey).toBeNull();
    expect(contact.source).toBe("invite");
  });

  it("contactFromInvite records a carried PGP block", () => {
    const contact = contactFromInvite(
      parseInvite(inviteFor("alice@example.com", { pgpPublicKey: PGP })),
    );
    expect(contact.pgpPublicKey).toBe(PGP);
    expect(contact.source).toBe("invite-with-bundle");
  });

  it("contactFromPgpKey builds the PGP-only pin (row 4 → same record type)", () => {
    const contact = contactFromPgpKey("Bob@example.com", PGP);
    expect(contact.address).toBe("bob@example.com");
    expect(contact.bundle).toBeNull();
    expect(contact.pgpPublicKey).toBe(PGP);
    expect(contact.verified).toBe(false);
    expect(contact.source).toBe("pgp");
    // Explicit verification is honored — only the user can set it.
    expect(contactFromPgpKey("bob@example.com", PGP, true).verified).toBe(true);
  });

  it("a bundle arriving for a PGP-only contact warns — nothing pinned signed it", () => {
    const pgpOnly = contactFromPgpKey("alice@example.com", PGP);
    const decision = receiveInvite(inviteFor("alice@example.com"), pgpOnly, SETTINGS);
    expect(decision).toMatchObject({
      action: "warn",
      reason: "identity-changed",
      contact: null,
    });
  });

  it("contact builders refuse nonsense with ParseError", () => {
    expect(() => contactFromInvite(null as never)).toThrow(ParseError);
    expect(() => contactFromPgpKey(42 as never, PGP)).toThrow(ParseError);
    expect(() => contactFromPgpKey("alice@example.com", "")).toThrow(ParseError);
    expect(() =>
      contactFromPgpKey("alice@example.com", PGP, "yes" as never),
    ).toThrow(ParseError);
    expect(() => contactFromPgpKey("not-an-address", PGP)).toThrow(ParseError);
  });
});

describe("contact settings", () => {
  it("has the documented defaults (SPEC §5)", () => {
    expect(DEFAULT_CONTACT_SETTINGS).toEqual({
      autoAcceptSignedRotations: true,
      warnOnUnverified: true,
      requireVerificationBeforeSend: false,
      classicalFallback: false,
    });
    // Frozen: a default that can be mutated in place is not a default.
    expect(Object.isFrozen(DEFAULT_CONTACT_SETTINGS)).toBe(true);
  });

  it("rejects invalid settings with CryptoError — never clamps", () => {
    expect(() => validateContactSettings(null as never)).toThrow(CryptoError);
    expect(() =>
      validateContactSettings({
        ...DEFAULT_CONTACT_SETTINGS,
        autoAcceptSignedRotations: "on" as never,
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateContactSettings({
        ...DEFAULT_CONTACT_SETTINGS,
        classicalFallback: 1 as never,
      }),
    ).toThrow(CryptoError);
    // An unknown property is refused rather than silently dropped: a
    // setting that does not exist cannot be enforced.
    expect(() =>
      validateContactSettings({
        ...DEFAULT_CONTACT_SETTINGS,
        allowInsecure: true,
      } as never),
    ).toThrow(/allowInsecure/);
  });

  it("receiveInvite refuses invalid settings before touching the invite", () => {
    expect(() =>
      receiveInvite(
        inviteFor("alice@example.com"),
        null,
        { ...DEFAULT_CONTACT_SETTINGS, warnOnUnverified: "no" as never },
      ),
    ).toThrow(CryptoError);
    // Even garbage input does not get a pass when settings are wrong:
    // the caller bug is reported first.
    expect(() =>
      receiveInvite("not an invite", null, {
        ...DEFAULT_CONTACT_SETTINGS,
        classicalFallback: null as never,
      }),
    ).toThrow(CryptoError);
  });

  it("isVerified reads the user's flag and nothing else", () => {
    expect(isVerified(pinnedFrom("alice@example.com"))).toBe(false);
    expect(
      isVerified({ ...pinnedFrom("alice@example.com"), verified: true }),
    ).toBe(true);
    // A tampered flag value is still just a boolean read — the flag is
    // set by the user through the fingerprint display (SPEC §7.3), and
    // nothing in this module writes it except pin construction.
    expect(
      isVerified({
        ...pinnedFrom("alice@example.com"),
        verified: Math.random() > 2,
      }),
    ).toBe(false);
  });
});

describe("receiveInvite — fuzz", () => {
  it("never throws for an invite string: malformed input is a warning", async () => {
    const pin = pinnedFrom("alice@example.com");
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 300 }), async (text) => {
        // The contract (SPEC §7.2): any *string* yields a decision, never
        // an exception — only a wrong-address pin or invalid settings,
        // both caller bugs, throw.
        const decision = receiveInvite(text, pin, SETTINGS);
        expect(["pin", "unchanged", "accept", "warn"]).toContain(
          decision.action,
        );
        if (decision.action === "warn") {
          expect(decision.contact).toBeNull();
        }
      }),
    );
  });

  it("produces every warning reason the UI can name", () => {
    const reasons = [
      "not-identity-signed",
      "identity-changed",
      "malformed",
      "auto-accept-off",
    ] as const;
    const pin = pinnedFrom("alice@example.com");
    const produced = new Set<string>();

    const record = (text: string, settings = SETTINGS): void => {
      const decision = receiveInvite(text, pin, settings);
      if (decision.action === "warn") {
        produced.add(decision.reason);
      }
    };

    // identity-changed: a different identity key.
    record(
      inviteFor("alice@example.com", {
        identitySecretKey: OTHER_IDENTITY.secretKey,
      }),
    );
    // not-identity-signed: intact structure, broken self-signature.
    const bytes = dearmorBlock(
      INVITE_ARMOR_BEGIN,
      INVITE_ARMOR_END,
      inviteFor("alice@example.com"),
    );
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x04;
    record(armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, ["Version: 1"]));
    // malformed: not an invite.
    record("nonsense");
    // auto-accept-off: a valid rotation with the setting off.
    record(inviteFor("alice@example.com", { kemPublicKey: SECOND_KEM.publicKey }), {
      ...DEFAULT_CONTACT_SETTINGS,
      autoAcceptSignedRotations: false,
    });

    expect([...produced].sort()).toEqual([...reasons].sort());
    // And the typed failure stays typed one layer down, too.
    expect(() =>
      parseInvite(
        armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, ["Version: 1"]),
      ),
    ).toThrow(VerificationError);
  });
});

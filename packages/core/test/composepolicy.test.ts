/**
 * The compose send decision (SPEC.md §7.6).
 *
 * The §7.6 rules walked as tables: validation first, decline when
 * encryption is off, unpinned blocked before anything is encrypted,
 * any single refusal refusing the whole message with the recipient
 * named, the format vote (envelope only when *everyone* gets it,
 * `downgraded` only when the group cost somebody their envelope),
 * the verification gate aggregated, and self as a real recipient —
 * appended, deduplicated, exempt from pin/verification checks it
 * cannot meaningfully fail.
 *
 * The invariants worth more than a row: no silent downgrade flag
 * ever missing when a group changes somebody's format, and no
 * decision computed from settings that failed validation.
 */

import { describe, expect, it } from "vitest";

import {
  CryptoError,
  ParseError,
  composeDecision,
  generateIdentity,
  generateKemKeyPair,
  type ComposeInput,
  type ComposeRecipient,
  type Contact,
} from "../src/index";

const IDENTITY = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x42));
const OTHER_IDENTITY = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x43));
const KEM = generateKemKeyPair(1);

const PGP =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGVsbG8s\n-----END PGP PUBLIC KEY BLOCK-----\n";

function pinned(
  address: string,
  overrides: Partial<Contact> = {},
): Contact {
  return {
    address,
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: IDENTITY.publicKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    },
    pgpPublicKey: null,
    verified: true,
    source: "invite",
    ...overrides,
  };
}

function pgpOnly(address: string, overrides: Partial<Contact> = {}): Contact {
  return {
    ...pinned(address, overrides),
    bundle: null,
    pgpPublicKey: PGP,
    source: "pgp",
  };
}

function recipient(contact: Contact | null, extra: Partial<ComposeRecipient> = {}): ComposeRecipient {
  return { address: contact?.address ?? "stranger@example.com", contact, ...extra };
}

function input(overrides: Partial<ComposeInput> = {}): ComposeInput {
  return {
    recipients: [recipient(pinned("alice@example.com"))],
    self: recipient(pinned("me@example.com", { source: "own-pgp" })),
    settings: {
      encryptSubject: true,
      signature: true,
      encryptByDefault: true,
      blockUnpinned: true,
    },
    contactSettings: {
      autoAcceptSignedRotations: true,
      warnOnUnverified: true,
      requireVerificationBeforeSend: false,
      classicalFallback: false,
    },
    encrypt: true,
    ...overrides,
  };
}

function send(input_: ComposeInput): Extract<ReturnType<typeof composeDecision>, { action: "send" }> {
  const decision = composeDecision(input_);
  if (decision.action !== "send") {
    throw new Error(`expected send, got ${decision.action}`);
  }
  return decision;
}

describe("composeDecision — validation before any decision", () => {
  it("refuses unreadable shapes with ParseError", () => {
    expect(() => composeDecision(null as never)).toThrow(ParseError);
    expect(() => composeDecision({} as never)).toThrow(ParseError);
    expect(() => composeDecision(input({ recipients: null as never }))).toThrow(
      ParseError,
    );
    expect(() => composeDecision(input({ encrypt: "yes" as never }))).toThrow(
      ParseError,
    );
    expect(() =>
      composeDecision(input({ recipients: [null as never] })),
    ).toThrow(ParseError);
    // A malformed address is typed bad input (§4.1), not a decision.
    expect(() =>
      composeDecision(
        input({
          recipients: [{ address: "not an address", contact: null }],
        }),
      ),
    ).toThrow(ParseError);
  });

  it("validates settings even on paths that never send", () => {
    // A typo must not be laundered into "the user chose plain".
    expect(() =>
      composeDecision(
        input({
          encrypt: false,
          settings: {
            encryptSubject: true,
            signature: true,
            encryptByDefault: true,
            blockUnpinned: true,
            blockunpinned: false,
          } as never,
        }),
      ),
    ).toThrow(/unknown compose setting/);
    expect(() =>
      composeDecision(
        input({
          contactSettings: { ...input().contactSettings, warnOnUnverified: "on" } as never,
        }),
      ),
    ).toThrow(CryptoError);
  });

  it("declines when encryption is off — not a Gossip send", () => {
    expect(composeDecision(input({ encrypt: false }))).toEqual({
      action: "decline",
      reason: "encryption-off",
    });
  });

  it("refuses an encrypted message with the signature switched off (§2)", () => {
    expect(() =>
      composeDecision(
        input({
          settings: { ...input().settings, signature: false },
        }),
      ),
    ).toThrow(CryptoError);
    expect(() =>
      composeDecision(
        input({
          settings: { ...input().settings, signature: false },
        }),
      ),
    ).toThrow(/sign-then-encrypt/);
  });

  it("refuses a message with no recipients at all", () => {
    expect(composeDecision(input({ recipients: [], self: null }))).toEqual({
      action: "refuse",
      reason: "no-recipients",
      address: null,
      detail: expect.stringContaining("no recipients") as unknown as string,
    });
  });
});

describe("composeDecision — fail-closed on unpinned recipients", () => {
  it("blocks an unpinned recipient by default, naming them", () => {
    const decision = composeDecision(
      input({ recipients: [recipient(pinned("alice@example.com")), recipient(null)] }),
    );
    expect(decision).toMatchObject({
      action: "refuse",
      reason: "unpinned-recipient",
      address: "stranger@example.com",
    });
    if (decision.action !== "refuse") {
      throw new Error("unreachable");
    }
    expect(decision.detail).toContain("stranger@example.com");
    expect(decision.detail).toContain("no pinned key");
  });

  it("allows the send when the setting is off — and still warns", () => {
    const decision = send(
      input({
        recipients: [recipient(pinned("alice@example.com")), recipient(null)],
        settings: { ...input().settings, blockUnpinned: false },
      }),
    );
    // Allowed, but an unpinned recipient is unverified by definition:
    // the §7.4 warning is the honest answer, not silence.
    expect(decision.warnUnverified).toBe(true);
    const stranger = decision.recipients.find(
      (r) => r.address === "stranger@example.com",
    );
    expect(stranger).toMatchObject({ verified: false, mode: "classical" });
  });
});

describe("composeDecision — the format vote (§7.6)", () => {
  it("takes the envelope when everyone can have it", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pinned("alice@example.com")),
          recipient(pinned("bob@example.com", { bundle: { ...pinned("bob@example.com").bundle!, identityPublicKey: OTHER_IDENTITY.publicKey } })),
        ],
      }),
    );
    expect(decision.format).toBe("gossip");
    expect(decision.downgraded).toBe(false);
    expect(decision.warnUnverified).toBe(false);
    // Self is a real recipient, appended with the sender's pin.
    expect(decision.recipients.map((r) => r.address)).toEqual([
      "alice@example.com",
      "bob@example.com",
      "me@example.com",
    ]);
  });

  it("goes OpenPGP and flags the downgrade when a group costs someone the envelope", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pinned("alice@example.com")),
          recipient(pgpOnly("carol@example.com")),
        ],
      }),
    );
    // One message, one format: the PGP-only contact can only take
    // OpenPGP, and alice — who could have had the envelope — is
    // shown the loss rather than quietly getting classical mail.
    expect(decision.format).toBe("openpgp");
    expect(decision.downgraded).toBe(true);
    const carol = decision.recipients.find((r) => r.address === "carol@example.com");
    // Capability badge: permanent, not a downgrade (§4.6).
    expect(carol).toMatchObject({ mode: "classical", badge: "classical-only" });
    const alice = decision.recipients.find((r) => r.address === "alice@example.com");
    expect(alice).toMatchObject({ mode: "classical", badge: null });
  });

  it("flags no downgrade when nobody could have had the envelope anyway", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pgpOnly("carol@example.com")),
          recipient(pgpOnly("dave@example.com")),
        ],
      }),
    );
    expect(decision.format).toBe("openpgp");
    // All-classical group: classical is the ceiling, not a loss.
    expect(decision.downgraded).toBe(false);
  });

  it("flags no downgrade when the user turned offer-post-quantum off by choice", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pinned("alice@example.com"), { offerPostQuantum: false }),
          recipient(pinned("bob@example.com"), { offerPostQuantum: false }),
        ],
      }),
    );
    expect(decision.format).toBe("openpgp");
    // §4.6: a choice is not a downgrade.
    expect(decision.downgraded).toBe(false);
    expect(decision.recipients.every((r) => r.mode === "classical")).toBe(true);
  });

  it("refuses the whole message when one recipient's bundle is unusable", () => {
    const decision = composeDecision(
      input({
        recipients: [
          recipient(pinned("alice@example.com")),
          recipient(pinned("broken@example.com"), { bundleUsable: false }),
        ],
      }),
    );
    expect(decision).toMatchObject({
      action: "refuse",
      reason: "bundle-unusable",
      address: "broken@example.com",
    });
    if (decision.action !== "refuse") {
      throw new Error("unreachable");
    }
    // The message names the recipient whose pin is at fault (§2) —
    // alice's healthy key must not make this look like her problem.
    expect(decision.detail).toContain("broken@example.com");
    expect(decision.detail).not.toContain("alice@example.com");
  });

  it("sends classical with the flag when fallback is on and one bundle is broken", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pinned("alice@example.com")),
          recipient(pinned("broken@example.com"), { bundleUsable: false }),
        ],
        contactSettings: {
          ...input().contactSettings,
          classicalFallback: true,
        },
      }),
    );
    // The broken pin's sendProtection answer is classical-under-
    // fallback (flagged there); alice individually would have had
    // the envelope — the group vote says classical, shown.
    expect(decision.format).toBe("openpgp");
    expect(decision.downgraded).toBe(true);
  });
});

describe("composeDecision — the verification gate (§7.4)", () => {
  it("warns about an unverified pinned recipient by default", () => {
    const decision = send(
      input({
        recipients: [recipient(pinned("alice@example.com", { verified: false }))],
      }),
    );
    expect(decision.warnUnverified).toBe(true);
    expect(decision.recipients[0]?.verified).toBe(false);
  });

  it("refuses when require-verification-before-send is on", () => {
    const decision = composeDecision(
      input({
        recipients: [recipient(pinned("alice@example.com", { verified: false }))],
        contactSettings: {
          ...input().contactSettings,
          requireVerificationBeforeSend: true,
        },
      }),
    );
    expect(decision).toMatchObject({
      action: "refuse",
      reason: "verification-blocked",
      address: "alice@example.com",
    });
    if (decision.action !== "refuse") {
      throw new Error("unreachable");
    }
    expect(decision.detail).toContain("alice@example.com");
    expect(decision.detail).toContain("not been verified");
  });

  it("refuses an unpinned recipient when verification is required, even with blocking off", () => {
    const decision = composeDecision(
      input({
        recipients: [recipient(null)],
        settings: { ...input().settings, blockUnpinned: false },
        contactSettings: {
          ...input().contactSettings,
          requireVerificationBeforeSend: true,
        },
      }),
    );
    // Two settings, two questions: block-unpinned is off, but
    // requiring verification still refuses — an address with no pin
    // cannot be verified, and fail-closed means that answers "no".
    expect(decision).toMatchObject({
      action: "refuse",
      reason: "verification-blocked",
      address: "stranger@example.com",
    });
    if (decision.action !== "refuse") {
      throw new Error("unreachable");
    }
    expect(decision.detail).toContain("not pinned");
  });
});

describe("composeDecision — self-copy", () => {
  it("appends self when nobody else is addressed", () => {
    const decision = send(input({ recipients: [], self: recipient(pinned("me@example.com")) }));
    expect(decision.recipients.map((r) => r.address)).toEqual(["me@example.com"]);
    expect(decision.format).toBe("gossip");
  });

  it("deduplicates when the sender types their own address", () => {
    const decision = send(
      input({
        recipients: [
          recipient(pinned("alice@example.com")),
          recipient(pinned("Me@Example.com", { source: "own-pgp" })),
        ],
        self: recipient(pinned("me@example.com", { source: "own-pgp" })),
      }),
    );
    const addresses = decision.recipients.map((r) => r.address);
    expect(addresses).toEqual(["alice@example.com", "me@example.com"]);
    expect(addresses.filter((a) => a === "me@example.com")).toHaveLength(1);
  });

  it("never blocks self for lacking a pin — your own key needs none", () => {
    const decision = send(
      input({
        recipients: [recipient(pinned("alice@example.com"))],
        self: recipient(null, { address: "me@example.com" }),
      }),
    );
    // Self without a pin still votes (classical) and still gets a
    // row; blockUnpinned only ever inspects external recipients.
    const self = decision.recipients.find((r) => r.address === "me@example.com");
    expect(self).toMatchObject({ mode: "classical" });
    expect(decision.format).toBe("openpgp");
  });

  it("refuses when the self-copy itself would be unreadable under fallback-off", () => {
    const decision = composeDecision(
      input({
        recipients: [recipient(pinned("alice@example.com"))],
        self: recipient(pinned("me@example.com"), { bundleUsable: false }),
      }),
    );
    expect(decision).toMatchObject({
      action: "refuse",
      reason: "bundle-unusable",
      address: "me@example.com",
    });
    if (decision.action !== "refuse") {
      throw new Error("unreachable");
    }
    expect(decision.detail).toContain("self-copy");
  });
});

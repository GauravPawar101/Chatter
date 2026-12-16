/**
 * Compose settings (SPEC.md §7.6).
 *
 * The defaults are the product's posture — subject encrypted,
 * messages signed, encryption offered, unpinned blocked — so the
 * tests pin them literally (a silently flipped default is a security
 * change, not a preference change), and the validator gets the full
 * §7.2 treatment: every garbage shape refused as `CryptoError`,
 * nothing clamped. `assertSignedWhenEncrypted` holds the §2 always-on
 * rule at the gate: the toggle may exist, the contradiction may not.
 */

import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_COMPOSE_SETTINGS,
  assertSignedWhenEncrypted,
  validateComposeSettings,
  type ComposeSettings,
} from "../src/index";

describe("the compose defaults are the fail-closed posture", () => {
  it("freezes all four defaults, all on", () => {
    expect(DEFAULT_COMPOSE_SETTINGS).toEqual({
      encryptSubject: true,
      signature: true,
      encryptByDefault: true,
      blockUnpinned: true,
    });
    // Frozen: a caller cannot reach in and flip a default for
    // everyone else.
    expect(Object.isFrozen(DEFAULT_COMPOSE_SETTINGS)).toBe(true);
    expect(() => {
      (DEFAULT_COMPOSE_SETTINGS as { blockUnpinned: boolean }).blockUnpinned = false;
    }).toThrow();
    expect(DEFAULT_COMPOSE_SETTINGS.blockUnpinned).toBe(true);
  });
});

describe("validateComposeSettings — §7.2, never clamped", () => {
  const valid: ComposeSettings = {
    encryptSubject: false,
    signature: true,
    encryptByDefault: false,
    blockUnpinned: false,
  };

  it("accepts a fully-specified object of booleans, on or off", () => {
    expect(validateComposeSettings(valid)).toBe(valid);
    expect(validateComposeSettings({ ...DEFAULT_COMPOSE_SETTINGS })).toEqual(
      DEFAULT_COMPOSE_SETTINGS,
    );
  });

  it("refuses an unknown property — a typo is not a setting", () => {
    expect(() =>
      validateComposeSettings({ ...valid, encryptsubject: true } as never),
    ).toThrow(/unknown compose setting "encryptsubject"/);
    expect(() =>
      validateComposeSettings({ ...valid, blockUnpinned: true, extra: false } as never),
    ).toThrow(CryptoError);
  });

  it("refuses a missing property, a non-boolean, and a non-object", () => {
    const missing = {
      encryptSubject: true,
      encryptByDefault: true,
      blockUnpinned: true,
    } as unknown as ComposeSettings;
    expect(() => validateComposeSettings(missing)).toThrow(
      /"signature" must be a boolean/,
    );
    expect(() =>
      validateComposeSettings({ ...valid, signature: "on" as never }),
    ).toThrow(CryptoError);
    expect(() =>
      validateComposeSettings({ ...valid, encryptSubject: 1 as never }),
    ).toThrow(CryptoError);
    expect(() => validateComposeSettings(null as never)).toThrow(CryptoError);
    expect(() => validateComposeSettings("banner" as never)).toThrow(CryptoError);
    expect(() => validateComposeSettings(undefined as never)).toThrow(CryptoError);
  });
});

describe("assertSignedWhenEncrypted — sign-then-encrypt is unconditional", () => {
  const signed: ComposeSettings = { ...DEFAULT_COMPOSE_SETTINGS };
  const unsigned: ComposeSettings = { ...DEFAULT_COMPOSE_SETTINGS, signature: false };

  it("allows every combination that is not encrypted-without-signature", () => {
    expect(() => assertSignedWhenEncrypted(signed, true)).not.toThrow();
    expect(() => assertSignedWhenEncrypted(signed, false)).not.toThrow();
    // Signature off with no encryption is a contradiction only the
    // overlay's own "not a Gossip send" rule handles (§7.6) — the
    // always-on rule here is about the ciphertext, not the toggle.
    expect(() => assertSignedWhenEncrypted(unsigned, false)).not.toThrow();
  });

  it("refuses an encrypted message with the signature switched off", () => {
    // The toggle exists in the interface; the contradiction does not
    // reach the wire. No silent resolution in either direction: it
    // throws, naming the rule.
    expect(() => assertSignedWhenEncrypted(unsigned, true)).toThrow(CryptoError);
    expect(() => assertSignedWhenEncrypted(unsigned, true)).toThrow(
      /sign-then-encrypt/,
    );
  });
});

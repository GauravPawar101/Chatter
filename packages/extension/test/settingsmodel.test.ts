/**
 * The settings profile, its presets, and its export document
 * (SPEC.md §5; issue #8).
 *
 * What is asserted hardest:
 *
 * - **The presets are structural, not labels.** `presetOf` reads
 *   the values, so a profile cannot *claim* Balanced while carrying
 *   anything else — and Paranoid is pinned as an exact diff from
 *   Balanced, so "strengthening" cannot quietly grow a weakening
 *   change (format stays, retired keys stay kept — issue #11).
 * - **Absence and corruption stay different facts.** A missing
 *   category defaults; a present-but-unreadable one refuses
 *   (`CryptoError`); a document this build cannot read refuses as
 *   input (`ParseError`). The three failures are asserted as three
 *   distinct classes, because the answers to the user differ.
 * - **Round trips are properties, not examples** (fast-check): any
 *   profile built from the closed sets exports and imports back
 *   equal.
 */

import { describe, expect, it } from "vitest";

import fc from "fast-check";

import {
  CryptoError,
  DEFAULT_COMPOSE_SETTINGS,
  DEFAULT_CONTACT_SETTINGS,
  DEFAULT_LOCK_SETTINGS,
  DEFAULT_READING_MODE,
  DEFAULT_ROTATION_SETTINGS,
  DEFAULT_RENDERING_SETTINGS,
  DEFAULT_PRIVACY_SETTINGS,
  ParseError,
  SUITES,
} from "@gossip/core";
import {
  AEAD_ALGORITHMS,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  SYMMETRIC_ALGORITHMS,
  WRITABLE_COMPRESSION_ALGORITHMS,
} from "@gossip/openpgp";

import {
  DEFAULT_OPENPGP_PREFERENCES,
  DEFAULT_SETTINGS,
  PARANOID_SETTINGS,
  SETTINGS_EXPORT_VERSION,
  exportSettings,
  importSettings,
  presetOf,
  validateEnvelopePreferences,
  validateOpenPgpPreferences,
  validateSettings,
  type GossipSettings,
} from "../src/settings/model";

describe("Balanced — the default profile (§5)", () => {
  it("is every category's default, spelled out", () => {
    // Written out rather than derived from the same constants the
    // model uses: this pin is what a reader of the spec sees.
    expect(DEFAULT_SETTINGS).toEqual({
      format: "openpgp",
      openpgp: {
        cipher: "aes256",
        hash: "sha512",
        compression: "uncompressed",
        aead: false,
        aeadAlgorithm: "ocb",
        keyType: "curve25519Legacy",
      },
      envelope: { suite: "gossip-default" },
      rotation: { interval: 90, expiryReminder: true, rotateOnKeyChange: true },
      retired: { mode: "keep" },
      contacts: {
        autoAcceptSignedRotations: true,
        warnOnUnverified: true,
        requireVerificationBeforeSend: false,
        classicalFallback: false,
      },
      reading: "banner",
      compose: {
        encryptSubject: true,
        signature: true,
        encryptByDefault: true,
        blockUnpinned: true,
      },
      rendering: { mode: "plain", links: "inert" },
      lock: { idleTimeoutMs: 15 * 60_000 },
      search: { index: "off", autoExpireDays: 30 },
      appearance: { theme: "system", bannerStyle: "full", shortcuts: true },
      privacy: { logging: "none" },
    });
    expect(Object.isFrozen(DEFAULT_SETTINGS)).toBe(true);
  });

  it("classifies as balanced", () => {
    expect(presetOf(DEFAULT_SETTINGS)).toBe("balanced");
  });
});

describe("Paranoid — an exact, strengthening diff from Balanced (§5)", () => {
  it("differs in exactly these categories", () => {
    const changed = (Object.keys(DEFAULT_SETTINGS) as (keyof GossipSettings)[])
      .filter(
        (key) =>
          JSON.stringify(DEFAULT_SETTINGS[key]) !==
          JSON.stringify(PARANOID_SETTINGS[key]),
      )
      .sort();
    expect(changed).toEqual([
      "contacts",
      "envelope",
      "lock",
      "openpgp",
      "rotation",
      "search",
    ]);
  });

  it("strengthens where it changes", () => {
    expect(PARANOID_SETTINGS.rotation.interval).toBe(30);
    expect(PARANOID_SETTINGS.contacts.autoAcceptSignedRotations).toBe(false);
    expect(PARANOID_SETTINGS.contacts.requireVerificationBeforeSend).toBe(true);
    expect(PARANOID_SETTINGS.lock.idleTimeoutMs).toBe(5 * 60_000);
    expect(PARANOID_SETTINGS.search.autoExpireDays).toBe(7);
    expect(PARANOID_SETTINGS.openpgp.aead).toBe(true);
    expect(PARANOID_SETTINGS.envelope.suite).toBe("gossip-paranoid");
  });

  it("never changes what it must not: format, retention, posture", () => {
    // Interoperability is the user's call, not a preset's.
    expect(PARANOID_SETTINGS.format).toBe(DEFAULT_SETTINGS.format);
    // Issue #11: destruction is an explicit opt-in — no preset, not
    // even Paranoid, turns on a burn timer.
    expect(PARANOID_SETTINGS.retired).toEqual({ mode: "keep" });
    // The fail-closed compose posture is already maximal.
    expect(PARANOID_SETTINGS.compose).toEqual(DEFAULT_COMPOSE_SETTINGS);
    expect(PARANOID_SETTINGS.reading).toBe(DEFAULT_READING_MODE);
    expect(PARANOID_SETTINGS.rendering).toEqual(DEFAULT_RENDERING_SETTINGS);
    expect(PARANOID_SETTINGS.privacy).toEqual(DEFAULT_PRIVACY_SETTINGS);
    // AEAD on: the value, with the gpg caveat carried by the page's
    // label — the cipher/hash/compression stay the interoperable
    // defaults.
    expect(PARANOID_SETTINGS.openpgp.cipher).toBe("aes256");
    expect(PARANOID_SETTINGS.openpgp.hash).toBe("sha512");
    expect(PARANOID_SETTINGS.openpgp.compression).toBe("uncompressed");
  });

  it("classifies as paranoid, and one changed value makes a profile custom", () => {
    expect(presetOf(PARANOID_SETTINGS)).toBe("paranoid");
    // Weaken one field back toward the default: Custom, not
    // "paranoid with a exception".
    const weakened: GossipSettings = {
      ...PARANOID_SETTINGS,
      lock: DEFAULT_LOCK_SETTINGS,
    };
    expect(presetOf(weakened)).toBe("custom");
    // Strengthen one field beyond Balanced: also Custom.
    const strengthened: GossipSettings = {
      ...DEFAULT_SETTINGS,
      privacy: { logging: "local" },
    };
    expect(presetOf(strengthened)).toBe("custom");
  });
});

describe("validation: absence defaults, presence must read (§7.2)", () => {
  it("an empty object is the default profile — no preference is not corruption", () => {
    expect(validateSettings({})).toEqual(DEFAULT_SETTINGS);
  });

  it("the default profile validates to itself", () => {
    expect(validateSettings(DEFAULT_SETTINGS)).toEqual(DEFAULT_SETTINGS);
    expect(validateSettings(PARANOID_SETTINGS)).toEqual(PARANOID_SETTINGS);
  });

  it.each([
    ["format", { format: "pgp" }],
    ["openpgp", { openpgp: { ...DEFAULT_OPENPGP_PREFERENCES, cipher: "rot13" } }],
    ["openpgp key type", { openpgp: { ...DEFAULT_OPENPGP_PREFERENCES, keyType: "ed25519" } }],
    ["envelope", { envelope: { suite: "gossip-rot13" } }],
    ["rotation", { rotation: { ...DEFAULT_ROTATION_SETTINGS, interval: 45 } }],
    ["retired", { retired: { mode: "shred" } }],
    ["contacts", { contacts: { ...DEFAULT_CONTACT_SETTINGS, warnOnUnverified: "yes" } }],
    ["reading", { reading: "sometimes" }],
    ["compose", { compose: { ...DEFAULT_COMPOSE_SETTINGS, encryptSubject: "true" } }],
    ["rendering", { rendering: { mode: "html", links: "inert" } }],
    ["lock", { lock: { idleTimeoutMs: -1 } }],
    ["search", { search: { index: "bodies", autoExpireDays: 30 } }],
    ["appearance", { appearance: { theme: "neon", bannerStyle: "full", shortcuts: true } }],
    ["privacy", { privacy: { logging: "verbose" } }],
  ])("%s: a value outside the closed sets is CryptoError", (_name, patch) => {
    expect(() => validateSettings({ ...DEFAULT_SETTINGS, ...patch })).toThrow(
      CryptoError,
    );
  });

  it("an unknown category at the top level is CryptoError", () => {
    expect(() =>
      validateSettings({ ...DEFAULT_SETTINGS, telemetry: { on: true } }),
    ).toThrow(CryptoError);
  });

  it("a present-but-incomplete slice refuses — defaults are for absence", () => {
    expect(() => validateSettings({ rotation: { interval: 90 } })).toThrow(
      CryptoError,
    );
    expect(() =>
      validateSettings({ lock: { idleTimeoutMs: undefined } }),
    ).toThrow(CryptoError);
  });

  it("an unknown property inside a slice is CryptoError", () => {
    expect(() =>
      validateSettings({
        contacts: { ...DEFAULT_CONTACT_SETTINGS, trustEveryone: true },
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateSettings({ rotation: { ...DEFAULT_ROTATION_SETTINGS, onTuesday: true } }),
    ).toThrow(CryptoError);
  });

  it("a non-object profile is CryptoError", () => {
    for (const bad of [null, undefined, "profile", 42, []]) {
      expect(() => validateSettings(bad)).toThrow(CryptoError);
    }
  });
});

describe("the retired-keys policy is never guessed (§6, issue #11)", () => {
  it("keeps by default and accepts an explicit burn timer", () => {
    expect(validateSettings({ retired: { mode: "keep" } }).retired).toEqual({
      mode: "keep",
    });
    expect(
      validateSettings({ retired: { mode: "autoBurn", afterDays: 30 } }).retired,
    ).toEqual({ mode: "autoBurn", afterDays: 30 });
  });

  it("refuses a timer on a keep policy, a timer out of bounds, and any other mode", () => {
    // keep carries no afterDays: a contradiction this build will not
    // resolve on the user's behalf.
    expect(() =>
      validateSettings({ retired: { mode: "keep", afterDays: 5 } }),
    ).toThrow(CryptoError);
    // Below the grace period — burning inside the window in-flight
    // mail still needs.
    expect(() =>
      validateSettings({ retired: { mode: "autoBurn", afterDays: 0 } }),
    ).toThrow(CryptoError);
    expect(() =>
      validateSettings({ retired: { mode: "autoBurn", afterDays: 9999 } }),
    ).toThrow(CryptoError);
    expect(() => validateSettings({ retired: { mode: "shred" } })).toThrow(
      CryptoError,
    );
    expect(() => validateSettings({ retired: "keep" })).toThrow(CryptoError);
  });
});

describe("the Cryptography slices answer to the openpgp registries", () => {
  it("accepts every registered algorithm", () => {
    for (const cipher of SYMMETRIC_ALGORITHMS) {
      expect(
        validateOpenPgpPreferences({
          ...DEFAULT_OPENPGP_PREFERENCES,
          cipher,
        }).cipher,
      ).toBe(cipher);
    }
    for (const keyType of KEY_ALGORITHMS) {
      expect(
        validateOpenPgpPreferences({
          ...DEFAULT_OPENPGP_PREFERENCES,
          keyType,
        }).keyType,
      ).toBe(keyType);
    }
  });

  it("refuses values the registry does not name", () => {
    expect(() =>
      validateOpenPgpPreferences({ ...DEFAULT_OPENPGP_PREFERENCES, hash: "md4" }),
    ).toThrow(CryptoError);
    expect(() =>
      validateOpenPgpPreferences({
        ...DEFAULT_OPENPGP_PREFERENCES,
        compression: "brotli",
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateOpenPgpPreferences({
        ...DEFAULT_OPENPGP_PREFERENCES,
        aead: "yes",
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateOpenPgpPreferences({
        ...DEFAULT_OPENPGP_PREFERENCES,
        aeadAlgorithm: "xts",
      }),
    ).toThrow(CryptoError);
    expect(() =>
      validateEnvelopePreferences({ suite: "gossip-faster" }),
    ).toThrow(CryptoError);
  });

  it("accepts every suite the registry ships", () => {
    for (const suite of SUITES) {
      expect(validateEnvelopePreferences({ suite: suite.name })).toEqual({
        suite: suite.name,
      });
    }
  });
});

describe("export / import — a profile moves between machines (§5)", () => {
  it("round-trips both presets exactly", () => {
    for (const preset of [DEFAULT_SETTINGS, PARANOID_SETTINGS]) {
      const text = exportSettings(preset);
      expect(importSettings(text)).toEqual(preset);
    }
  });

  it("writes exactly the document shape: version plus settings", () => {
    const document = JSON.parse(exportSettings(DEFAULT_SETTINGS)) as object;
    expect(Object.keys(document).sort()).toEqual(["settings", "v"]);
    expect((document as { v: number }).v).toBe(SETTINGS_EXPORT_VERSION);
    expect(SETTINGS_EXPORT_VERSION).toBe(1);
    // The settings carry exactly the categories — no more.
    expect(
      Object.keys((document as { settings: object }).settings).sort(),
    ).toEqual(Object.keys(DEFAULT_SETTINGS).sort());
  });

  it("refuses to write a document it would refuse to read", () => {
    // Garbage in, throw out: an export is never the vector for a
    // value the other machine must not act on.
    expect(() =>
      exportSettings({ ...DEFAULT_SETTINGS, format: "pgp" } as never),
    ).toThrow(CryptoError);
    expect(() =>
      exportSettings({
        ...DEFAULT_SETTINGS,
        contacts: { ...DEFAULT_CONTACT_SETTINGS, backdoor: true },
      } as never),
    ).toThrow(CryptoError);
  });

  it("a document problem is ParseError — it is input", () => {
    // Not JSON.
    expect(() => importSettings("{not json")).toThrow(ParseError);
    // Not an object.
    expect(() => importSettings("[]")).toThrow(ParseError);
    expect(() => importSettings("null")).toThrow(ParseError);
    // A property this build does not know.
    expect(() =>
      importSettings(JSON.stringify({ v: 1, settings: {}, signed: "me" })),
    ).toThrow(ParseError);
    // A version this build does not read.
    expect(() =>
      importSettings(JSON.stringify({ v: 2, settings: {} })),
    ).toThrow(ParseError);
    // No settings at all.
    expect(() => importSettings(JSON.stringify({ v: 1 }))).toThrow(ParseError);
    // None of these is a CryptoError: "wrong file" and "wrong
    // settings" are different answers.
    try {
      importSettings("{not json");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(ParseError);
      expect(error).not.toBeInstanceOf(CryptoError);
    }
  });

  it("a value problem is CryptoError — the file opened, the settings did not", () => {
    const tampered = JSON.stringify({
      v: 1,
      settings: { ...DEFAULT_SETTINGS, reading: "always" },
    });
    expect(() => importSettings(tampered)).toThrow(CryptoError);
    const unknownCategory = JSON.stringify({
      v: 1,
      settings: { ...DEFAULT_SETTINGS, mining: { on: true } },
    });
    expect(() => importSettings(unknownCategory)).toThrow(CryptoError);
    try {
      importSettings(tampered);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(CryptoError);
      expect(error).not.toBeInstanceOf(ParseError);
    }
  });

  it("any profile built from the closed sets survives the round trip", () => {
    const slice = <T,>(values: readonly T[]) => fc.constantFrom(...values);
    const bool = fc.boolean();
    const expiry = fc.oneof(
      fc.constant(null),
      fc.integer({ min: 1, max: 365 }),
    );
    const arbitrarySettings = fc.record({
      format: slice(["openpgp", "gossip"] as const),
      openpgp: fc.record({
        cipher: slice(SYMMETRIC_ALGORITHMS),
        hash: slice(HASH_ALGORITHMS),
        compression: slice(WRITABLE_COMPRESSION_ALGORITHMS),
        aead: bool,
        aeadAlgorithm: slice(AEAD_ALGORITHMS),
        keyType: slice(KEY_ALGORITHMS),
      }),
      envelope: fc.record({
        suite: slice(SUITES.map((entry) => entry.name)),
      }),
      rotation: fc.record({
        interval: slice([30, 90, 180, "manual"] as const),
        expiryReminder: bool,
        rotateOnKeyChange: bool,
      }),
      retired: fc.oneof(
        fc.constant({ mode: "keep" } as const),
        fc
          // The real bounds: 14-day grace period to 10 years (§6).
          .integer({ min: 14, max: 3650 })
          .map((afterDays) => ({ mode: "autoBurn" as const, afterDays })),
      ),
      contacts: fc.record({
        autoAcceptSignedRotations: bool,
        warnOnUnverified: bool,
        requireVerificationBeforeSend: bool,
        classicalFallback: bool,
      }),
      reading: slice(["banner", "auto-verified", "never"] as const),
      compose: fc.record({
        encryptSubject: bool,
        signature: bool,
        encryptByDefault: bool,
        blockUnpinned: bool,
      }),
      rendering: fc.record({
        mode: slice(["plain", "markdown"] as const),
        links: slice(["inert", "confirm"] as const),
      }),
      lock: fc.record({
        idleTimeoutMs: fc.integer({ min: 0, max: 24 * 60 * 60_000 }),
      }),
      search: fc.record({
        index: slice(["off", "subjects", "full"] as const),
        autoExpireDays: expiry,
      }),
      appearance: fc.record({
        theme: slice(["system", "light", "dark"] as const),
        bannerStyle: slice(["full", "compact"] as const),
        shortcuts: bool,
      }),
      privacy: fc.record({
        logging: slice(["none", "local"] as const),
      }),
    });

    fc.assert(
      fc.property(arbitrarySettings, (profile) => {
        const settings = profile as unknown as GossipSettings;
        // Exporting validates; importing re-validates; the values
        // that came in are the values that come out.
        const text = exportSettings(settings);
        expect(importSettings(text)).toEqual(settings);
        // And such a profile is a real profile, not "custom by
        // generation noise": presetOf classifies without throwing.
        expect(["balanced", "paranoid", "custom"]).toContain(presetOf(settings));
        return true;
      }),
      { numRuns: 100 },
    );
  });
});

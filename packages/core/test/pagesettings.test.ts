/**
 * The page-level settings slices (SPEC.md §5; issue #8).
 *
 * The contract under test is the §7.2 one every settings slice in
 * this repo shares: a closed set of values, a frozen default, and a
 * validator that fails closed. What matters most here is what must
 * *not* happen — an unknown value must never be clamped to a
 * default, because a settings page that quietly turned corrupt input
 * into "plain text, links inert, no logging" would be making a
 * security decision on behalf of whoever wrote the corrupt input.
 */

import { describe, expect, it } from "vitest";

import fc from "fast-check";

import {
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_PRIVACY_SETTINGS,
  DEFAULT_RENDERING_SETTINGS,
  DEFAULT_SEARCH_SETTINGS,
  MAX_AUTO_EXPIRE_DAYS,
  MIN_AUTO_EXPIRE_DAYS,
  CryptoError,
  validateAppearanceSettings,
  validatePrivacySettings,
  validateRenderingSettings,
  validateSearchSettings,
} from "../src/index.js";

/** Every validator in the module, named for table-driven checks. */
const validators = {
  rendering: {
    validate: validateRenderingSettings,
    defaults: DEFAULT_RENDERING_SETTINGS,
  },
  appearance: {
    validate: validateAppearanceSettings,
    defaults: DEFAULT_APPEARANCE_SETTINGS,
  },
  privacy: { validate: validatePrivacySettings, defaults: DEFAULT_PRIVACY_SETTINGS },
  search: { validate: validateSearchSettings, defaults: DEFAULT_SEARCH_SETTINGS },
} as const;

describe("the §5 defaults", () => {
  it.each([
    ["rendering", DEFAULT_RENDERING_SETTINGS, { mode: "plain", links: "inert" }],
    ["appearance", DEFAULT_APPEARANCE_SETTINGS, { theme: "system", bannerStyle: "full", shortcuts: true }],
    ["privacy", DEFAULT_PRIVACY_SETTINGS, { logging: "none" }],
    ["search", DEFAULT_SEARCH_SETTINGS, { index: "off", autoExpireDays: 30 }],
  ])("%s matches the spec table and is frozen", (_name, actual, expected) => {
    expect(actual).toEqual(expected);
    expect(Object.isFrozen(actual)).toBe(true);
  });

  it("keeps the search index off — an index that does not exist cannot leak", () => {
    expect(DEFAULT_SEARCH_SETTINGS.index).toBe("off");
  });
});

describe("validation accepts every value the product implements", () => {
  it("rendering", () => {
    expect(validateRenderingSettings({ mode: "plain", links: "inert" })).toEqual({
      mode: "plain",
      links: "inert",
    });
    expect(validateRenderingSettings({ mode: "markdown", links: "confirm" })).toEqual({
      mode: "markdown",
      links: "confirm",
    });
  });

  it("appearance", () => {
    for (const theme of ["system", "light", "dark"] as const) {
      expect(
        validateAppearanceSettings({ theme, bannerStyle: "full", shortcuts: true }),
      ).toEqual({ theme, bannerStyle: "full", shortcuts: true });
    }
    expect(
      validateAppearanceSettings({ theme: "dark", bannerStyle: "compact", shortcuts: false }),
    ).toEqual({ theme: "dark", bannerStyle: "compact", shortcuts: false });
  });

  it("privacy", () => {
    expect(validatePrivacySettings({ logging: "none" })).toEqual({ logging: "none" });
    expect(validatePrivacySettings({ logging: "local" })).toEqual({ logging: "local" });
  });

  it("search — including expiry switched off explicitly", () => {
    expect(validateSearchSettings({ index: "subjects", autoExpireDays: 7 })).toEqual({
      index: "subjects",
      autoExpireDays: 7,
    });
    expect(validateSearchSettings({ index: "full", autoExpireDays: null })).toEqual({
      index: "full",
      autoExpireDays: null,
    });
    expect(validateSearchSettings({ index: "off", autoExpireDays: 365 })).toEqual({
      index: "off",
      autoExpireDays: 365,
    });
  });
});

describe("validation fails closed on anything else (§7.2)", () => {
  it.each(Object.keys(validators))("%s: a non-object is CryptoError", (name) => {
    const { validate } = validators[name as keyof typeof validators];
    for (const bad of [null, undefined, "settings", 7, true]) {
      expect(() => validate(bad)).toThrow(CryptoError);
    }
  });

  it.each(Object.keys(validators))("%s: an unknown property is CryptoError", (name) => {
    const { validate, defaults } = validators[name as keyof typeof validators];
    expect(() => validate({ ...defaults, surprise: true })).toThrow(CryptoError);
    // An array is an object with index keys — same refusal.
    expect(() => validate(Object.values(defaults))).toThrow(CryptoError);
  });

  it("rendering: values outside the closed sets are CryptoError", () => {
    expect(() => validateRenderingSettings({ mode: "html", links: "inert" })).toThrow(
      CryptoError,
    );
    expect(() => validateRenderingSettings({ mode: "plain", links: "follow" })).toThrow(
      CryptoError,
    );
    // A missing key is corruption, not a default: the caller applies
    // defaults to an *absent* slice, never to a present one.
    expect(() => validateRenderingSettings({ mode: "plain" })).toThrow(CryptoError);
  });

  it("appearance: values outside the closed sets are CryptoError", () => {
    expect(() =>
      validateAppearanceSettings({ theme: "neon", bannerStyle: "full", shortcuts: true }),
    ).toThrow(CryptoError);
    expect(() =>
      validateAppearanceSettings({ theme: "system", bannerStyle: "huge", shortcuts: true }),
    ).toThrow(CryptoError);
    expect(() =>
      validateAppearanceSettings({ theme: "system", bannerStyle: "full", shortcuts: "yes" }),
    ).toThrow(CryptoError);
  });

  it("privacy: anything but none/local is CryptoError", () => {
    expect(() => validatePrivacySettings({ logging: "verbose" })).toThrow(CryptoError);
    expect(() => validatePrivacySettings({ logging: true })).toThrow(CryptoError);
  });

  it("search: an expiry is a whole number of days in range, or null", () => {
    // The bounds themselves are legal values, one step out is not.
    expect(
      validateSearchSettings({ index: "off", autoExpireDays: MIN_AUTO_EXPIRE_DAYS }),
    ).toEqual({ index: "off", autoExpireDays: MIN_AUTO_EXPIRE_DAYS });
    for (const bad of [
      MIN_AUTO_EXPIRE_DAYS - 1,
      MAX_AUTO_EXPIRE_DAYS + 1,
      1.5,
      "30",
      Number.NaN,
    ]) {
      expect(() => validateSearchSettings({ index: "off", autoExpireDays: bad })).toThrow(
        CryptoError,
      );
    }
    expect(() => validateSearchSettings({ index: "everything", autoExpireDays: 30 })).toThrow(
      CryptoError,
    );
  });

  it("never a different error class — the caller distinguishes corruption from absence", () => {
    for (const bad of [{ nope: 1 }, { mode: 3, links: "inert" }, "junk", null]) {
      try {
        validateRenderingSettings(bad);
        expect.unreachable("validation should have refused");
      } catch (error) {
        expect(error).toBeInstanceOf(CryptoError);
      }
    }
  });
});

describe("arbitrary input either validates to the closed sets or refuses", () => {
  it.each(Object.keys(validators))("%s: a property over unknown JSON", (name) => {
    const { validate, defaults } = validators[name as keyof typeof validators];
    fc.assert(
      fc.property(fc.jsonValue(), (value) => {
        try {
          const result = validate(value);
          // If it validated, every value must be one the product
          // implements — no silent widening through garbage input.
          expect(Object.keys(defaults).sort()).toEqual(Object.keys(result).sort());
          return true;
        } catch (error) {
          expect(error).toBeInstanceOf(CryptoError);
          return true;
        }
      }),
      { numRuns: 200 },
    );
  });
});

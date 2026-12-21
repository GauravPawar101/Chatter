/**
 * Page-level settings slices (SPEC.md §5): rendering, appearance,
 * privacy, and the search index's knobs.
 *
 * These are the categories the §5 table lists that no earlier module
 * owned. They follow the same contract as `composesettings.ts`,
 * `lock.ts`, and the other validated slices:
 *
 * - **A closed set of values** — every field is a union of the
 *   choices the product actually implements, so a settings page
 *   iterates the real values instead of offering free text.
 * - **A frozen default** — the §5 defaults, spelled out; a settings
 *   page cannot rewrite the product's posture at runtime.
 * - **Fail-closed validation** — an unknown property or a value
 *   outside the set is `CryptoError`, never clamped to a default
 *   (§7.2). Absence and corruption stay different facts: a *missing*
 *   slice means "no preference" and the caller applies the default;
 *   a *present but unreadable* slice means something wrote a value
 *   this build must not act on, and acting on it anyway would let
 *   tampering pick the security posture.
 *
 * What is deliberately **not** a setting here, because a knob is a
 * thing that can be turned:
 *
 * - **No remote content** (§5 "Rendering") — decrypted mail never
 *   loads remote content, fixed, with no toggle.
 * - **Lock on browser close** (§5 "Lock and storage") — always on
 *   (`lock.ts`: unlocked state is never written to storage).
 * - **Language** — English is the only bundled locale, so the page
 *   shows it as a fixed row rather than a select with one option. A
 *   future locale joins the closed sets in its own commit.
 *
 * The `search index` slice is declared here so the settings page has
 * one shape to render and validate today; M8's index is its consumer
 * (§5 "Search index": off by default — an index that does not exist
 * cannot leak).
 */

import { CryptoError } from "./errors.js";

/** Narrow an input to something indexable, or fail closed. */
function asSettingsObject(settings: unknown, what: string): Record<string, unknown> {
  if (settings === null || typeof settings !== "object") {
    throw new CryptoError(`${what} must be an object, got ${String(settings)}`);
  }
  return settings as Record<string, unknown>;
}

/** Reject any property the default object does not define. */
function rejectUnknownKeys(
  object: Record<string, unknown>,
  defaults: object,
  what: string,
): void {
  const known = Object.keys(defaults);
  for (const key of Object.keys(object)) {
    if (!known.includes(key)) {
      throw new CryptoError(`unknown ${what} property ${JSON.stringify(key)}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Rendering (§5: plain text / Markdown subset, inert or confirm-click links)
// ---------------------------------------------------------------------------

/** How a decrypted message is turned into display text. */
export type RenderingMode = "plain" | "markdown";

/** What a click on a link inside a decrypted message does. */
export type LinkHandling = "inert" | "confirm";

/** Rendering settings (SPEC.md §5 "Rendering"). */
export interface RenderingSettings {
  /** `plain` shows text as written; `markdown` renders the safe subset. */
  readonly mode: RenderingMode;
  /** `inert` makes links do nothing; `confirm` asks before following. */
  readonly links: LinkHandling;
}

/**
 * Defaults: plain text, links inert — the posture that renders the
 * least and follows nothing (§5).
 */
export const DEFAULT_RENDERING_SETTINGS: Readonly<RenderingSettings> = Object.freeze({
  mode: "plain",
  links: "inert",
} as const);

/**
 * Validate a rendering slice, failing closed (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, or a value   *   outside the closed sets — never clamped.
 */
export function validateRenderingSettings(settings: unknown): RenderingSettings {
  const object = asSettingsObject(settings, "rendering settings");
  rejectUnknownKeys(object, DEFAULT_RENDERING_SETTINGS, "rendering settings");
  const { mode, links } = object;
  if (mode !== "plain" && mode !== "markdown") {
    throw new CryptoError(`unknown rendering mode ${String(mode)}`);
  }
  if (links !== "inert" && links !== "confirm") {
    throw new CryptoError(`unknown link handling ${String(links)}`);
  }
  return { mode, links };
}

// ---------------------------------------------------------------------------
// Appearance (§5: banner style, theme, shortcuts)
// ---------------------------------------------------------------------------

/** Page theme. */
export type ThemeSetting = "system" | "light" | "dark";

/**
 * How much of the reading banner is shown: `full` is the badge,
 * explanation, and actions this build renders today; `compact` is
 * the badge and actions without the explanatory line. The visual
 * difference is applied by the frame's stylesheet, which lands with
 * packaging (issue #10) — the setting itself is recorded and
 * validated here.
 */
export type BannerStyle = "full" | "compact";

/** Appearance settings (SPEC.md §5 "Appearance"). */
export interface AppearanceSettings {
  /** Follow the OS theme, or force light/dark. */
  readonly theme: ThemeSetting;
  /** Banner verbosity. */
  readonly bannerStyle: BannerStyle;
  /** Whether keyboard shortcuts are active. */
  readonly shortcuts: boolean;
}

/** Defaults: OS theme, full banner, shortcuts on (§5). */
export const DEFAULT_APPEARANCE_SETTINGS: Readonly<AppearanceSettings> = Object.freeze({
  theme: "system",
  bannerStyle: "full",
  shortcuts: true,
} as const);

/**
 * Validate an appearance slice, failing closed (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, or a value
 *   outside the closed sets — never clamped.
 */
export function validateAppearanceSettings(settings: unknown): AppearanceSettings {
  const object = asSettingsObject(settings, "appearance settings");
  rejectUnknownKeys(object, DEFAULT_APPEARANCE_SETTINGS, "appearance settings");
  const { theme, bannerStyle, shortcuts } = object;
  if (theme !== "system" && theme !== "light" && theme !== "dark") {
    throw new CryptoError(`unknown theme ${String(theme)}`);
  }
  if (bannerStyle !== "full" && bannerStyle !== "compact") {
    throw new CryptoError(`unknown banner style ${String(bannerStyle)}`);
  }
  if (typeof shortcuts !== "boolean") {
    throw new CryptoError(`shortcuts must be a boolean, got ${String(shortcuts)}`);
  }
  return { theme, bannerStyle, shortcuts };
}

// ---------------------------------------------------------------------------
// Privacy (§5: zero logging by default)
// ---------------------------------------------------------------------------

/**
 * `none` is zero logging — nothing is written, anywhere. `local`
 * allows local-only debug logs, which by contract never contain
 * plaintext (§5).
 */
export type LoggingSetting = "none" | "local";

/** Privacy settings (SPEC.md §5 "Privacy"). */
export interface PrivacySettings {
  /** The logging posture. */
  readonly logging: LoggingSetting;
}

/** Defaults: zero logging (§5). */
export const DEFAULT_PRIVACY_SETTINGS: Readonly<PrivacySettings> = Object.freeze({
  logging: "none",
} as const);

/**
 * Validate a privacy slice, failing closed (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, or a logging
 *   value outside the closed set — never clamped.
 */
export function validatePrivacySettings(settings: unknown): PrivacySettings {
  const object = asSettingsObject(settings, "privacy settings");
  rejectUnknownKeys(object, DEFAULT_PRIVACY_SETTINGS, "privacy settings");
  const { logging } = object;
  if (logging !== "none" && logging !== "local") {
    throw new CryptoError(`unknown logging setting ${String(logging)}`);
  }
  return { logging };
}

// ---------------------------------------------------------------------------
// Search index (§5: off / subjects only / full body, auto-expire)
// ---------------------------------------------------------------------------

/** How much of a message the encrypted index covers. */
export type SearchIndexMode = "off" | "subjects" | "full";

/** Search index settings (SPEC.md §5 "Search index"; issue #9). */
export interface SearchSettings {
  /** What the index covers — `off` by default. */
  readonly index: SearchIndexMode;
  /** Days after which indexed entries expire; `null` never expires. */
  readonly autoExpireDays: number | null;
}

/** Smallest accepted auto-expire delay: one day. */
export const MIN_AUTO_EXPIRE_DAYS = 1;

/** Largest accepted auto-expire delay: a year. */
export const MAX_AUTO_EXPIRE_DAYS = 365;

/**
 * Defaults: index off, expire after 30 days once turned on — the
 * expiry is the §5 "auto-expire" knob, and it defaults to a value
 * rather than `null` so enabling the index never silently means
 * "keep forever".
 */
export const DEFAULT_SEARCH_SETTINGS: Readonly<SearchSettings> = Object.freeze({
  index: "off",
  autoExpireDays: 30,
} as const);

/**
 * Validate a search-index slice, failing closed (§7.2).
 *
 * @throws {CryptoError} Non-object, unknown property, an index mode
 *   outside the closed set, or an expiry that is not a whole number
 *   of days in {@link MIN_AUTO_EXPIRE_DAYS}..{@link MAX_AUTO_EXPIRE_DAYS}
 *   — a misconfigured expiry is security-relevant (it decides how
 *   long plaintext-derived material exists), so it fails rather than
 *   clamping.
 */
export function validateSearchSettings(settings: unknown): SearchSettings {
  const object = asSettingsObject(settings, "search settings");
  rejectUnknownKeys(object, DEFAULT_SEARCH_SETTINGS, "search settings");
  const { index, autoExpireDays } = object;
  if (index !== "off" && index !== "subjects" && index !== "full") {
    throw new CryptoError(`unknown search index mode ${String(index)}`);
  }
  if (autoExpireDays !== null) {
    if (
      !Number.isSafeInteger(autoExpireDays) ||
      (autoExpireDays as number) < MIN_AUTO_EXPIRE_DAYS ||
      (autoExpireDays as number) > MAX_AUTO_EXPIRE_DAYS
    ) {
      throw new CryptoError(
        `auto-expire must be null or a whole number of days in ${MIN_AUTO_EXPIRE_DAYS}..${MAX_AUTO_EXPIRE_DAYS}, got ${String(autoExpireDays)}`,
      );
    }
  }
  return { index, autoExpireDays: autoExpireDays as number | null };
}

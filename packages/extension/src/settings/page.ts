/**
 * The searchable settings page (SPEC.md §5; issue #8).
 *
 * Eleven categories in the spec table's order, a search box that
 * narrows across all of them, the two presets as buttons, and the
 * export/import that moves a profile between machines. Three rules
 * from the spec shape everything here:
 *
 * - **Format first** (§5 "Cryptography"): the format select comes
 *   before the algorithm rows, and each format's rows exist only
 *   when that format is selected — the OpenPGP registry's ciphers
 *   next to OpenPGP, the envelope's suite next to the envelope.
 *   Non-interoperable key types and AEAD carry their gpg caveat in
 *   the option label itself, labelled rather than hidden.
 * - **Weakening lives under Advanced, with a warning** (§5): an
 *   entry whose *non-default* value weakens the posture — the four
 *   compose toggles, classical fallback, debug logging — renders
 *   inside the category's `<details>` with the warning, opened
 *   automatically once such an entry actually differs from the
 *   default, so a changed weakening setting is never quietly
 *   folded away.
 * - **Fixed is a statement, not a knob** (§5): no remote content,
 *   lock on browser close, and the one bundled language render as
 *   plain statements — a knob is a thing that can be turned.
 *
 * Every control writes through `validateSettings` before the change
 * is emitted: the page only ever hands out profiles that validate,
 * and a value that fails validation is refused with the error shown
 * in the status line while the control reverts to the last good
 * profile. `presetOf` is recomputed on every change, so the preset
 * indicator follows the values — change one field and the page says
 * **Custom**, structurally.
 *
 * The page owns no storage: it renders a profile it is given and
 * emits the next one. The DOM here is built through
 * `container.ownerDocument` with attribute strings only — no
 * `innerHTML`, no globals from a particular realm, so the same code
 * runs in a jsdom test and in the packaged options page (issue #10).
 */

import {
  AEAD,
  CryptoError,
  KDF,
  KEM,
  ParseError,
  SIG,
  SUITES,
  padBucket,
  type MessageFormat,
  type ReadingMode,
  type RotationSetting,
} from "@gossip/core";
import {
  AEAD_ALGORITHMS,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  KEY_ALGORITHMS_INFO,
  SYMMETRIC_ALGORITHMS,
  WRITABLE_COMPRESSION_ALGORITHMS,
  type AeadAlgorithm,
  type HashAlgorithm,
  type KeyAlgorithm,
  type SymmetricAlgorithm,
  type WritableCompressionAlgorithm,
} from "@gossip/openpgp";

import {
  DEFAULT_SETTINGS,
  PARANOID_SETTINGS,
  exportSettings,
  importSettings,
  presetOf,
  validateSettings,
  type GossipSettings,
} from "./model.js";

/** The eleven §5 categories, in the order the spec table lists them. */
export const SETTINGS_CATEGORIES = [
  {
    id: "cryptography",
    label: "Cryptography",
    keywords: "format cipher hash compression key type aead envelope suite openpgp",
  },
  {
    id: "keys",
    label: "Keys and rotation",
    keywords: "rotate rotation expiry reminder schedule key change interval",
  },
  {
    id: "retired",
    label: "Retired keys",
    keywords: "retired burn destroy auto-burn grace keep old keys",
  },
  {
    id: "contacts",
    label: "Contacts and trust",
    keywords:
      "contact trust verification pin signed rotation classical fallback post-quantum offer",
  },
  {
    id: "reading",
    label: "Reading",
    keywords: "read reading decrypt banner auto verified never thread message",
  },
  {
    id: "composing",
    label: "Composing",
    keywords: "compose send encrypt subject signature unpinned block pinned",
  },
  {
    id: "rendering",
    label: "Rendering",
    keywords: "render plain markdown links remote content text",
  },
  {
    id: "lock",
    label: "Lock and storage",
    keywords: "lock idle timeout storage vault close minutes",
  },
  {
    id: "search",
    label: "Search index",
    keywords: "search index expire expiry wipe subjects body full",
  },
  {
    id: "appearance",
    label: "Appearance",
    keywords: "appearance theme banner style shortcuts language dark light",
  },
  {
    id: "privacy",
    label: "Privacy",
    keywords: "privacy logging debug zero local logs",
  },
] as const;

/** One of the eleven category ids. */
export type SettingsCategoryId = (typeof SETTINGS_CATEGORIES)[number]["id"];

/** Options for {@link renderSettingsPage}. */
export interface SettingsPageOptions {
  /** Where to render. The page replaces this element's contents. */
  readonly container: HTMLElement;
  /** The profile to render. */
  readonly settings: GossipSettings;
  /** Called with the next validated profile on every accepted change. */
  readonly onChange: (settings: GossipSettings) => void;
  /**
   * Wipe the search index (§5's manual wipe; issue #9 deliverables 3
   * and 5). Injected — the page owns no storage — and rendered only
   * where it is wired: the Search category offers it whenever the
   * callback is present, the Retired keys category beside the
   * auto-burn controls whenever they are armed. With no callback
   * there is no button at all: a control that cannot act is worse
   * than no control.
   */
  readonly wipeIndex?: () => Promise<void>;
}

/** Handle on a mounted page. */
export interface SettingsPageHandle {
  /** Re-render with a profile that changed elsewhere. */
  render(settings: GossipSettings): void;
  /** Remove listeners and clear the container. */
  dispose(): void;
}

// ---------------------------------------------------------------------------
// Labels — human names for the registries' ids
// ---------------------------------------------------------------------------

const CIPHER_LABELS: Readonly<Record<string, string>> = {
  aes256: "AES-256",
  aes192: "AES-192",
  aes128: "AES-128",
  twofish: "Twofish",
  tripledes: "TripleDES",
  cast5: "CAST5",
  blowfish: "Blowfish",
};

const HASH_LABELS: Readonly<Record<string, string>> = {
  sha512: "SHA-512",
  sha3_512: "SHA3-512",
  sha384: "SHA-384",
  sha256: "SHA-256",
  sha3_256: "SHA3-256",
  sha3_224: "SHA3-224",
  sha224: "SHA-224",
  sha1: "SHA-1",
  ripemd: "RIPEMD-160",
  md5: "MD5",
};

const COMPRESSION_LABELS: Readonly<Record<string, string>> = {
  uncompressed: "None",
  zip: "ZIP",
  zlib: "Zlib",
};

const AEAD_LABELS: Readonly<Record<string, string>> = {
  ocb: "OCB",
  gcm: "GCM",
  eax: "EAX",
};

// Component ids are per-kind namespaces (a KEM id and a KDF id are
// the same number), so each kind gets its own label map.
const KEM_LABELS: Readonly<Record<number, string>> = {
  [KEM.MLKEM768_X25519]: "ML-KEM-768 + X25519",
  [KEM.MLKEM1024_X25519]: "ML-KEM-1024 + X25519",
};

const SIG_LABELS: Readonly<Record<number, string>> = {
  [SIG.MLDSA65]: "ML-DSA-65",
  [SIG.MLDSA87]: "ML-DSA-87",
};

const SUITE_AEAD_LABELS: Readonly<Record<number, string>> = {
  [AEAD.XCHACHA20_POLY1305]: "XChaCha20-Poly1305",
  [AEAD.AES_256_GCM]: "AES-256-GCM",
  [AEAD.AES_256_GCM_SIV]: "AES-256-GCM-SIV",
};

const KDF_LABELS: Readonly<Record<number, string>> = {
  [KDF.HKDF_SHA512]: "HKDF-SHA-512",
  [KDF.HKDF_SHA3_256]: "HKDF-SHA3-256",
};

/** What a suite actually is: its components, spelled out (§2). */
function suiteHint(name: string): string {
  const suite = SUITES.find((entry) => entry.name === name);
  if (suite === undefined) return "";
  const bucket = padBucket(suite.pad);
  const padding = bucket === 0 ? "none" : `${bucket / 1024} KiB`;
  return [
    KEM_LABELS[suite.kem] ?? String(suite.kem),
    SIG_LABELS[suite.sig] ?? String(suite.sig),
    SUITE_AEAD_LABELS[suite.aead] ?? String(suite.aead),
    KDF_LABELS[suite.kdf] ?? String(suite.kdf),
    `padding ${padding}`,
  ].join(" · ");
}

/** `key type — caveat` for the non-interoperable entries (§5). */
function keyTypeLabel(keyType: KeyAlgorithm): string {
  const info = KEY_ALGORITHMS_INFO[keyType];
  return info.interoperable
    ? info.label
    : `${info.label} — not readable by gpg 2.4 / Thunderbird`;
}

// ---------------------------------------------------------------------------
// DOM helpers — attributes only, no innerHTML, no realm globals
// ---------------------------------------------------------------------------

type AttrValue = string | number | boolean | null | undefined;
type Attrs = Record<string, AttrValue>;

function h<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  attrs: Attrs = {},
  children: readonly (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const element = doc.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === null || value === undefined) continue;
    if (typeof value === "boolean") {
      if (value) element.setAttribute(name, "");
      continue;
    }
    element.setAttribute(name, String(value));
  }
  for (const child of children) element.append(child);
  return element;
}

interface BuiltEntry {
  /** The row's root: hidden by the search filter. */
  readonly root: HTMLElement;
  /** Lowercased label + hint + keywords + category, for matching. */
  readonly text: string;
}

interface BuiltCategory {
  readonly section: HTMLElement;
  readonly entries: readonly BuiltEntry[];
}

function entryRoot(
  doc: Document,
  path: string,
  body: readonly (Node | string)[],
  searchText: string,
): BuiltEntry {
  const root = h(doc, "div", { "data-gossip-entry": path }, body);
  return { root, text: searchText.toLowerCase() };
}

function hintP(doc: Document, hint: string, extra: Attrs = {}): HTMLElement {
  return h(doc, "p", { "data-gossip-hint": "", ...extra }, [hint]);
}

function checkRow(
  doc: Document,
  path: string,
  label: string,
  checked: boolean,
  keywords: string,
  hint?: string,
  hintAttrs: Attrs = {},
): BuiltEntry {
  const input = h(doc, "input", {
    type: "checkbox",
    "data-gossip-setting": path,
    "data-gossip-focus": path,
  });
  if (checked) input.setAttribute("checked", "");
  const row = h(doc, "label", { class: "gossip-control" }, [
    input,
    ` ${label}`,
  ]);
  const body: (Node | string)[] = [row];
  if (hint !== undefined) body.push(hintP(doc, hint, hintAttrs));
  return entryRoot(
    doc,
    path,
    body,
    `${label} ${hint ?? ""} ${keywords}`,
  );
}

function selectRow(
  doc: Document,
  path: string,
  label: string,
  value: string,
  options: readonly (readonly [string, string])[],
  keywords: string,
  hint?: string,
  hintAttrs: Attrs = {},
): BuiltEntry {
  const select = h(doc, "select", {
    "data-gossip-setting": path,
    "data-gossip-focus": path,
    "aria-label": label,
  });
  for (const [optionValue, optionLabel] of options) {
    const option = h(doc, "option", { value: optionValue }, [optionLabel]);
    if (optionValue === value) option.setAttribute("selected", "");
    select.append(option);
  }
  const row = h(doc, "div", { class: "gossip-control" }, [
    h(doc, "label", {}, [label]),
    select,
  ]);
  const body: (Node | string)[] = [row];
  if (hint !== undefined) body.push(hintP(doc, hint, hintAttrs));
  return entryRoot(doc, path, body, `${label} ${hint ?? ""} ${keywords}`);
}

function numberRow(
  doc: Document,
  path: string,
  label: string,
  value: number,
  min: number,
  max: number,
  keywords: string,
  hint?: string,
): BuiltEntry {
  const input = h(doc, "input", {
    type: "number",
    value,
    min,
    max,
    "data-gossip-setting": path,
    "data-gossip-focus": path,
    "aria-label": label,
  });
  const row = h(doc, "div", { class: "gossip-control" }, [
    h(doc, "label", {}, [label]),
    input,
  ]);
  const body: (Node | string)[] = [row];
  if (hint !== undefined) body.push(hintP(doc, hint));
  return entryRoot(doc, path, body, `${label} ${hint ?? ""} ${keywords}`);
}

function fixedStatement(doc: Document, text: string): HTMLElement {
  return h(doc, "p", { "data-gossip-fixed": "" }, [text]);
}

function noteParagraph(doc: Document, text: string): HTMLElement {
  return h(doc, "p", { "data-gossip-note": "" }, [text]);
}

// ---------------------------------------------------------------------------
// Reading a control and writing it back into the profile
// ---------------------------------------------------------------------------

function isCheckbox(element: HTMLElement): boolean {
  return element.tagName === "INPUT" && element.getAttribute("type") === "checkbox";
}

/** The raw value a control carries, coerced per path. */
function readValue(path: string, element: HTMLElement): unknown {
  if (isCheckbox(element)) {
    return (element as HTMLInputElement).checked;
  }
  const raw = (element as HTMLInputElement | HTMLSelectElement).value;
  switch (path) {
    case "rotation.interval":
      // The select offers "manual" beside day counts (§5).
      return raw === "manual" ? "manual" : Number(raw);
    case "lock.idleTimeoutMs":
      // The page speaks minutes; the profile stores milliseconds.
      return Number(raw) * 60_000;
    case "search.autoExpireDays":
      return raw === "" ? null : Number(raw);
    case "retired.afterDays":
      return Number(raw);
    default:
      return raw;
  }
}

/** The next profile with one path changed. */
function withValue(
  settings: GossipSettings,
  path: string,
  value: unknown,
): GossipSettings {
  switch (path) {
    case "format":
      return { ...settings, format: value as MessageFormat };
    case "reading":
      return { ...settings, reading: value as ReadingMode };
    case "openpgp.cipher":
      return { ...settings, openpgp: { ...settings.openpgp, cipher: value as SymmetricAlgorithm } };
    case "openpgp.hash":
      return { ...settings, openpgp: { ...settings.openpgp, hash: value as HashAlgorithm } };
    case "openpgp.compression":
      return {
        ...settings,
        openpgp: { ...settings.openpgp, compression: value as WritableCompressionAlgorithm },
      };
    case "openpgp.keyType":
      return { ...settings, openpgp: { ...settings.openpgp, keyType: value as KeyAlgorithm } };
    case "openpgp.aead":
      return { ...settings, openpgp: { ...settings.openpgp, aead: value as boolean } };
    case "openpgp.aeadAlgorithm":
      return {
        ...settings,
        openpgp: { ...settings.openpgp, aeadAlgorithm: value as AeadAlgorithm },
      };
    case "envelope.suite":
      return { ...settings, envelope: { ...settings.envelope, suite: String(value) } };
    case "rotation.interval":
      return { ...settings, rotation: { ...settings.rotation, interval: value as RotationSetting } };
    case "rotation.expiryReminder":
      return { ...settings, rotation: { ...settings.rotation, expiryReminder: value as boolean } };
    case "rotation.rotateOnKeyChange":
      return {
        ...settings,
        rotation: { ...settings.rotation, rotateOnKeyChange: value as boolean },
      };
    case "retired.mode": {
      if (value === "keep") {
        return { ...settings, retired: { mode: "keep" } };
      }
      // keep → auto-burn starts the timer at 30 days: a real value
      // the user then sets, never a hidden zero (which the grace
      // period would refuse anyway).
      const current = settings.retired;
      const afterDays = current.mode === "autoBurn" ? current.afterDays : 30;
      return { ...settings, retired: { mode: "autoBurn", afterDays } };
    }
    case "retired.afterDays":
      return {
        ...settings,
        retired: { mode: "autoBurn", afterDays: value as number },
      };
    case "contacts.autoAcceptSignedRotations":
      return {
        ...settings,
        contacts: { ...settings.contacts, autoAcceptSignedRotations: value as boolean },
      };
    case "contacts.warnOnUnverified":
      return { ...settings, contacts: { ...settings.contacts, warnOnUnverified: value as boolean } };
    case "contacts.requireVerificationBeforeSend":
      return {
        ...settings,
        contacts: { ...settings.contacts, requireVerificationBeforeSend: value as boolean },
      };
    case "contacts.classicalFallback":
      return { ...settings, contacts: { ...settings.contacts, classicalFallback: value as boolean } };
    case "compose.encryptSubject":
      return { ...settings, compose: { ...settings.compose, encryptSubject: value as boolean } };
    case "compose.signature":
      return { ...settings, compose: { ...settings.compose, signature: value as boolean } };
    case "compose.encryptByDefault":
      return { ...settings, compose: { ...settings.compose, encryptByDefault: value as boolean } };
    case "compose.blockUnpinned":
      return { ...settings, compose: { ...settings.compose, blockUnpinned: value as boolean } };
    case "rendering.mode":
      return { ...settings, rendering: { ...settings.rendering, mode: value as "plain" | "markdown" } };
    case "rendering.links":
      return { ...settings, rendering: { ...settings.rendering, links: value as "inert" | "confirm" } };
    case "lock.idleTimeoutMs":
      return { ...settings, lock: { ...settings.lock, idleTimeoutMs: value as number } };
    case "search.index":
      return { ...settings, search: { ...settings.search, index: value as "off" | "subjects" | "full" } };
    case "search.autoExpireDays":
      return { ...settings, search: { ...settings.search, autoExpireDays: value as number | null } };
    case "appearance.theme":
      return { ...settings, appearance: { ...settings.appearance, theme: value as "system" | "light" | "dark" } };
    case "appearance.bannerStyle":
      return {
        ...settings,
        appearance: { ...settings.appearance, bannerStyle: value as "full" | "compact" },
      };
    case "appearance.shortcuts":
      return { ...settings, appearance: { ...settings.appearance, shortcuts: value as boolean } };
    case "privacy.logging":
      return { ...settings, privacy: { ...settings.privacy, logging: value as "none" | "local" } };
    default:
      throw new CryptoError(`unknown settings path ${JSON.stringify(path)}`);
  }
}

/** The category's slice, for comparing against the default. */
function sliceOf(settings: GossipSettings, id: SettingsCategoryId): unknown {
  switch (id) {
    case "cryptography":
      return { format: settings.format, openpgp: settings.openpgp, envelope: settings.envelope };
    case "keys":
      return settings.rotation;
    case "retired":
      return settings.retired;
    case "contacts":
      return settings.contacts;
    case "reading":
      return settings.reading;
    case "composing":
      return settings.compose;
    case "rendering":
      return settings.rendering;
    case "lock":
      return settings.lock;
    case "search":
      return settings.search;
    case "appearance":
      return settings.appearance;
    case "privacy":
      return settings.privacy;
  }
}

function differsFromDefault(settings: GossipSettings, id: SettingsCategoryId): boolean {
  return (
    JSON.stringify(sliceOf(settings, id)) !== JSON.stringify(sliceOf(DEFAULT_SETTINGS, id))
  );
}

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

interface PageState {
  settings: GossipSettings;
  query: string;
  status: string | null;
  exportText: string;
  importText: string;
  advancedOpen: Partial<Record<SettingsCategoryId, boolean>>;
  /** A wipe is running: the buttons are disabled until it settles. */
  wipeInFlight: boolean;
}

const ADVANCED_WARNING =
  "These settings weaken Gossip's defaults. Change them only if you know why you need to.";

/**
 * Mount a settings page into `container`.
 *
 * @returns A handle: `render` re-renders with a profile that changed
 *   elsewhere, `dispose` removes the listeners and clears the page.
 */
export function renderSettingsPage(
  options: SettingsPageOptions,
): SettingsPageHandle {
  const { container, onChange, wipeIndex } = options;
  const doc = container.ownerDocument;
  const state: PageState = {
    settings: options.settings,
    query: "",
    status: null,
    exportText: "",
    importText: "",
    advancedOpen: {},
    wipeInFlight: false,
  };

  // --- focus across re-renders -------------------------------------------
  interface FocusMemory {
    key: string;
    start: number | null;
    end: number | null;
  }
  function captureFocus(): FocusMemory | null {
    const active = doc.activeElement as HTMLElement | null;
    if (active === null || !container.contains(active)) return null;
    const key = active.getAttribute("data-gossip-focus");
    if (key === null) return null;
    let start: number | null = null;
    let end: number | null = null;
    try {
      start = (active as HTMLInputElement).selectionStart;
      end = (active as HTMLInputElement).selectionEnd;
    } catch {
      // Inputs without a selection (number, select) simply restore focus.
    }
    return { key, start, end };
  }
  function restoreFocus(memory: FocusMemory | null): void {
    if (memory === null) return;
    const selector = `[data-gossip-focus="${memory.key}"]`;
    const target = container.querySelector<HTMLElement>(selector);
    if (target === null) return;
    target.focus();
    if (memory.start !== null && memory.end !== null) {
      try {
        (target as HTMLInputElement).setSelectionRange(memory.start, memory.end);
      } catch {
        // Not a text-like input; focus alone is enough.
      }
    }
  }

  // --- actions ------------------------------------------------------------
  function applySettings(next: GossipSettings, status: string | null): void {
    state.settings = next;
    state.status = status;
    state.advancedOpen = {};
    onChange(next);
    render();
  }

  function doExport(): void {
    try {
      state.exportText = exportSettings(state.settings);
      state.status = "Settings exported — copy the text below.";
    } catch (error) {
      state.status = refuseMessage(error);
    }
    render();
  }

  function doImport(): void {
    const area = container.querySelector<HTMLTextAreaElement>("[data-gossip-import]");
    const text = area === null ? "" : area.value;
    if (text.trim() === "") {
      state.status = "Paste a settings export into the box first.";
      render();
      return;
    }
    try {
      const parsed = importSettings(text);
      state.settings = parsed;
      state.status = "Settings imported.";
      state.advancedOpen = {};
      onChange(parsed);
    } catch (error) {
      state.status = refuseMessage(error);
    }
    render();
  }

  async function doWipeIndex(): Promise<void> {
    // No handler, or one already running: a second click while the
    // first is in flight must not start a second wipe.
    if (wipeIndex === undefined || state.wipeInFlight) return;
    state.wipeInFlight = true;
    state.status = "Wiping the search index…";
    render();
    try {
      await wipeIndex();
      state.status = "Search index wiped.";
    } catch (error) {
      // The refusal carries its own reason (a locked index, a
      // storage failure) and never pretends the wipe happened.
      const message = error instanceof Error ? error.message : String(error);
      state.status = `Index not wiped: ${message}`;
    } finally {
      state.wipeInFlight = false;
      render();
    }
  }

  function applyControl(path: string, element: HTMLElement): void {
    try {
      const next = withValue(state.settings, path, readValue(path, element));
      // The page never emits a profile that does not validate: a
      // value the validators refuse is shown, not applied.
      const valid = validateSettings(next);
      state.settings = valid;
      state.status = null;
      onChange(valid);
    } catch (error) {
      state.status = refuseMessage(error);
    }
    render();
  }

  function refuseMessage(error: unknown): string {
    const message = error instanceof Error ? error.message : String(error);
    if (error instanceof ParseError) return `Not a Gossip settings export: ${message}`;
    if (error instanceof CryptoError) return `Refused: ${message}`;
    return `Settings could not be read: ${message}`;
  }

  // --- building -----------------------------------------------------------
  function advancedDetails(
    category: SettingsCategoryId,
    entries: readonly BuiltEntry[],
    warning: string,
  ): HTMLElement {
    const open =
      state.advancedOpen[category] ?? differsFromDefault(state.settings, category);
    const details = h(doc, "details", {
      "data-gossip-advanced": category,
      ...(open ? { open: "" } : {}),
    });
    details.append(h(doc, "summary", {}, ["Advanced"]));
    details.append(
      h(doc, "p", { "data-gossip-advanced-warning": "", role: "note" }, [warning]),
    );
    for (const entry of entries) details.append(entry.root);
    details.addEventListener("toggle", () => {
      state.advancedOpen[category] = details.open;
    });
    return details;
  }

  function cryptographyCategory(): BuiltCategory {
    const settings = state.settings;
    const entries: BuiltEntry[] = [];
    const format = selectRow(
      doc,
      "format",
      "Format",
      settings.format,
      [
        ["openpgp", "OpenPGP (default)"],
        ["gossip", "Gossip envelope"],
      ],
      "format default openpgp envelope interoperability",
      settings.format === "openpgp"
        ? "Readable by every OpenPGP client (gpg, Thunderbird)."
        : "Post-quantum envelope — readable by Gossip only.",
    );
    entries.push(format);

    const openpgpRows: BuiltEntry[] = [
      selectRow(
        doc,
        "openpgp.cipher",
        "Cipher",
        settings.openpgp.cipher,
        SYMMETRIC_ALGORITHMS.map(
          (cipher) => [cipher, CIPHER_LABELS[cipher] ?? cipher] as const,
        ),
        "cipher symmetric encryption aes twofish",
      ),
      selectRow(
        doc,
        "openpgp.hash",
        "Hash",
        settings.openpgp.hash,
        HASH_ALGORITHMS.map((hash) => [hash, HASH_LABELS[hash] ?? hash] as const),
        "hash signature digest sha",
      ),
      selectRow(
        doc,
        "openpgp.compression",
        "Compression",
        settings.openpgp.compression,
        WRITABLE_COMPRESSION_ALGORITHMS.map(
          (name) => [name, COMPRESSION_LABELS[name] ?? name] as const,
        ),
        "compression zip zlib none",
      ),
      selectRow(
        doc,
        "openpgp.keyType",
        "Key type",
        settings.openpgp.keyType,
        KEY_ALGORITHMS.map(
          (keyType) => [keyType, keyTypeLabel(keyType)] as const,
        ),
        "key type ed25519 curve rsa nist brainpool interoperability gpg thunderbird",
      ),
      checkRow(
        doc,
        "openpgp.aead",
        "AEAD (SEIPD v2)",
        settings.openpgp.aead,
        "aead seipd integrity modern",
        "Labelled, not hidden: gpg 2.4 cannot read AEAD messages — modern clients only.",
        { "data-gossip-aead-caveat": "" },
      ),
    ];
    if (settings.openpgp.aead) {
      openpgpRows.push(
        selectRow(
          doc,
          "openpgp.aeadAlgorithm",
          "AEAD algorithm",
          settings.openpgp.aeadAlgorithm,
          AEAD_ALGORITHMS.map(
            (name) => [name, AEAD_LABELS[name] ?? name] as const,
          ),
          "aead algorithm ocb gcm eax",
        ),
      );
    }

    const envelopeRows: BuiltEntry[] = [
      selectRow(
        doc,
        "envelope.suite",
        "Suite",
        settings.envelope.suite,
        SUITES.map((suite) => [suite.name, suite.name] as const),
        "suite kem mldsa aead kdf padding bucket hybrid",
        suiteHint(settings.envelope.suite),
        { "data-gossip-suite-hint": "" },
      ),
    ];

    const section = h(doc, "section", {
      "data-gossip-category": "cryptography",
    }, [h(doc, "h2", {}, ["Cryptography"])]);
    section.append(format.root);
    const openpgpGroup = h(
      doc,
      "div",
      { "data-gossip-group": "openpgp", hidden: settings.format !== "openpgp" },
      openpgpRows.map((row) => row.root),
    );
    const envelopeGroup = h(
      doc,
      "div",
      { "data-gossip-group": "envelope", hidden: settings.format !== "gossip" },
      envelopeRows.map((row) => row.root),
    );
    section.append(openpgpGroup, envelopeGroup);
    return {
      section,
      entries: [...entries, ...openpgpRows, ...envelopeRows],
    };
  }

  function keysCategory(): BuiltCategory {
    const { rotation } = state.settings;
    const entries = [
      selectRow(
        doc,
        "rotation.interval",
        "Rotation interval",
        String(rotation.interval),
        [
          ["30", "30 days"],
          ["90", "90 days (default)"],
          ["180", "180 days"],
          ["manual", "Manual — never due on its own"],
        ],
        "rotation interval schedule days manual due",
      ),
      checkRow(
        doc,
        "rotation.expiryReminder",
        "Remind me 7 days before a key is due",
        rotation.expiryReminder,
        "expiry reminder due warning",
      ),
      checkRow(
        doc,
        "rotation.rotateOnKeyChange",
        "Rotate when my own key material changes",
        rotation.rotateOnKeyChange,
        "key change event restore backup clone diverged",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "keys" }, [
      h(doc, "h2", {}, ["Keys and rotation"]),
      ...entries.map((entry) => entry.root),
    ]);
    return { section, entries };
  }

  function retiredCategory(): BuiltCategory {
    const { retired, search } = state.settings;
    const entries: BuiltEntry[] = [];
    const status =
      retired.mode === "keep"
        ? "Retired keys: kept (default)"
        : `Retired keys: auto-burn after ${retired.afterDays} days`;
    const section = h(doc, "section", { "data-gossip-category": "retired" }, [
      h(doc, "h2", {}, ["Retired keys"]),
      h(doc, "p", { "data-gossip-retired-status": "", role: "status" }, [status]),
    ]);

    const mode = selectRow(
      doc,
      "retired.mode",
      "After a key is retired",
      retired.mode,
      [
        ["keep", "Kept (default) — in-flight mail keeps decrypting"],
        ["autoBurn", "Auto-burn after N days (explicit opt-in)"],
      ],
      "retired keys keep burn destroy grace in-flight opt-in",
    );
    entries.push(mode);
    section.append(mode.root);

    const timerRows: BuiltEntry[] = [];
    if (retired.mode === "autoBurn") {
      const timer = numberRow(
        doc,
        "retired.afterDays",
        "Auto-burn after (days, 14–3650)",
        retired.afterDays,
        14,
        3650,
        "burn days timer grace period destroy",
        "The grace period keeps in-flight mail decryptable: 14 days minimum.",
      );
      timerRows.push(timer);
    }
    const timerGroup = h(
      doc,
      "div",
      { "data-gossip-group": "auto-burn", hidden: retired.mode !== "autoBurn" },
      timerRows.map((row) => row.root),
    );
    section.append(timerGroup);

    // Issue #11 / #8: burning keys does not reach into the index.
    if (retired.mode === "autoBurn" && search.index === "full") {
      section.append(
        h(
          doc,
          "p",
          { "data-gossip-burn-index-warning": "", role: "note", class: "gossip-warning" },
          [
            "Full-body index on and auto-burn armed: burning retired keys does not " +
              "make already-indexed mail unreadable — the index holds its own " +
              "encrypted copy of what it indexed. Wipe the index when you burn.",
          ],
        ),
      );
    }
    // Issue #9 deliverables 3 and 5: offer the wipe next to the
    // burn controls. Armed auto-burn is when the conflict exists —
    // the index can outlive the keys — and the Search category
    // carries the same control whenever it is wired, because entries
    // written earlier need wiping even at `off`.
    if (retired.mode === "autoBurn") {
      const wipe = wipeIndexGroup();
      if (wipe !== null) section.append(wipe);
    }
    return { section, entries: [...entries, ...timerRows] };
  }

  function contactsCategory(): BuiltCategory {
    const { contacts } = state.settings;
    const plain = [
      checkRow(
        doc,
        "contacts.autoAcceptSignedRotations",
        "Accept rotations signed by my pinned key without asking",
        contacts.autoAcceptSignedRotations,
        "rotation auto accept signed pinned identity",
      ),
      checkRow(
        doc,
        "contacts.warnOnUnverified",
        "Warn on messages from unverified contacts",
        contacts.warnOnUnverified,
        "warn unverified contact badge",
      ),
      checkRow(
        doc,
        "contacts.requireVerificationBeforeSend",
        "Require fingerprint verification before sending off-mail",
        contacts.requireVerificationBeforeSend,
        "verify fingerprint send gate off-mail",
      ),
    ];
    const weak: BuiltEntry[] = [
      checkRow(
        doc,
        "contacts.classicalFallback",
        "Allow classical fallback for contacts without a Gossip bundle",
        contacts.classicalFallback,
        "classical fallback bundle downgrade classical only",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "contacts" }, [
      h(doc, "h2", {}, ["Contacts and trust"]),
      ...plain.map((entry) => entry.root),
      noteParagraph(
        doc,
        "Offer post-quantum per contact: default on — each contact's own " +
          "toggle decides (contacts with only a PGP key stay classical only).",
      ),
      advancedDetails("contacts", weak, ADVANCED_WARNING),
    ]);
    return { section, entries: [...plain, ...weak] };
  }

  function readingCategory(): BuiltCategory {
    const entries = [
      selectRow(
        doc,
        "reading",
        "Reading",
        state.settings.reading,
        [
          ["banner", "Banner per message (default)"],
          ["auto-verified", "Auto-decrypt verified contacts"],
          ["never", "Never auto-decrypt"],
        ],
        "reading mode banner auto decrypt verified contacts never",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "reading" }, [
      h(doc, "h2", {}, ["Reading"]),
      ...entries.map((entry) => entry.root),
    ]);
    return { section, entries };
  }

  function composingCategory(): BuiltCategory {
    const { compose } = state.settings;
    const weak: BuiltEntry[] = [
      checkRow(
        doc,
        "compose.encryptSubject",
        "Encrypt the subject line",
        compose.encryptSubject,
        "subject encrypt fold into the message",
      ),
      checkRow(
        doc,
        "compose.signature",
        "Sign outgoing messages",
        compose.signature,
        "signature sign identity",
      ),
      checkRow(
        doc,
        "compose.encryptByDefault",
        "Offer encryption to pinned recipients by default",
        compose.encryptByDefault,
        "encrypt by default pinned offer",
      ),
      checkRow(
        doc,
        "compose.blockUnpinned",
        "Block sending to any unpinned recipient",
        compose.blockUnpinned,
        "unpinned block pin fail closed send",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "composing" }, [
      h(doc, "h2", {}, ["Composing"]),
      advancedDetails("composing", weak, ADVANCED_WARNING),
    ]);
    return { section, entries: weak };
  }

  function renderingCategory(): BuiltCategory {
    const { rendering } = state.settings;
    const entries = [
      selectRow(
        doc,
        "rendering.mode",
        "Render decrypted messages as",
        rendering.mode,
        [
          ["plain", "Plain text (default)"],
          ["markdown", "Markdown subset"],
        ],
        "render mode plain markdown text subset",
      ),
      selectRow(
        doc,
        "rendering.links",
        "Links in decrypted messages",
        rendering.links,
        [
          ["inert", "Inert — clicks do nothing (default)"],
          ["confirm", "Confirm before following"],
        ],
        "links click follow confirm inert href",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "rendering" }, [
      h(doc, "h2", {}, ["Rendering"]),
      ...entries.map((entry) => entry.root),
      fixedStatement(doc, "Remote content: never loaded (fixed)."),
    ]);
    return { section, entries };
  }

  function lockCategory(): BuiltCategory {
    const minutes = Math.round(state.settings.lock.idleTimeoutMs / 60_000);
    const entries = [
      numberRow(
        doc,
        "lock.idleTimeoutMs",
        "Idle timeout (minutes)",
        minutes,
        0,
        1440,
        "lock idle timeout minutes storage vault",
        "The vault re-derives from your passphrase after this long idle (0–1440).",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "lock" }, [
      h(doc, "h2", {}, ["Lock and storage"]),
      ...entries.map((entry) => entry.root),
      fixedStatement(doc, "Lock on browser close: always (fixed)."),
    ]);
    return { section, entries };
  }

  function searchCategory(): BuiltCategory {
    const { search } = state.settings;
    const entries = [
      selectRow(
        doc,
        "search.index",
        "Search index",
        search.index,
        [
          ["off", "Off (default)"],
          ["subjects", "Subjects only"],
          ["full", "Full body"],
        ],
        "search index off subjects body full encrypted",
      ),
      selectRow(
        doc,
        "search.autoExpireDays",
        "Indexed entries expire after",
        search.autoExpireDays === null ? "" : String(search.autoExpireDays),
        [
          ["", "Never"],
          ["7", "7 days"],
          ["30", "30 days (default)"],
          ["90", "90 days"],
          ["365", "365 days"],
        ],
        "expire expiry days auto never wipe",
        "Auto-expiry removes indexed entries; it never touches the mail itself.",
      ),
    ];
    const wipe = wipeIndexGroup();
    const section = h(doc, "section", { "data-gossip-category": "search" }, [
      h(doc, "h2", {}, ["Search index"]),
      ...entries.map((entry) => entry.root),
      ...(wipe === null ? [] : [wipe]),
    ]);
    return { section, entries };
  }

  function appearanceCategory(): BuiltCategory {
    const { appearance } = state.settings;
    const entries = [
      selectRow(
        doc,
        "appearance.theme",
        "Theme",
        appearance.theme,
        [
          ["system", "System (default)"],
          ["light", "Light"],
          ["dark", "Dark"],
        ],
        "theme dark light system appearance",
      ),
      selectRow(
        doc,
        "appearance.bannerStyle",
        "Banner style",
        appearance.bannerStyle,
        [
          ["full", "Full — badge, explanation, actions (default)"],
          ["compact", "Compact — badge and actions"],
        ],
        "banner style full compact reading",
      ),
      checkRow(
        doc,
        "appearance.shortcuts",
        "Keyboard shortcuts",
        appearance.shortcuts,
        "shortcuts keyboard keys",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "appearance" }, [
      h(doc, "h2", {}, ["Appearance"]),
      ...entries.map((entry) => entry.root),
      fixedStatement(doc, "Language: English — the only bundled locale (fixed)."),
    ]);
    return { section, entries };
  }

  function privacyCategory(): BuiltCategory {
    const weak: BuiltEntry[] = [
      selectRow(
        doc,
        "privacy.logging",
        "Logging",
        state.settings.privacy.logging,
        [
          ["none", "Zero logging (default)"],
          ["local", "Local debug logs"],
        ],
        "logging debug zero local logs privacy",
        "Debug logs stay on this machine and never contain plaintext.",
      ),
    ];
    const section = h(doc, "section", { "data-gossip-category": "privacy" }, [
      h(doc, "h2", {}, ["Privacy"]),
      advancedDetails("privacy", weak, ADVANCED_WARNING),
    ]);
    return { section, entries: weak };
  }

  function buildCategory(category: (typeof SETTINGS_CATEGORIES)[number]): BuiltCategory {
    switch (category.id) {
      case "cryptography":
        return cryptographyCategory();
      case "keys":
        return keysCategory();
      case "retired":
        return retiredCategory();
      case "contacts":
        return contactsCategory();
      case "reading":
        return readingCategory();
      case "composing":
        return composingCategory();
      case "rendering":
        return renderingCategory();
      case "lock":
        return lockCategory();
      case "search":
        return searchCategory();
      case "appearance":
        return appearanceCategory();
      case "privacy":
        return privacyCategory();
    }
  }

  /**
   * The manual-wipe control (§5, §8): shown only where a handler is
   * injected, disabled while one runs, with the outcome reported in
   * the status line like every other action on this page.
   */
  function wipeIndexGroup(): HTMLElement | null {
    if (wipeIndex === undefined) return null;
    return h(
      doc,
      "div",
      { "data-gossip-wipe-index": "" },
      [
        h(
          doc,
          "button",
          {
            type: "button",
            "data-gossip-action": "wipe-index",
            disabled: state.wipeInFlight,
          },
          ["Wipe search index"],
        ),
        h(
          doc,
          "p",
          { "data-gossip-wipe-index-note": "", role: "note" },
          ["Deletes every indexed entry. The mail itself is untouched."],
        ),
      ],
    );
  }

  function presetButton(preset: "balanced" | "paranoid" | "custom"): HTMLElement {
    const current = presetOf(state.settings);
    return h(doc, "button", {
      type: "button",
      "data-gossip-preset": preset,
      "aria-pressed": String(current === preset),
      // Custom is a classification, not something you apply: it is
      // shown, never clickable.
      disabled: preset === "custom",
    }, [preset === "balanced" ? "Balanced" : preset === "paranoid" ? "Paranoid" : "Custom"]);
  }

  function header(): HTMLElement {
    const search = h(doc, "input", {
      type: "search",
      value: state.query,
      placeholder: "Search settings",
      "aria-label": "Search settings",
      "data-gossip-search": "",
      "data-gossip-focus": "search",
    });
    const importArea = h(doc, "textarea", {
      "data-gossip-import": "",
      "data-gossip-focus": "import",
      placeholder: "Paste a settings export to import",
      "aria-label": "Import settings",
      rows: 6,
    });
    importArea.value = state.importText;
    return h(doc, "header", {}, [
      h(doc, "h1", {}, ["Gossip settings"]),
      h(doc, "div", { role: "group", "aria-label": "Preset" }, [
        presetButton("balanced"),
        presetButton("paranoid"),
        presetButton("custom"),
      ]),
      search,
      h(doc, "button", { type: "button", "data-gossip-action": "export" }, ["Export"]),
      h(doc, "button", { type: "button", "data-gossip-action": "import" }, ["Import"]),
      h(doc, "textarea", {
        "data-gossip-export": "",
        readonly: "",
        "aria-label": "Settings export",
        rows: 6,
      }),
      importArea,
      h(doc, "p", { "data-gossip-status": "", role: "status" }, [state.status ?? ""]),
    ]);
  }

  function render(): void {
    const memory = captureFocus();
    const built = SETTINGS_CATEGORIES.map((category) => ({
      category,
      ...buildCategory(category),
    }));

    // Search: match against label + hint + keywords + category name.
    const query = state.query.trim().toLowerCase();
    for (const { category, section, entries } of built) {
      const categoryText = `${category.label} ${category.keywords}`.toLowerCase();
      let visible = 0;
      for (const entry of entries) {
        const matches =
          query === "" || entry.text.includes(query) || categoryText.includes(query);
        if (matches) {
          entry.root.removeAttribute("hidden");
          visible += 1;
        } else {
          entry.root.setAttribute("hidden", "");
        }
      }
      if (visible === 0) section.setAttribute("hidden", "");
      else section.removeAttribute("hidden");
    }

    const page = h(doc, "div", { "data-gossip-page": "" }, [header()]);
    for (const { section } of built) page.append(section);

    const exportArea = page.querySelector<HTMLTextAreaElement>("[data-gossip-export]");
    if (exportArea !== null) exportArea.value = state.exportText;

    container.replaceChildren(page);
    restoreFocus(memory);
  }

  // --- wiring -------------------------------------------------------------
  const onInput = (event: Event): void => {
    const target = event.target as HTMLElement | null;
    if (target === null) return;
    if (target.getAttribute("data-gossip-search") !== null) {
      state.query = (target as HTMLInputElement).value;
      render();
      return;
    }
    if (target.getAttribute("data-gossip-import") !== null) {
      // Remembered, not rendered from — so a later re-render does
      // not eat what the user typed.
      state.importText = (target as HTMLTextAreaElement).value;
    }
  };
  const onChangeEvent = (event: Event): void => {
    const target = event.target as HTMLElement | null;
    if (target === null) return;
    const path = target.getAttribute("data-gossip-setting");
    if (path !== null) applyControl(path, target);
  };
  const onClick = (event: Event): void => {
    const target = event.target as HTMLElement | null;
    if (target === null || typeof target.closest !== "function") return;
    const preset = target.closest("[data-gossip-preset]");
    if (preset !== null) {
      const name = preset.getAttribute("data-gossip-preset");
      if (name === "balanced") applySettings(DEFAULT_SETTINGS, null);
      else if (name === "paranoid") applySettings(PARANOID_SETTINGS, null);
      return;
    }
    const action = target.closest("[data-gossip-action]");
    if (action === null) return;
    const name = action.getAttribute("data-gossip-action");
    if (name === "export") doExport();
    else if (name === "import") doImport();
    else if (name === "wipe-index") void doWipeIndex();
  };

  container.addEventListener("input", onInput);
  container.addEventListener("change", onChangeEvent);
  container.addEventListener("click", onClick);
  render();

  return {
    render(next: GossipSettings): void {
      state.settings = next;
      render();
    },
    dispose(): void {
      container.removeEventListener("input", onInput);
      container.removeEventListener("change", onChangeEvent);
      container.removeEventListener("click", onClick);
      container.replaceChildren();
    },
  };
}

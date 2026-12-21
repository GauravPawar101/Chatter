/**
 * The settings profile wired to real behavior (SPEC.md §5, §7.6;
 * issue #8 deliverable 1).
 *
 * Three legs, each asserted at its own boundary:
 *
 * - **Storage**: the profile round-trips as the §5 export document
 *   — one format everywhere — and the refusal contract holds in both
 *   directions: a profile that does not validate is never written,
 *   a record present but unreadable is never read as something else.
 * - **Reading**: `loadReadingMode` consults the profile first, so
 *   the Reading choice made on the settings page is the mode the
 *   reader actually gets; the legacy single-key path keeps working
 *   for profiles written before the page existed.
 * - **Compose**: `overlaySettingsOf` is the typed bridge to the
 *   overlay's live checkboxes and gates — pinned here against the
 *   core defaults so the page's values and the overlay's inputs
 *   cannot drift apart.
 *
 * The last tests walk the whole chain the deliverable is about:
 * a click on the page → the emitted profile → storage → the reader's
 * mode or the overlay's inputs, with nothing hand-fed in between.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_COMPOSE_SETTINGS,
  DEFAULT_CONTACT_SETTINGS,
  DEFAULT_READING_MODE,
} from "@gossip/core";

import {
  cachedThreadStore,
  loadReadingMode,
  loadSettings,
  overlaySettingsOf,
  saveSettings,
  SETTINGS_PROFILE_KEY,
  READING_MODE_KEY,
  type SettingsPort,
} from "../src/gmail/settings";
import {
  DEFAULT_SETTINGS,
  PARANOID_SETTINGS,
  exportSettings,
  type GossipSettings,
} from "../src/settings/model";
import { renderSettingsPage, type SettingsPageHandle } from "../src/settings/page";

/** A fake port: an in-memory record behind the same shape. */
function fakePort(initial: Record<string, unknown> = {}): {
  port: SettingsPort;
  read(key: string): unknown;
  keys(): readonly string[];
} {
  const store = new Map<string, unknown>(Object.entries(initial));
  return {
    port: {
      get: async (key) => store.get(key),
      set: async (key, value) => {
        store.set(key, value);
      },
    },
    read: (key) => store.get(key),
    keys: () => [...store.keys()],
  };
}

describe("the profile round-trips through storage as the export document (§5)", () => {
  it("saves and loads the default profile exactly", async () => {
    const storage = fakePort();
    await saveSettings(storage.port, DEFAULT_SETTINGS);
    expect(await loadSettings(storage.port)).toEqual(DEFAULT_SETTINGS);
  });

  it("saves and loads Paranoid exactly", async () => {
    const storage = fakePort();
    await saveSettings(storage.port, PARANOID_SETTINGS);
    expect(await loadSettings(storage.port)).toEqual(PARANOID_SETTINGS);
  });

  it("stores the §5 export document itself — one format everywhere", async () => {
    const storage = fakePort();
    await saveSettings(storage.port, PARANOID_SETTINGS);
    expect(storage.read(SETTINGS_PROFILE_KEY)).toBe(
      exportSettings(PARANOID_SETTINGS),
    );
    const document = JSON.parse(String(storage.read(SETTINGS_PROFILE_KEY))) as {
      v: number;
    };
    expect(document.v).toBe(1);
  });

  it("an absent profile is the default profile, not a partial one", async () => {
    const storage = fakePort();
    expect(await loadSettings(storage.port)).toEqual(DEFAULT_SETTINGS);
    expect(storage.keys()).toHaveLength(0); // reading wrote nothing
  });

  it("refuses a record that is not the export document's text", async () => {
    const storage = fakePort({ [SETTINGS_PROFILE_KEY]: { v: 1 } });
    await expect(loadSettings(storage.port)).rejects.toThrow(
      /export document text/,
    );
  });

  it("refuses a document this build cannot parse (ParseError)", async () => {
    const storage = fakePort({ [SETTINGS_PROFILE_KEY]: "{not json" });
    await expect(loadSettings(storage.port)).rejects.toThrow(
      expect.objectContaining({ name: "ParseError" }),
    );
  });

  it("refuses values it must not act on as configuration (CryptoError)", async () => {
    const storage = fakePort({
      [SETTINGS_PROFILE_KEY]: JSON.stringify({
        v: 1,
        settings: { ...DEFAULT_SETTINGS, reading: "always" },
      }),
    });
    await expect(loadSettings(storage.port)).rejects.toThrow(
      expect.objectContaining({ name: "CryptoError" }),
    );
  });

  it("never writes a profile it would refuse to read", async () => {
    const storage = fakePort();
    const invalid = {
      ...DEFAULT_SETTINGS,
      reading: "always",
    } as unknown as GossipSettings;
    await expect(saveSettings(storage.port, invalid)).rejects.toThrow();
    expect(storage.keys()).toHaveLength(0);
    // And a later read still says default — no half-written record.
    expect(await loadSettings(storage.port)).toEqual(DEFAULT_SETTINGS);
  });
});

describe("the page's Reading choice reaches the reader (§5)", () => {
  it("the profile wins over the legacy single key", async () => {
    const storage = fakePort({
      [SETTINGS_PROFILE_KEY]: exportSettings({
        ...DEFAULT_SETTINGS,
        reading: "never",
      }),
      [READING_MODE_KEY]: "banner",
    });
    expect(await loadReadingMode(storage.port)).toBe("never");
  });

  it("the legacy single key still serves profiles without a profile", async () => {
    const storage = fakePort({ [READING_MODE_KEY]: "auto-verified" });
    expect(await loadReadingMode(storage.port)).toBe("auto-verified");
  });

  it("neither stored means the §5 default", async () => {
    const storage = fakePort();
    expect(await loadReadingMode(storage.port)).toBe(DEFAULT_READING_MODE);
  });

  it("a present-but-unreadable profile is refused, not replaced by the legacy key", async () => {
    const storage = fakePort({
      [SETTINGS_PROFILE_KEY]: "{not json",
      [READING_MODE_KEY]: "never", // the tempting fallback
    });
    await expect(loadReadingMode(storage.port)).rejects.toThrow(
      expect.objectContaining({ name: "ParseError" }),
    );
  });
});

describe("overlaySettingsOf is the typed bridge to the compose overlay (§7.6)", () => {
  it("maps the default profile onto the core defaults", () => {
    const overlay = overlaySettingsOf(DEFAULT_SETTINGS);
    expect(overlay.settings).toEqual(DEFAULT_COMPOSE_SETTINGS);
    expect(overlay.contactSettings).toEqual(DEFAULT_CONTACT_SETTINGS);
  });

  it("maps a changed compose slice through untouched", () => {
    const profile: GossipSettings = {
      ...DEFAULT_SETTINGS,
      compose: {
        encryptSubject: false,
        signature: true,
        encryptByDefault: false,
        blockUnpinned: false,
      },
    };
    const overlay = overlaySettingsOf(profile);
    expect(overlay.settings).toEqual(profile.compose);
    expect(overlay.settings.blockUnpinned).toBe(false);
  });

  it("Paranoid's contact gates reach the overlay as the overlay reads them", () => {
    const overlay = overlaySettingsOf(PARANOID_SETTINGS);
    expect(overlay.contactSettings).toEqual(PARANOID_SETTINGS.contacts);
    // Paranoid tightens verification — the gate the overlay checks
    // per recipient is the tightened one.
    expect(overlay.contactSettings.requireVerificationBeforeSend).toBe(true);
  });
});

describe("the whole chain: page → profile → storage → consumers (deliverable 1)", () => {
  interface Page {
    readonly changes: readonly GossipSettings[];
    dispose(): void;
    setSelect(selector: string, value: string): void;
    setCheck(selector: string, checked: boolean): void;
  }

  function mount(profile: GossipSettings): Page {
    const dom = new JSDOM(
      "<!doctype html><html><body><div id='page'></div></body></html>",
    );
    const container = dom.window.document.getElementById("page");
    if (container === null) throw new Error("harness: no #page element");
    const changes: GossipSettings[] = [];
    const handle: SettingsPageHandle = renderSettingsPage({
      container,
      settings: profile,
      onChange: (next) => changes.push(next),
    });
    const fire = (element: Element, type: string): void => {
      element.dispatchEvent(new dom.window.Event(type, { bubbles: true }));
    };
    return {
      changes,
      dispose: () => handle.dispose(),
      setSelect: (selector, value) => {
        const select = container.querySelector<HTMLSelectElement>(selector);
        if (select === null) throw new Error(`no select for ${selector}`);
        select.value = value;
        fire(select, "change");
      },
      setCheck: (selector, checked) => {
        const input = container.querySelector<HTMLInputElement>(selector);
        if (input === null) throw new Error(`no checkbox for ${selector}`);
        input.checked = checked;
        fire(input, "change");
      },
    };
  }

  it("choosing Never on the page makes the reader read Never", async () => {
    const page = mount(DEFAULT_SETTINGS);
    page.setSelect('[data-gossip-setting="reading"]', "never");
    expect(page.changes).toHaveLength(1);
    page.dispose();

    const storage = fakePort();
    await saveSettings(storage.port, page.changes[0]!);
    expect(await loadReadingMode(storage.port)).toBe("never");
  });

  it("turning a compose gate off on the page reaches the overlay's input", async () => {
    const page = mount(DEFAULT_SETTINGS);
    page.setCheck('[data-gossip-setting="compose.blockUnpinned"]', false);
    expect(page.changes[0]?.compose.blockUnpinned).toBe(false);
    page.dispose();

    const storage = fakePort();
    await saveSettings(storage.port, page.changes[0]!);
    const loaded = await loadSettings(storage.port);
    const overlay = overlaySettingsOf(loaded);
    expect(overlay.settings.blockUnpinned).toBe(false);
    // Everything else still maps to the core defaults — one gate
    // moved, nothing else silently moved with it.
    expect(overlay.settings.encryptSubject).toBe(
      DEFAULT_COMPOSE_SETTINGS.encryptSubject,
    );
    expect(overlay.settings.signature).toBe(DEFAULT_COMPOSE_SETTINGS.signature);
    expect(overlay.settings.encryptByDefault).toBe(
      DEFAULT_COMPOSE_SETTINGS.encryptByDefault,
    );
    expect(overlay.contactSettings).toEqual(DEFAULT_CONTACT_SETTINGS);
  });

  it("the saved profile answers both consumers with the same record", async () => {
    const page = mount(DEFAULT_SETTINGS);
    page.setSelect('[data-gossip-setting="reading"]', "never");
    const profile = page.changes[page.changes.length - 1]!;
    page.dispose();

    const storage = fakePort();
    await saveSettings(storage.port, profile);
    // One stored record, two consumers: the reader's mode and the
    // overlay's inputs come from the same load.
    const loaded = await loadSettings(storage.port);
    expect(await loadReadingMode(storage.port)).toBe(loaded.reading);
    expect(overlaySettingsOf(loaded).settings).toEqual(
      overlaySettingsOf(profile).settings,
    );
  });
});

describe("cachedThreadStore still works beside the profile", () => {
  it("thread choices and the profile share one port without collision", async () => {
    const storage = fakePort();
    await saveSettings(storage.port, DEFAULT_SETTINGS);
    const store = cachedThreadStore(storage.port);
    store.set("thread-1", "decrypt");
    await store.persist();
    expect(await loadSettings(storage.port)).toEqual(DEFAULT_SETTINGS);
    expect(storage.read("gossip.thread.thread-1")).toBe("decrypt");
  });
});

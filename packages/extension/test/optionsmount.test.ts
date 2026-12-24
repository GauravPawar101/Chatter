/**
 * The options page's wiring (SPEC.md §5; issue #10).
 *
 * The page renders a profile it is handed; this file is where the
 * browser half comes from, and the behaviors under test are the
 * honest-failure ones:
 *
 * - **A present-but-unreadable profile renders the refusal**, not a
 *   default-looking page — §5 says storage keeps the document this
 *   build reads, and a page that *looked* fine would be the lie.
 * - **A refused save re-syncs to what storage actually holds**, so
 *   no control ever displays a value the record does not have.
 * - **A wipe travels to the background and its refusal comes back
 *   verbatim** — "Index not wiped: …" must read as a refusal, which
 *   is exactly what a locked index (until the vault lands, c2)
 *   produces.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import { UI_PORT } from "../src/background/protocol";
import { chromeSettingsPort } from "../src/gmail/content";
import {
  SETTINGS_PROFILE_KEY,
  loadSettings,
  saveSettings,
} from "../src/gmail/settings";
import { mountOptionsPage } from "../src/settings/mount";
import { DEFAULT_SETTINGS } from "../src/settings/model";

import { fakePortHarness, fakeStorage, flush, type FakeStorage } from "./fakebrowser";

interface Page {
  readonly container: HTMLElement;
  readonly storage: FakeStorage;
  readonly reports: unknown[];
  readonly harness: ReturnType<typeof fakePortHarness>;
  q(selector: string): HTMLElement;
  fire(element: Element, type: string): void;
}

async function mount(
  storage: FakeStorage = fakeStorage(),
): Promise<Page> {
  const dom = new JSDOM(
    "<!doctype html><html><body><div id='gossip-settings'></div></body></html>",
  );
  const container = dom.window.document.querySelector<HTMLElement>("#gossip-settings");
  if (container === null) {
    throw new Error("harness: no #gossip-settings element");
  }
  const harness = fakePortHarness();
  const reports: unknown[] = [];
  await mountOptionsPage({
    container,
    storage,
    connect: harness.factory,
    report: (error) => {
      reports.push(error);
    },
  });
  return {
    container,
    storage,
    reports,
    harness,
    q: (selector) => {
      const found = container.querySelector<HTMLElement>(selector);
      if (found === null) {
        throw new Error(`no element for ${selector}`);
      }
      return found;
    },
    fire: (element, type) => {
      element.dispatchEvent(new dom.window.Event(type, { bubbles: true }));
    },
  };
}

/** Let the page's fire-and-forget writes settle. */
function settle(): Promise<void> {
  return flush();
}

describe("mountOptionsPage — the stored profile", () => {
  it("renders the stored profile and persists a change through", async () => {
    const page = await mount();

    const select = page.container.querySelector<HTMLSelectElement>(
      '[data-gossip-setting="reading"]',
    );
    if (select === null) {
      throw new Error("page lost its reading control");
    }
    expect(select.value).toBe("banner"); // §5 default on fresh storage

    select.value = "never";
    page.fire(select, "change");
    await settle();

    // The write round-trips through the export document — the same
    // format the page exports and the loader reads back.
    const stored = page.storage.store.get(SETTINGS_PROFILE_KEY);
    expect(typeof stored).toBe("string");
    const reloaded = await loadSettings(chromeSettingsPort(page.storage));
    expect(reloaded.reading).toBe("never");
    expect(page.reports).toEqual([]);
  });

  it("renders the stored profile instead of the defaults when one exists", async () => {
    const storage = fakeStorage();
    await saveSettings(chromeSettingsPort(storage), {
      ...DEFAULT_SETTINGS,
      reading: "never",
    });

    const page = await mount(storage);
    const select = page.container.querySelector<HTMLSelectElement>(
      '[data-gossip-setting="reading"]',
    );
    expect(select?.value).toBe("never");
  });

  it("shows the refusal instead of a page when the profile is unreadable", async () => {
    const page = await mount(fakeStorage({ [SETTINGS_PROFILE_KEY]: 42 }));

    const notice = page.container.querySelector<HTMLElement>(
      "[data-gossip-settings-error]",
    );
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain("could not be read");
    // Fail closed: no controls rendered from a document this build
    // refuses to trust — a default-looking page would read as "the
    // user chose these values".
    expect(page.container.querySelector("[data-gossip-setting]")).toBeNull();
  });

  it("re-renders what storage holds when a save is refused", async () => {
    const storage = fakeStorage();
    const failing: FakeStorage = {
      ...storage,
      async set(): Promise<void> {
        throw new Error("storage quota exceeded");
      },
    };
    const page = await mount(failing);

    const select = page.container.querySelector<HTMLSelectElement>(
      '[data-gossip-setting="reading"]',
    );
    if (select === null) {
      throw new Error("page lost its reading control");
    }
    select.value = "never";
    page.fire(select, "change");
    await settle();

    // The refusal was reported, and the control went back to the
    // value storage actually holds — it never displays a profile the
    // record does not have.
    expect(page.reports).toHaveLength(1);
    expect(String(page.reports[0])).toContain("quota exceeded");
    const again = page.container.querySelector<HTMLSelectElement>(
      '[data-gossip-setting="reading"]',
    );
    expect(again?.value).toBe("banner");
  });
});

describe("mountOptionsPage — the manual index wipe (§5, §8)", () => {
  it("sends the wipe over the UI port and shows the outcome", async () => {
    const page = await mount();

    page.q('[data-gossip-action="wipe-index"]').click();
    await settle();

    // The background owns the service (§8): the page asks, the port
    // carries it, and the answer comes back to the status line.
    const port = page.harness.latest(UI_PORT);
    expect(port.sent).toEqual([{ id: 1, kind: "wipe" }]);

    port.emit({ id: 1, ok: true });
    await settle();
    expect(page.q("[data-gossip-status]").textContent).toBe(
      "Search index wiped.",
    );
    expect(page.reports).toEqual([]);
  });

  it("renders a refusal verbatim — a locked index reads as locked", async () => {
    const page = await mount();

    page.q('[data-gossip-action="wipe-index"]').click();
    await settle();
    page.harness.latest(UI_PORT).emit({
      id: 1,
      ok: false,
      error: "gossip: search index is locked",
    });
    await settle();

    expect(page.q("[data-gossip-status]").textContent).toBe(
      "Index not wiped: gossip: search index is locked",
    );
    // An answered refusal is data for the page, not a failure of
    // the wiring — nothing goes to the sink.
    expect(page.reports).toEqual([]);
  });

  it("fails visibly when the port cannot be opened at all", async () => {
    const dom = new JSDOM(
      "<!doctype html><html><body><div id='gossip-settings'></div></body></html>",
    );
    const container = dom.window.document.querySelector<HTMLElement>("#gossip-settings");
    if (container === null) {
      throw new Error("harness: no #gossip-settings element");
    }
    const reports: unknown[] = [];
    await mountOptionsPage({
      container,
      storage: fakeStorage(),
      connect: () => {
        throw new Error("gossip: runtime is not available");
      },
      report: (error) => {
        reports.push(error);
      },
    });

    container
      .querySelector<HTMLButtonElement>('[data-gossip-action="wipe-index"]')
      ?.click();
    await settle();

    const status = container.querySelector<HTMLElement>("[data-gossip-status]");
    expect(status?.textContent).toContain("Index not wiped:");
    expect(status?.textContent).toContain("runtime is not available");
    // The page shows the failure; the sink stays for failures with
    // nowhere on screen to go.
    expect(reports).toEqual([]);
  });
});

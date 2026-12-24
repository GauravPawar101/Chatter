/**
 * The options page's wiring (SPEC.md §5; issue #10).
 *
 * The page itself owns no storage and no ports — it renders a
 * profile it is handed and calls back. This module supplies both
 * halves from the browser:
 *
 * - **Load**: read the §5 profile once; a profile that is present
 *   but unreadable does not produce a half-rendered page — the
 *   refusal itself is what the page shows (§5: the document storage
 *   keeps is the document this build reads, or nothing renders).
 * - **Save**: write through on every accepted change. A refused
 *   write is reported and the page re-syncs to what storage actually
 *   holds, so the UI never displays a profile the record does not
 *   have.
 * - **Wipe**: §5's manual index wipe goes over the UI port to the
 *   background (the service lives there, §8). A locked index comes
 *   back as `ok: false` and is thrown at the page, which renders it
 *   verbatim — "Index not wiped: …" must read as a refusal.
 */

import { createUiClient, type PortFactory, type Report } from "../background/ports.js";
import { chromeSettingsPort, type StorageLocal } from "../gmail/content.js";
import { loadSettings, saveSettings } from "../gmail/settings.js";

import type { GossipSettings } from "./model.js";
import { renderSettingsPage, type SettingsPageHandle } from "./page.js";

/** What the options page's wiring is built from. */
export interface OptionsPageDeps {
  /** Where the page renders. */
  readonly container: HTMLElement;
  /** `chrome.storage.local` (structurally typed, as everywhere here). */
  readonly storage: StorageLocal;
  /** Opens the UI port (production: `browser.runtime.connect`). */
  readonly connect: PortFactory;
  /** Failures that must not vanish: refused writes, unreadable reloads. */
  readonly report: Report;
}

/**
 * Mount the settings page.
 *
 * @param deps - storage, port factory, and the failure sink.
 * @returns the page handle; `render` on an error-state handle
 *   replaces the refusal with a real page once a readable profile
 *   arrives.
 */
export async function mountOptionsPage(deps: OptionsPageDeps): Promise<SettingsPageHandle> {
  const port = chromeSettingsPort(deps.storage);
  const ui = createUiClient(deps.connect, { report: deps.report });

  let current: SettingsPageHandle | null = null;

  async function persist(next: GossipSettings): Promise<void> {
    try {
      await saveSettings(port, next);
    } catch (error) {
      // The write was refused (a document this build would not
      // read, a storage failure): reported, then the page re-syncs
      // to what storage actually holds — a control showing a value
      // that was not saved is a lie the next reload would expose.
      deps.report(error);
      try {
        current?.render(await loadSettings(port));
      } catch (reloadError) {
        // Storage unreadable on the reload too: also reported; the
        // last render stays rather than blanking to nothing.
        deps.report(reloadError);
      }
    }
  }

  async function wipeIndex(): Promise<void> {
    const response = await ui.request({ kind: "wipe" });
    if (!response.ok) {
      // Thrown at the page, which renders the reason verbatim —
      // a locked index must read as locked, never as a silent no-op.
      throw new Error(response.error);
    }
  }

  const show = (settings: GossipSettings): SettingsPageHandle => {
    current = renderSettingsPage({
      container: deps.container,
      settings,
      onChange: (next) => {
        void persist(next);
      },
      wipeIndex,
    });
    return current;
  };

  try {
    return show(await loadSettings(port));
  } catch (error) {
    // Present-but-unreadable profile (§5): fail closed — no page
    // rendered from a document this build refuses to trust, and the
    // reason is on screen instead of a blank or default-looking UI.
    const message = error instanceof Error ? error.message : String(error);
    const notice = deps.container.ownerDocument.createElement("p");
    notice.setAttribute("data-gossip-settings-error", "");
    notice.textContent = `Gossip settings could not be read: ${message}`;
    deps.container.replaceChildren(notice);
    return {
      render: (next) => {
        show(next);
      },
      dispose: () => {
        deps.container.replaceChildren();
      },
    };
  }
}

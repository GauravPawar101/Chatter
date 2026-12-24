/**
 * The side panel's wiring (SPEC.md §8; issue #10).
 *
 * The panel module owns the search box and the hit list but no
 * storage, no ports, and no clock; this file supplies them:
 *
 * - **Search** reads the §5 profile on every query (expiry is the
 *   setting as it stands now, not as it stood at mount), sends the
 *   query over the UI port with the caller's clock, and turns an
 *   `ok: false` answer into a rejection — panel.ts renders a
 *   rejection as *failed*, which is the only honest reading of
 *   "locked" (an empty result list would read as "no matches").
 * - **Open a hit** navigates the Gmail tab: a side panel document
 *   cannot navigate another document, so the `chrome.tabs` slice is
 *   injected, filtered to Gmail by URL (host permission, no `tabs`
 *   permission needed), and a navigation failure goes to the report
 *   sink instead of vanishing.
 */

import { createUiClient, type PortFactory, type Report } from "../background/ports.js";
import { chromeSettingsPort, type StorageLocal } from "../gmail/content.js";
import { loadSettings } from "../gmail/settings.js";

import { mountSearchPanel, type SearchPanel } from "./panel.js";
import type { SearchIndexResult } from "./store.js";

/** One tab as the panel's navigation sees it. */
export interface TabInfo {
  // `| undefined` on both fields: under exactOptionalPropertyTypes
  // an optional property's *present* type must admit undefined for
  // the browser's `Tab` (whose fields are optional) to be one.
  readonly id?: number | undefined;
  readonly url?: string | undefined;
}

/** The slice of `chrome.tabs` navigation uses — structural, so tests pass a fake. */
export interface TabsPort {
  query(queryInfo: { readonly url?: string | string[] }): Promise<readonly TabInfo[]>;
  update(tabId: number, update: { readonly url: string }): Promise<unknown>;
  create(create: { readonly url: string }): Promise<unknown>;
}

/** What the side panel's wiring is built from. */
export interface SidePanelDeps {
  /** Where the panel renders. */
  readonly container: HTMLElement;
  /** `chrome.storage.local` (read for the §5 profile per search). */
  readonly storage: StorageLocal;
  /** Opens the UI port (production: `browser.runtime.connect`). */
  readonly connect: PortFactory;
  /** Tab navigation (production: `browser.tabs`). */
  readonly tabs: TabsPort;
  /** Failures that must not vanish: navigation errors, bad profiles. */
  readonly report: Report;
  /** The clock; tests inject a fixed one (default: `Date.now`). */
  readonly now?: () => number;
}

/**
 * Mount the search panel.
 *
 * @param deps - storage, port factory, tabs, and the failure sink.
 * @returns the mounted panel.
 */
export function mountSidePanel(deps: SidePanelDeps): SearchPanel {
  const settingsPort = chromeSettingsPort(deps.storage);
  const ui = createUiClient(deps.connect, { report: deps.report });
  const now = deps.now ?? Date.now;

  async function search(query: string): Promise<readonly SearchIndexResult[]> {
    // The profile rides every query: §8 expiry follows the user's §5
    // setting as it stands now — a change to it takes effect on the
    // next keystroke, not the next page load.
    const profile = await loadSettings(settingsPort);
    const response = await ui.request({
      kind: "search",
      query,
      now: now(),
      autoExpireDays: profile.search.autoExpireDays,
    });
    if (!response.ok) {
      // A refusal reads as a failed search, never as "no matches" —
      // panel.ts keeps those two apart; this throw is the difference.
      throw new Error(response.error);
    }
    return response.results ?? [];
  }

  async function navigate(threadId: string): Promise<void> {
    // The fragment Gmail itself uses for a thread; encoded so an
    // odd id cannot alter the URL's shape.
    const url = `https://mail.google.com/#inbox/${encodeURIComponent(threadId)}`;
    // The query is filtered to Gmail by URL — permitted by the
    // host permission, so no `tabs` permission enters the manifest.
    const tabs = await deps.tabs.query({ url: ["https://mail.google.com/*"] });
    const [gmail] = tabs;
    if (gmail?.id !== undefined) {
      await deps.tabs.update(gmail.id, { url });
    } else {
      await deps.tabs.create({ url });
    }
  }

  return mountSearchPanel(deps.container, {
    search,
    openThread: (threadId) => {
      // The panel calls this synchronously from a click handler;
      // a navigation failure is reported rather than thrown into
      // the click or swallowed.
      void navigate(threadId).catch(deps.report);
    },
  });
}

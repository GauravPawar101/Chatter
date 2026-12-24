/**
 * The side panel entry (SPEC.md §8; issue #10). WXT registers the
 * page in the manifest per browser — `side_panel.default_path` on
 * Chrome (with the `sidePanel` permission it adds), `sidebar_action`
 * on Firefox — so this file only mounts the panel.
 */

import { browser } from "wxt/browser";

import { mountSidePanel } from "../../src/search/panelmount.js";

const container = document.querySelector<HTMLElement>("#gossip-search");
if (container === null) {
  throw new Error("gossip: side panel is missing #gossip-search");
}

mountSidePanel({
  container,
  storage: browser.storage.local,
  connect: (options) => browser.runtime.connect(options),
  // Navigation is the panel's one browser dependency: a side panel
  // document cannot move the Gmail tab itself.
  tabs: browser.tabs,
  report: (error) => {
    console.error("gossip:", error);
  },
});

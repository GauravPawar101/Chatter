/**
 * The MV3 background worker (SPEC.md §3, §8; issue #10).
 *
 * Thin on purpose: everything with behavior lives behind the host's
 * structural port interface and ships with its own tests; this file
 * is the browser adapter — `browser.*` in, host wired, listeners
 * attached. The report sink is `console.error` for now (the real
 * logging facade is later #10 work): it is the seed the host
 * requires, so no refusal can ever be dropped for want of a
 * destination.
 */

import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";

import { startBackgroundHost } from "../src/background/host.js";
import { chromeSettingsPort } from "../src/gmail/content.js";
import { indexedDbIndexStorePort } from "../src/search/idb.js";

export default defineBackground(() => {
  const host = startBackgroundHost({
    // The extension-origin store: MV3's worker owns the IndexedDB
    // that lives at the extension's origin — a content script's
    // would be gmail.com's (§8, where the raw store must never be).
    store: indexedDbIndexStorePort(),
    settings: chromeSettingsPort(browser.storage.local),
    report: (error) => {
      console.error("gossip:", error);
    },
  });

  browser.runtime.onConnect.addListener((port) => {
    host.handlePort(port);
  });
});

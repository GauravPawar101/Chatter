import { defineConfig } from "wxt";

/**
 * WXT configuration — the one codebase that builds the Chrome and
 * Firefox MV3 packages (SPEC.md §1; issue #10).
 *
 * Choices worth stating:
 *
 * - **MV3 for both browsers.** Firefox's default under WXT is MV2;
 *   SPEC §1 commits to MV3 everywhere, so `manifestVersion: 3` is
 *   pinned here rather than per-command.
 * - **Auto-imports off.** This codebase names everything it uses
 *   (AGENTS.md §4): no injected globals to trace when reading a file,
 *   and no `#imports` indirection between sources and tests.
 * - **The sandbox CSP is tightened** to `script-src 'self'` — the
 *   renderer page loads only its own bundle, so the default's
 *   `unsafe-inline`/`unsafe-eval` allowance buys nothing and is a
 *   standing invitation this project does not accept (AGENTS.md §1.1).
 * - **Permissions are minimal:** `storage` for the profile and vault,
 *   Gmail host access for the content script and for resolving the
 *   user's Gmail tab from the side panel. No network-permission
 *   beyond Gmail itself; the product promise is no servers.
 */
export default defineConfig({
  manifestVersion: 3,
  targetBrowsers: ["chrome", "firefox"],
  imports: false,
  manifest: ({ browser }) => ({
    name: "Gossip",
    description: "Encrypted email for Gmail — local-only, no servers, no telemetry",
    permissions: ["storage"],
    host_permissions: ["https://mail.google.com/*"],
    content_security_policy: {
      extension_pages: "script-src 'self'; object-src 'self'",
      sandbox: "sandbox allow-scripts; script-src 'self'",
    },
    // Firefox refuses to load an MV3 extension without a gecko id;
    // the email-shaped form is what AMO and web-ext expect.
    ...(browser === "firefox"
      ? { browser_specific_settings: { gecko: { id: "gossip@chatter.dev" } } }
      : {}),
    // The renderer page the content script iframes from gmail.com
    // (§3): a web page embedding an extension document needs it
    // listed, scoped to the one host that may embed it. Only the
    // document itself — its script tags load from the extension
    // origin, inside an extension document, which needs no listing.
    web_accessible_resources: [
      { resources: ["render.html"], matches: ["https://mail.google.com/*"] },
    ],
  }),
});

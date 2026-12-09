/**
 * @gossip/extension — MV3 background service worker, Gmail content scripts,
 * sandboxed iframes, and UI.
 *
 * Content scripts never see key material; they pass ciphertext in and
 * receive plaintext only inside the extension-owned iframe (SPEC.md §3).
 * Gmail DOM selectors are isolated in a single module with a canary test
 * (see THREAT_MODEL.md, risk "Gmail DOM drift").
 *
 * M5/M6 implement the reading and composing paths.
 */

export const EXTENSION_VERSION = "0.0.0";

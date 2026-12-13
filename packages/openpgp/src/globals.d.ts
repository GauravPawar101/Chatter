/**
 * Globals that TypeScript's `ES2022` lib does not declare.
 *
 * `@gossip/openpgp` runs with `"lib": ["ES2022"]` and no DOM library so the
 * package cannot quietly reach for `window` or `document` — but TextEncoder
 * and TextDecoder are true globals in every environment this extension runs
 * in (browser, service worker, Node in CI), so declaring them here is honest
 * rather than a shortcut.
 */

declare const TextEncoder: {
  new (): {
    encode(input?: string): Uint8Array;
  };
};

declare const TextDecoder: {
  new (
    label?: string,
    options?: { fatal?: boolean },
  ): {
    decode(input?: Uint8Array): string;
  };
};

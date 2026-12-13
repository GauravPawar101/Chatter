/**
 * Globals that TypeScript's `ES2022` lib does not declare.
 *
 * `@gossip/core` runs with `"lib": ["ES2022"]` and no DOM library on purpose:
 * the package must not reach for `window` or `document`. TextEncoder and
 * TextDecoder are true globals in every environment this extension runs in —
 * browser, service worker, and Node in CI — so declaring them here is honest
 * rather than a shortcut. They are declared once for the whole package
 * (sources and tests compile as one program).
 *
 * `TextDecoder` is constructed with `fatal: true` at every call site that
 * parses: invalid UTF-8 must raise instead of silently producing replacement
 * characters in a key id or an address.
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

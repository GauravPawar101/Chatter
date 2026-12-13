/**
 * Globals used by the tests that TypeScript's `ES2022` lib does not declare.
 *
 * `@gossip/openpgp` runs with `"lib": ["ES2022"]` and no DOM library so the
 * package cannot reach for `window` or `document`; TextEncoder and
 * TextDecoder are true globals everywhere it runs, so they are declared
 * rather than pulled in through a lib that would also admit `document`.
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

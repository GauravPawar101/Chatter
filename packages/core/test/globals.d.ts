/**
 * Globals used by the tests that TypeScript's `ES2022` lib does not declare.
 *
 * `@gossip/core` runs with `"lib": ["ES2022"]` and no `@types/node` on purpose:
 * the package must not reach for DOM or Node APIs. Text encoding is the one
 * exception worth naming, because it is a true global in both the browser and
 * Node and the tests need it to build message fixtures.
 */

declare const TextEncoder: {
  new (): {
    encode(input?: string): Uint8Array;
  };
};

declare const TextDecoder: {
  new (): {
    decode(input?: Uint8Array): string;
  };
};

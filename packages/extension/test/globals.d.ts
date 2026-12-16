/**
 * Test-only global type augmentation.
 *
 * `packages/extension` compiles with `"types": ["chrome"]` on purpose:
 * the extension's *sources* must not reach for Node or browser APIs
 * they do not actually have, and pulling `@types/node` or
 * `vite/client` into that list would quietly widen what `src/` is
 * allowed to call. The canary test, however, needs Vite's
 * `import.meta.glob` to read every source file as raw text (the
 * one-file-for-selectors guard) without a `node:fs` import.
 *
 * So the one Vite API this suite uses is declared here, in `test/`,
 * where it can only ever affect tests. The signature covers exactly
 * the options this suite passes — an eager raw import — so any other
 * usage fails to compile rather than silently returning something
 * else.
 */

interface ImportMeta {
  /** Vite/Vitest `import.meta.glob`, eager raw form. */
  glob(
    pattern: string,
    options: { query: string; import: "default"; eager: true },
  ): Record<string, string>;
}

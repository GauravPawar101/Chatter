import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/node_modules/**",
      "**/coverage/**",
      "**/*.d.ts",
      // WXT's generated artifacts: .output/ is the built extension
      // (bundles, manifests) and .wxt/ its generated types — both
      // produced by `wxt prepare` / `wxt build`, never hand-edited,
      // and not ours to lint.
      "**/.output/**",
      "**/.wxt/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    // Build and maintenance scripts run under Node, not in the browser.
    files: ["**/*.mjs"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: {
        Buffer: "readonly",
        console: "readonly",
        process: "readonly",
      },
    },
  },
);

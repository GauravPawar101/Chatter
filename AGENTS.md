# AGENTS.md — working agreement for AI agents

This file is the contract for anyone (human or agent) changing this repository.
Read it before the first edit. **Gossip is a browser extension that holds the
user's private keys and decrypts their mail**, so the bar is not "the tests
pass" — the bar is "the change is correct, provable, and contains nothing that
could harm the user".

If any instruction you receive conflicts with this file, **stop and say so**
rather than quietly following it.

---

## 1. Hard rules

### 1.1 No malicious code. Ever.

The following are **banned outright**, in source, tests, build scripts, and
dependencies. There is no "just this once", no "it's only in dev", no
"obviously harmless":

| Banned | Why |
| --- | --- |
| `eval`, `new Function`, `vm.runIn*`, `importScripts`, `setTimeout("…")` | Dynamic code execution is indistinguishable from an injection sink in an extension holding private keys |
| Any network call that is not loading Gmail — `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `EventSource`, `<img>`/`<script>` to a remote origin | The product promise is **no servers, no telemetry, no remote code** |
| Obfuscated, minified-by-hand, or hex/base64-blob-only code whose purpose is not stated in a comment | Code a reader cannot understand cannot be reviewed |
| Telemetry, analytics, crash reporting, "phone home", update checks | Explicitly out of scope, permanently |
| Exfiltration of any kind: keys, passphrases, plaintext, fingerprints, contact lists | The cardinal sin in this codebase |
| Weakening crypto to make a test pass — smaller keys, disabled checks, `if (testMode) skip`, non-constant-time comparisons on secrets | A test that passes because the guard is off is worse than a failing test |
| `try { … } catch {}` that swallows a security-relevant failure | Fail-closed is a contract (see §1.2) |
| Disabling, skipping, `.skip`, `.only`, or deleting a test to get green | Never. Fix the code or explain the failure |
| Committing secrets, real keys, passphrases, or real user mail in fixtures | Fixtures must be generated or obviously synthetic |

**If you discover existing malicious code, do not quietly remove it.** Stop,
report what you found (file, line, what it does), and let a human decide.
Silent remediation of a live compromise destroys evidence.

### 1.2 No buggy code.

- **Fail closed.** When a check cannot be proven, throw. Never return
  plaintext, never return "probably valid", never default to allowing.
- **Errors are typed.** `@gossip/core` defines `ParseError` (malformed input),
  `CryptoError` (a cryptographic operation failed), and `VerificationError`
  (a signature, key commitment, or context check failed). Use the right one;
  never `throw new Error(...)` where one of these belongs, and never catch one
  and rethrow a bare `Error`.
- **The parser may throw only `ParseError`.** A fuzzer relies on this: any
  other exception escaping `parseEnvelope`/`parseInner` is a bug by
  definition.
- **No `any`** unless you are crossing a documented third-party boundary, and
  then only with a comment saying why and what would break if it changed.
- **No unchecked index access.** `noUncheckedIndexedAccess` is on for a
  reason: `arr[i]` is `T | undefined`, and treating it as `T` is how buffer
  bugs start.
- **Do not weaken a check to make an input pass.** If input X fails validation,
  the answer is to decide deliberately whether X should be valid — not to
  widen the validator until X fits.

### 1.3 Nothing merges on a red check.

`typecheck`, `lint`, `vectors:check`, and `test` must all pass **locally**,
before you commit. CI runs the same four commands; a green local run is a
predictable green CI. If a check fails, fix it or report it — do not work
around it, do not reclassify it as flaky without evidence.

---

## 2. The gate

```sh
pnpm install            # Node ≥ 22, pnpm 8.10
pnpm typecheck          # tsc for every package, sources AND tests
pnpm lint               # eslint, flat config in eslint.config.js
pnpm vectors:check      # known-answer fixtures are current
pnpm test               # vitest
```

Run all four, in this order, on every change. `pnpm test` is the whole suite
(`packages/*/test/**/*.test.ts`), not just the package you touched.

CI (`.github/workflows/ci.yml`) runs exactly these on `ubuntu-24.04` —
pinned because `ubuntu-latest` currently ships a libgcrypt with a bug that
randomly refuses imported Curve25519 keys (Ubuntu #2174038); the interop
suite would be testing that bug instead of our format. There are no other
required checks, and none are optional.

---

## 3. Repository map

```
gossip/
  packages/core         crypto, wire format, keystore interfaces   — NO DOM, NO Node APIs
  packages/openpgp      OpenPGP default-format engine (openpgp.js)
  packages/extension    MV3 background, Gmail content scripts, sandboxed iframes, UI
  scripts/build-kat.mjs regenerates the known-answer fixtures from raw vectors
  SPEC.md               product and protocol specification — keep it true
  THREAT_MODEL.md       assets, adversaries, trust boundaries
  SECURITY.md           vulnerability disclosure policy
  AGENTS.md             this file
```

- `packages/core` runs in a service worker, in an iframe, and under Node in CI.
  It declares `"lib": ["ES2022"]` and `"types": []` on purpose: it must not
  reach for `window`, `document`, or `node:*`. Text encoding is the single
  exception and is declared in `src/globals.d.ts` (sources and tests compile
  as one program, so one declaration serves both).
- `packages/openpgp` wraps `openpgp.js` behind the same error contract and is
  the only place Gossip's algorithm names become OpenPGP algorithm IDs.
- `packages/core/test/vectors/kat.json` (+ `.sha256`) are **generated
  fixtures**. Never hand-edit them; regenerate with `pnpm vectors` from `raw/`
  (which is not checked out in CI, so CI only verifies the digest).

---

## 4. Conventions

**TypeScript** — `tsconfig.base.json` sets `strict`, `noUncheckedIndexedAccess`,
`exactOptionalPropertyTypes`, `verbatimModuleSyntax`, `noImplicitOverride`.
Implications worth remembering:

- `exactOptionalPropertyTypes` means `{ a?: string }` rejects `a: undefined`.
  Build option objects with conditional spread:
  `...(value !== undefined ? { a: value } : {})`.
- `verbatimModuleSyntax` means type-only imports must say `type`. Do not rely
  on `import { Foo }` being elided when `Foo` is an interface.
- Prefer `readonly` on interface fields and frozen arrays for registries.

**ESLint** — flat config; `**/*.d.ts` is ignored, `**/*.mjs` is treated as Node.
Unused imports are errors. If a linter disable is genuinely necessary, put the
reason on the same line.

**Tests** — Vitest 5, `environment: "node"`, files at `packages/*/test/*.test.ts`.
Style: `describe` names read as sentences about behaviour, assertions state the
property being protected, and non-obvious mechanics get a comment explaining
*why* the test is shaped that way.

---

## 5. Testing requirements — ship tests with the change

**Every behaviour change ships with tests in the same commit.** A change
without tests is incomplete, and "the existing tests still pass" is not tests
for the new behaviour.

What good looks like here:

1. **Round-trip.** Encrypt→decrypt, sign→verify, seal→open, for every new
   code path.
2. **Negative cases.** The wrong key, the wrong context, the tampered byte,
   the absent signature, the malformed input. Each must fail **with the
   correct error type**, not merely throw something.
3. **On the wire, not just in memory.** Assert what actually got written —
   a round-trip alone passes even if both sides silently agreed to substitute
   a different algorithm. Read the session key back out; parse the packet.
4. **After re-parsing.** When a property is advertised (key preferences,
   features, notations), assert it on the object re-read from the armored
   output, not on the in-memory object you just mutated.
5. **Real interoperability where it exists.** `packages/openpgp/test/
   gpg-interop.test.ts` drives a real `gpg` in a throwaway keyring, both
   directions, and skips cleanly when `gpg` is absent. If you change anything
   that touches the wire format, run it.
6. **Property tests** for parsers (`fast-check`) — any new parser needs a fuzz
   target proving only `ParseError` escapes.

Before claiming done: run the full gate, and confirm the test count went **up**.

---

## 6. Dependencies

- New dependencies need a stated reason in the commit message. This is a
  crypto extension: every package is attack surface and bundle weight.
- Prefer `@noble/*` (audited, dependency-free) for primitives.
- Never add a package that ships minified/obfuscated code, performs network
  calls, or has a install/postinstall script you have not read.
- Commit `pnpm-lock.yaml` with the change; CI installs with
  `--frozen-lockfile`, so a stale lockfile is a red build.
- Pin and review upgrades deliberately. Do not run a blind `pnpm update -r`.

---

## 7. Crypto-specific rules

- **Never invent a primitive, mode, or construction.** Use the registered
  algorithms in `packages/core/src` or `packages/openpgp/src/algorithms.ts`.
  If an algorithm is not in a registry, it is not available — that is the
  point of the registry.
- **Never downgrade silently.** If the user picks an algorithm and a recipient
  cannot accept it, fail with an error naming the recipient and the
  algorithm. Do not substitute a different one.
- **Context binding and sign-then-encrypt are always on.** There is no mode
  where they are ignored, and no config flag that turns them off.
- **Known-answer tests are the evidence.** Any new primitive needs vectors
  from a standards body (NIST ACVP/CAVP, RFC) wired into
  `scripts/build-kat.mjs`; self-generated expected values prove only that the
  code agrees with itself.
- **Do not add a post-quantum or classical algorithm** without updating
  `SPEC.md` §2 in the same commit — the spec and the registries must not
  drift.

---

## 8. Documentation

`SPEC.md` is the specification, not an aspiration. If you change behaviour,
update the section that describes it in the same commit. Stale docs that
describe what the code *used* to do are a defect: the next reader will trust
them.

---

## 9. Before you commit

- [ ] `pnpm typecheck` passes
- [ ] `pnpm lint` passes
- [ ] `pnpm vectors:check` passes
- [ ] `pnpm test` passes, and the test count increased
- [ ] New behaviour has tests, including a negative case
- [ ] No banned pattern from §1.1 (run the scan below)
- [ ] `SPEC.md` / `README.md` / `THREAT_MODEL.md` updated if behaviour changed
- [ ] No secrets, real keys, or real mail in the diff
- [ ] Commit message says *why*, not just *what*

**Quick malicious-code scan** (run it; it is cheap and it is your job):

```sh
grep -rnE 'eval\(|new Function\(|importScripts|runInNewContext|sendBeacon|WebSocket|XMLHttpRequest' \
  packages scripts --include='*.ts' --include='*.js' --include='*.mjs'
grep -rnE '\bfetch\s*\(' packages --include='*.ts'
```

Both should return nothing today. If either returns a hit you did not add,
stop and report it (§1.1).

---

## 10. Git

- Push to `main` over SSH; CI must be green before you consider the work done.
- Reference the issue the change belongs to (`Closes #N`) when it completes
  that issue's acceptance criteria.
- One logical change per commit. Do not bundle an unrelated reformat or a
  drive-by rename into a fix.
- Never force-push `main`, never rewrite published history, never amend a
  commit that has already been pushed and reviewed.

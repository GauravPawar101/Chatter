# Gossip — Threat Model

Status: **skeleton (M0)**. Expanded and reviewed as milestones land; referenced by SPEC.md and SECURITY.md.

## Assets

| Asset | Where it lives | Impact if compromised |
| --- | --- | --- |
| Identity private key (OpenPGP default; hybrid PQ opt-in) | Extension vault, encrypted at rest | Full impersonation of the user |
| Encryption private keys (current + retired) | Extension vault, encrypted at rest | Reading all mail encrypted to those keys |
| Passphrase | User's head | Unlocks the vault; Argon2id raises the cost of guessing it |
| Decrypted plaintext | Background worker memory, extension iframe | Reading the user's mail |
| Contact keyring (pinned public keys) | Local storage | Substituting a key → undetected MITM if pins are replaced |
| Invite (keys out of band, SPEC.md §7.1) | QR / chat / any non-Gmail channel, transient | Substituted keys *before* the first pin — the TOFU gap below; the invite's self-signature proves the fields arrived intact, never that the sender is who they claim to be |
| Search index (opt-in) | IndexedDB, encrypted under passphrase key | Bulk disclosure of subjects/bodies if decrypted |
| Settings profile | Local storage | Weakening security settings (e.g. turning off fail-closed) |

## Adversaries

| Adversary | Capability | Gossip's position |
| --- | --- | --- |
| Network observer | Sees Gmail traffic in transit | Sees only what Google already sees; Gossip adds no remote traffic of its own |
| Google / Gmail | Serves the page, sees all mail | Semi-trusted: sees ciphertext in drafts/sent only when encryption is on; DOM is untrusted input |
| Malicious contact | Sends crafted messages | Ciphertext is untrusted input: sign-then-encrypt + context binding + fail-closed verification |
| Local attacker with disk access | Reads the profile directory | Vault is passphrase-encrypted; Argon2id + idle lock are the controls |
| Local attacker with runtime access | Reads process memory, hooks the page | **Out of scope for full defense** (JS cannot reliably zero memory); mitigated by idle timeout, lock on close, panic wipe |
| Future quantum adversary | Records traffic to decrypt later | Default OpenPGP mail is classical by design and says so; the hybrid KEM + PQ signature envelope is an opt-in format, and contacts who only have classical keys are badged **classical only** |
| Malicious extension | Same-origin page access | Extension runs sandboxed iframes; no remote code, no eval |
| Malicious contribution or dependency | Code or a package that exfiltrates keys, weakens a cipher, or adds a network call | **In scope and named:** `AGENTS.md` forbids obfuscation, dynamic code execution, telemetry, and any network request that is not Gmail itself; every change is gated on `typecheck`, `lint`, `vectors:check`, and `test`, and the dependency set is kept small, audited, and pinned by lockfile |

## Trust boundaries

```
Gmail page (untrusted DOM)
  │  ciphertext only
  ▼
content script  ──────────────►  never sees keys or plaintext
  │  postMessage (ciphertext)
  ▼
extension-owned sandboxed iframe ◄── plaintext rendered here only
  ▲
  │  key operations
background service worker  ──── holds unlocked keys, does all crypto
  ▲
  │
vault (IndexedDB / storage, passphrase-encrypted)
```

- **Boundary 1:** Gmail DOM → content script. All selectors live in one module with a canary test.
- **Boundary 2:** content script → iframe. Ciphertext in, plaintext out, only through extension-owned messaging.
- **Boundary 3:** vault → worker. Keys unlock only via passphrase; idle timeout re-locks.

## Guarantees (target)

1. No plaintext of body or subject ever leaves the machine (M6: network inspection test).
2. No servers, telemetry, or remote code — the extension makes no network requests beyond loading Gmail itself (enforced by `AGENTS.md` and a lint-time scan for network and dynamic-code APIs).
3. Sending is fail-closed: any unpinned recipient blocks the send by default.
4. Sign-then-encrypt, key commitment, and context binding are always on.
5. Retired private keys are kept by default and only destroyed on explicit user choice (SPEC.md §6).

## Non-goals / out of scope

- Defending against an attacker who already has arbitrary code execution in the browser or OS.
- Defending against Gmail itself reading the plaintext the user chooses to leave unencrypted.
- Metadata privacy (sender, recipient, timing are visible to Google as with any email).
- Attachments, non-Gmail providers, key directory server, mobile (v1 scope cuts).
- Recovering a forgotten passphrase (no recovery path by design; backup file is the user's responsibility).

## Known limitations (named risks)

1. **Gmail DOM drift** breaks reading/composing → isolated selectors + canary test.
2. **Unaudited PQ libraries** (`@noble/post-quantum`) → hybrid design limits trust in any single library; independent review in M9.
3. **JS memory hygiene** — keys cannot be reliably zeroed → idle timeout, lock on browser close, panic wipe are the real controls.
4. **TOFU first-contact gap** — first contact is unverified by default → verified and unverified contacts must look clearly different in the UI.

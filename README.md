# Gossip

**Encrypted email for Gmail.** A Manifest V3 browser extension — **Chrome and Firefox first**, from one codebase (WXT) — that:

- creates an identity tied to a Gmail address — a standard **OpenPGP** key by default, with hybrid **post-quantum** keys available as an opt-in format,
- encrypts outgoing mail to contacts who have pinned keys, and offers **Decrypt** / **Leave plain** in place on incoming mail,
- keeps everything local — **no servers, no telemetry, no remote code**.

Messages are standard OpenPGP by default, so mail written in Gossip opens in gpg and Thunderbird, and mail written there opens in Gossip. The post-quantum envelope (ML-KEM + ML-DSA) is a per-conversation choice rather than a tax on interoperability.

> **Status: pre-alpha.** The cryptographic core is under development and has not been independently reviewed. Do not use it to protect anything you care about yet.

## Repository layout

| Path | Contents |
| --- | --- |
| `packages/core` | Crypto, wire format, keystore interfaces, tests — **no DOM** |
| `packages/openpgp` | OpenPGP default-format engine: key generation, preferences, encrypt/decrypt/sign/verify |
| `packages/extension` | MV3 background worker, Gmail content scripts, sandboxed iframes, UI |
| `SPEC.md` | Product and protocol specification |
| `THREAT_MODEL.md` | Assets, adversaries, trust boundaries |
| `SECURITY.md` | Vulnerability disclosure policy |
| `AGENTS.md` | Working agreement for AI agents working in this repo |

## Development

```sh
pnpm install
pnpm typecheck       # tsc, every package, sources and tests
pnpm lint            # eslint
pnpm vectors:check   # known-answer fixtures are current
pnpm test            # vitest
```

**All four must pass before a commit** — CI runs exactly these, so a green local run means a green build. See `AGENTS.md` for the full working agreement.

`pnpm test` includes interoperability tests that drive a real `gpg` binary. They run when `gpg` is on `PATH` (it is on GitHub's ubuntu runners) and skip cleanly when it is not.

Requires Node ≥ 22 and pnpm 8.

## Out of scope for v1

Attachments, non-Gmail providers, a key directory server, mobile.

## License

[MIT](LICENSE)

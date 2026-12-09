# Gossip

**Hybrid post-quantum encryption for Gmail.** A Manifest V3 browser extension (Chrome first, Firefox via WXT) that:

- creates a hybrid post-quantum identity tied to a Gmail address,
- encrypts outgoing mail to contacts who have pinned keys, and offers **Decrypt** / **Leave plain** in place on incoming mail,
- keeps everything local — **no servers, no telemetry, no remote code**.

> **Status: pre-alpha.** The cryptographic core is under development and has not been independently reviewed. Do not use it to protect anything you care about yet.

## Repository layout

| Path | Contents |
| --- | --- |
| `packages/core` | Crypto, wire format, keystore interfaces, tests — **no DOM** |
| `packages/extension` | MV3 background worker, Gmail content scripts, sandboxed iframes, UI |
| `packages/pgp-bridge` | Optional OpenPGP import module (lazy-loaded, never in the default bundle) |
| `SPEC.md` | Product and protocol specification |
| `THREAT_MODEL.md` | Assets, adversaries, trust boundaries |
| `SECURITY.md` | Vulnerability disclosure policy |

## Development

```sh
pnpm install
pnpm typecheck   # tsc, all packages
pnpm lint        # eslint
pnpm test        # vitest
pnpm build       # typecheck all packages (build lands in M5)
```

Requires Node ≥ 22 and pnpm 8.

## Out of scope for v1

Attachments, non-Gmail providers, a key directory server, mobile.

## License

[Apache-2.0](LICENSE)

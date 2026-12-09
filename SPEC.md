# Gossip — Specification

Status: **M0 + M1 landed**. Sections are filled in and kept honest as milestones land.

## 1. Product scope

Gossip is a Manifest V3 extension (Chrome first, Firefox via WXT) that:

1. creates a hybrid post-quantum identity tied to a Gmail address;
2. encrypts outgoing mail to contacts who have pinned keys, and offers **Decrypt** / **Leave plain** in place on incoming mail;
3. keeps everything local, with no servers, telemetry, or remote code.

**Out of scope for v1:** attachments, non-Gmail providers, key directory server, mobile.

## 2. Cryptographic profile

Everything is selectable in settings, but each option is a named **suite** with a suite ID in the wire format. Users pick from vetted combinations, not individual primitives.

| Component | Default | Alternatives |
| --- | --- | --- |
| KEM | ML-KEM-768 + X25519 | ML-KEM-1024 + X25519 (paranoid). ML-KEM-512 is **not** offered. |
| Signature | ML-DSA-65 | ML-DSA-87, optional Ed25519 co-signature, SLH-DSA for the identity key only (conservative, big signatures) |
| AEAD | XChaCha20-Poly1305 | AES-256-GCM, AES-256-GCM-SIV |
| KDF | HKDF-SHA-512 | HKDF-SHA3-256 |
| Passphrase KDF | Argon2id (balanced) | Fast, Strong, Paranoid, or custom memory/iterations |
| Padding | 4 KB buckets | None, 1/16/64 KB buckets |

**Always on, never configurable:** sign-then-encrypt, key commitment, context binding, fail-closed sending.

### 2.1 Suite registry

A suite is five component IDs: `kem | sig | aead | kdf | pad`. All five appear in
every envelope header, and the parser accepts only the six registered
combinations — individual component IDs that are registered but combined in an
unregistered way are rejected, which is what makes "the user picked a suite" a
statement the wire format can enforce.

| Suite name | KEM | Sig | AEAD | KDF | Pad |
| --- | --- | --- | --- | --- | --- |
| `gossip-default` | ML-KEM-768 + X25519 | ML-DSA-65 | XChaCha20-Poly1305 | HKDF-SHA-512 | 4 KB |
| `gossip-paranoid` | ML-KEM-1024 + X25519 | ML-DSA-87 | XChaCha20-Poly1305 | HKDF-SHA-512 | 4 KB |
| `gossip-aes` | ML-KEM-768 + X25519 | ML-DSA-65 | AES-256-GCM | HKDF-SHA-512 | 4 KB |
| `gossip-aes-siv` | ML-KEM-768 + X25519 | ML-DSA-65 | AES-256-GCM-SIV | HKDF-SHA-512 | 4 KB |
| `gossip-sha3` | ML-KEM-768 + X25519 | ML-DSA-65 | XChaCha20-Poly1305 | HKDF-SHA3-256 | 4 KB |
| `gossip-nopad` | ML-KEM-768 + X25519 | ML-DSA-65 | XChaCha20-Poly1305 | HKDF-SHA-512 | none |

Component IDs: KEM `1 = 768+X25519`, `2 = 1024+X25519`; Sig `1 = ML-DSA-65`,
`2 = ML-DSA-87`; AEAD `1 = XChaCha20-Poly1305`, `2 = AES-256-GCM`,
`3 = AES-256-GCM-SIV`; KDF `1 = HKDF-SHA-512`, `2 = HKDF-SHA3-256`; Pad
`0 = none`, `1 = 1 KB`, `2 = 4 KB`, `3 = 16 KB`, `4 = 64 KB`. ID `0` is not a
valid KEM or signature ID, and ML-KEM-512 / ML-DSA-44 have no ID at all.

### 2.2 Wire format

```text
envelope := header | recipientKeys | nonce | commitTags | keyWraps | ciphertext | crc24
header   := "GSP1"(4) | version(1) | kem | sig | aead | kdf | pad | flags(1)
            | senderId(32) | recipientCount(1)          -- 44 bytes
base         := header | recipientKeys | nonce          -- no secret material
authenticated := base | commitTags | keyWraps
```

`recipientKeys` is `recipientCount` records of `keyId(8) | kemCiphertext`;
`keyId = SHA-512("GossipKeyIdV1" || recipientKEMPublicKey)[0..8]` and
`senderId = SHA-512("GossipSenderIdV1" || senderIdentityPublicKey)[0..32]`. Both
use SHA-512 regardless of suite so identifiers do not change when a user
switches suites. `nonce` is the AEAD nonce for the message body.

Per recipient, from the hybrid shared secret `ss`:

```text
prk       = HKDF-Extract(salt = header, ikm = ss)
material  = HKDF-Expand(prk, info = "GossipKeyWrapV1" || base,
                        len = keyLen + nonceLen + 64)
encKey || wrapNonce || commitKey = material
commitTag = HMAC-SHA(commitKey, "GossipKeyCommitV1" || base)[0..32]
keyWrap   = AEAD-Seal(encKey, wrapNonce, aad = base, randomMessageKey)
```

One random message key is generated per envelope and wrapped for every
recipient. `commitTag` is the **key commitment**: an envelope names exactly one
message key, and a recipient whose derived `commitKey` does not reproduce the
published tag learns it is the wrong key before any decryption is attempted.

Sign-then-encrypt, always:

```text
signInput = "GossipSignV1" || authenticated || context
            || u32be(messageLength) || pad(message)
signature = ML-DSA-Sign(signInput, context = "gossip/v1")
inner     = u32be(messageLength) || pad(message) || u32be(sigLen) || signature
            [|| u32be(64) || ed25519Cosignature]
ciphertext = AEAD-Seal(messageKey, nonce,
                       aad = authenticated || context, inner)
```

The signature covers the plaintext and the whole authenticated prefix, so a
recipient can check it only after opening the message — and a third party
cannot forge one. `context` (a thread id, a subject hash) is caller-supplied and
**always** bound into both the signature and the AEAD; there is no mode in which
it is ignored. The ML-DSA context string itself is fixed at `gossip/v1` and is
not configurable, because a context the sender chooses is a context an attacker
chooses too.

`crc24` (PGP polynomial `0x1864CFB`, init `0xB704CE`) covers the envelope minus
its own last three bytes. It is a corruption check for pasted text, **not** a
security control: every byte of the envelope is already covered by either the
wrap AEAD, the body AEAD, or the signature.

Limits: `recipientCount` 1–16, message ≤ 16 MiB, padding is PKCS#7-shaped (the
pad is always 1..bucket bytes, so an already-aligned message still grows by a
full bucket and pad length leaks nothing beyond the bucket).

### 2.3 Armor

Gmail is a text medium, so envelopes travel as:

```text
-----BEGIN GOSSIP MESSAGE-----
Version: 1
Suite: gossip-default

<base64, RFC 4648, wrapped at 64 columns>
-----END GOSSIP MESSAGE-----
```

`Suite:` is informational. The base64 decoder is strict — wrong block length,
stray characters, misplaced padding, or non-canonical trailing bits are all
`ParseError`s — and the binary envelope underneath is fully validated before any
key material is touched.

### 2.4 Implementation notes

- **Library:** [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  0.8.0 for ML-KEM, ML-DSA, and SLH-DSA; `@noble/ciphers` 2.5.0 for the AEADs;
  `@noble/curves` 2.5.0 for X25519/Ed25519; `@noble/hashes` 2.5.0 for SHA-2,
  SHA-3, HKDF, and HMAC. All are audited, dependency-free, and run unchanged in
  a service worker.
- **Hybrid KEM:** `ML-KEM + X25519` is composed with noble's `createKitchenSink`
  under the label `gossip-hybrid-v1`, which folds `ss0 || ss1 || ct || pk ||
  label` through HKDF-SHA-512 into one 32-byte shared secret. This is Gossip's
  own composition, not a standard, so it is covered by round-trip, determinism,
  and tamper tests rather than by an external answer file; the ML-KEM and X25519
  halves are covered by NIST's vectors.
- **Known-answer tests:** `packages/core/test/vectors/kat.json` is generated
  from NIST ACVP/CAVP and RFC vectors by `pnpm vectors`; CI fails if it is
  stale. Provenance and refresh instructions are in
  `packages/core/test/vectors/README.md`.
- **Fuzzing:** `parseEnvelope` and `parseInner` are pure structural parsers that
  may throw only `ParseError`; `test/fuzz-parser.test.ts` drives both with
  fast-check and fails if any other exception escapes.

## 3. Architecture

```
gossip/
  packages/core        crypto, wire format, keystore interfaces, tests (no DOM)
  packages/extension   MV3 background, Gmail content scripts, sandboxed iframes, UI
  packages/pgp-bridge  optional OpenPGP import module (lazy-loaded)
```

The background service worker holds unlocked keys. Content scripts never see key material; they pass ciphertext in and receive plaintext only inside the extension-owned iframe.

## 4. Importing existing keys

PGP keys are RSA or elliptic-curve, so they are not post-quantum. Each import type has a limited role:

| Import | What it can do | Post-quantum? |
| --- | --- | --- |
| Raw ML-KEM / ML-DSA keys (FIPS 203/204 format or seed) | Full use as your Gossip identity or subkeys | Yes |
| X25519 / Ed25519 (raw, PKCS8, OpenSSH, age) | Classical half of the hybrid KEM or co-signature | Hybrid only |
| Your own PGP private key | Cross-certifies your Gossip identity bundle, so contacts who already trust your PGP key can verify you | No |
| A contact's PGP public key | Pinned as an extra identity anchor. It can verify their Gossip bundle if they cross-signed it. | No |
| Gossip backup file | Full restore | Yes |

By default, you can't encrypt to a PGP-only contact. A per-contact **allow classical fallback** toggle exists, off by default, with a permanent "not quantum-safe" badge when enabled. Importing a private key into a browser extension widens its exposure, so the UI recommends importing public keys and cross-signing with local tooling where possible.

## 5. Settings

Three presets (**Balanced** default, **Paranoid**, **Custom**) plus a searchable settings page. Anything that weakens security sits under **Advanced** with a warning. A settings export/import lets you move a profile between machines.

| Category | Examples (default in bold) |
| --- | --- |
| Cryptography | **Suite, AEAD, KDF, padding bucket, hybrid signatures on/off** |
| Keys and rotation | **Rotation interval 90 days**/30/180/manual, expiry reminder, rotate on key-change event |
| Retired keys | **Kept (default)**, grace period 14 days, auto-burn after N days *(opt-in destruction — see §6)* |
| Contacts and trust | **Auto-accept signed rotations on**, warn on unverified contacts, require verification before sending off, classical fallback off |
| Reading | **Banner per message**/auto-decrypt verified contacts/never auto, remember choice per thread |
| Composing | **Encrypt by default for pinned contacts on, encrypt subject on**, signature on/off, block send on any unpinned recipient on |
| Rendering | **Plain text** / Markdown subset, link handling (inert, confirm-click), no remote content (fixed) |
| Lock and storage | **Idle timeout 15 min**, lock on browser close, passphrase strength minimum, panic wipe |
| Search index | **Off** / subjects only / full body, auto-expire, wipe |
| Appearance | **Banner style, theme, shortcuts, language** |
| Privacy | **Zero logging (default)**, local-only debug logs that never contain plaintext |

## 6. Rotation and old private keys

**Private keys are kept by default; destruction is an explicit user choice** (issue #11).

- **Keep (default):** after you rotate, the old encryption private key stays in the vault, encrypted under your passphrase, so mail already in flight — and mail you haven't read yet — still decrypts.
- **Destroy (opt-in):** the user explicitly chooses auto-burn after N days or burns a retired key manually. Burn is irreversible.

Grace period behavior: in-flight mail encrypted to the pre-rotation key must decrypt for the grace period regardless of mode (minimum 14 days).

**Search-index conflict:** if the local search index stores full bodies, old mail stays readable even after a key is burned. The settings UI says so when both are enabled, and **wipe index** is offered next to **burn keys**.

## 7. Local search index (opt-in)

Gmail's DOM only exposes messages you open, so the index fills as you read mail. A background crawl would need the Gmail API, which is out of scope for v1. The index lives in IndexedDB, encrypted under a key derived from your passphrase, with a side panel for search. Results link back to the Gmail thread.

## 8. Milestones

| # | Milestone | Deliverables | Done when |
| --- | --- | --- | --- |
| M0 | Foundations | Repo, monorepo tooling, CI, license, THREAT_MODEL.md, SPEC.md skeleton | CI green on an empty build |
| M1 | Core crypto | Hybrid KEM, signatures, AEAD, key commitment, padding, armor format, suites | NIST known-answer tests pass, round-trip and tamper tests pass, fuzzed parser |
| M2 | Keystore and identity | Key generation, passphrase wrapping, rotation, retention modes, encrypted backup | Rotate, lock/unlock, and restore all tested |
| M3 | Import | Raw PQ keys, X25519/Ed25519, PGP bridge, cross-certification | Each row of the import table has a test |
| M4 | Contacts and TOFU | Invite format, key pinning, address canonicalization, fingerprint words and QR, key-change warnings | Rotation accepted silently only if identity-signed |
| M5 | Reading | Gmail content script, banner, iframe renderer, per-contact auto-decrypt | Decrypts in place, signature badge correct |
| M6 | Composing | Compose overlay, fail-closed send, no plaintext in Gmail drafts, multi-recipient plus self | Network inspection shows no plaintext leaves |
| M7 | Settings | Full settings UI, presets, export/import, warnings | Every setting wired to behavior and covered by a test |
| M8 | Search index | Encrypted index, side panel, expiry and wipe | Search works and index is unreadable without passphrase |
| M9 | Hardening and release | Independent review of the format, reproducible build, Chrome and Firefox packages, docs | No open high-severity findings |

M1, M2, and M4 are the foundation. If they are right, the Gmail-facing milestones are mostly UI and DOM work — the part most likely to break over time.

## 9. Main risks

1. **Gmail DOM changes** can break reading and composing → selectors isolated in one module, plus a canary test.
2. **Unaudited PQ libraries.** `@noble/post-quantum` is well regarded but young, which is why the hybrid design matters.
3. **Memory hygiene in JavaScript.** Keys can't be reliably zeroed, so the idle timeout and lock are the real controls.
4. **TOFU first-contact gap.** The UI has to make verified and unverified contacts look clearly different.

# Gossip — Specification

Status: **M0 + M1 landed, OpenPGP default engine landed**. Sections are filled in and kept honest as milestones land.

## 1. Product scope

Gossip is a Manifest V3 extension — **Chrome and Firefox first** — that:

1. creates an identity tied to a Gmail address — a standard OpenPGP key by default, with hybrid post-quantum keys available as an opt-in format;
2. encrypts outgoing mail to contacts who have pinned keys, and offers **Decrypt** / **Leave plain** in place on incoming mail;
3. keeps everything local, with no servers, telemetry, or remote code.

**Browser support.** v1 ships for **Chrome and Firefox**, built from one codebase (WXT) against the WebExtension API surface both implement. Edge, Brave, and other Chromium browsers are expected to work as a consequence of supporting Chrome and get verified at M9; **Safari is out of scope** for v1 (different distribution model, no MV3 service-worker parity). Two rules keep the browsers interchangeable:

- **No browser-specific cryptography.** The same message must be byte-identical wherever it is written — the wire format never depends on which browser produced it.
- **No browser-private APIs.** Anything used must be in both Chromium's and Firefox's WebExtension sets, or be feature-detected with a fail-closed path, never silently skipped.

**Out of scope for v1:** attachments, non-Gmail providers, key directory server, mobile.

## 2. Cryptographic profile

Gossip speaks **two formats**, and which one a message goes out in is a choice the user makes, not a property the extension imposes:

- **OpenPGP — the default.** Standard RFC 4880 / RFC 9580 mail produced by `openpgp.js`: readable by gpg, Thunderbird, and every other OpenPGP client, and able to read the mail they write. It is the default because a format that cannot leave Gossip is also a format that cannot bring mail *into* Gossip.
- **The Gossip envelope — opt-in.** Gossip's own suite-tagged wire format (§2.1–§2.4), which has room for the hybrid KEM and ML-DSA signature that OpenPGP does not carry. Post-quantum protection is therefore something a user turns on, per conversation, rather than something every message pays for in interoperability.

Every algorithm below can be both **encrypted with and decrypted from** — nothing is offered that the engine cannot honour. Users choose per message or per profile, and the choice reaches the wire instead of being quietly replaced by whatever the library prefers.

### OpenPGP default: the algorithm set

| Component | Default | Also available |
| --- | --- | --- |
| Key type | Ed25519 + Curve25519 (legacy, gpg-compatible) | NIST P-256/384/521, Brainpool P-256, RSA-2048, RSA-4096; also Ed25519 + X25519 and Ed448 + X448 (modern, **not** readable by gpg 2.4) |
| Symmetric cipher | AES-256 | AES-192, AES-128, Twofish, TripleDES, CAST5, Blowfish |
| Hash | SHA-512 | SHA3-512, SHA-384, SHA-256, SHA3-256, SHA-224, SHA-1, RIPEMD-160, MD5 |
| Compression | none | ZIP, zlib. bzip2 is *readable* but not writable — `openpgp.js` implements decompression only |
| AEAD | off (SEIPD v1) | AES-256-OCB / GCM / EAX (SEIPD v2), opt-in |

IDEA, Camellia-128/192/256, and ChaCha20-Poly1305 are **not** offered: the engine does not implement them, so a message that claims one fails closed with a clear error rather than being half-understood.

Two defaults are chosen for interoperability rather than novelty, and both were verified against gpg 2.4.9:

- **Legacy Curve25519 keys.** gpg 2.4 rejects the RFC 9580 algorithm numbers (27/25, 28/26), so `curve25519Legacy` is the default; the modern types are offered but marked non-interoperable in the UI rather than hidden.
- **No AEAD by default.** `openpgp.js` writes AEAD as a version-6 session-key packet that gpg 2.4 refuses to parse. AEAD is a Gossip↔Gossip and modern-client option, and it is labelled as such.

A Gossip key advertises the **whole** registry in its self-signature, because OpenPGP negotiates against the *recipient's* published preferences — a short default list would silently forbid Twofish, AES-192, or CAST5 for anyone sending to it. Conversely, a cipher a recipient has explicitly declined is refused **by name** rather than downgraded, because their client may not open the result.

### Post-quantum suites (Gossip envelope, opt-in)

Everything is selectable in settings, but each option is a named **suite** with a suite ID in the wire format. Users pick from vetted combinations, not individual primitives.

| Component | Default | Alternatives |
| --- | --- | --- |
| KEM | ML-KEM-768 + X25519 | ML-KEM-1024 + X25519 (paranoid). ML-KEM-512 is **not** offered. |
| Signature | ML-DSA-65 | ML-DSA-87, optional Ed25519 co-signature, SLH-DSA for the identity key only (conservative, big signatures) |
| AEAD | XChaCha20-Poly1305 | AES-256-GCM, AES-256-GCM-SIV |
| KDF | HKDF-SHA-512 | HKDF-SHA3-256 |
| Passphrase KDF | Argon2id (balanced) | Fast, Strong, Paranoid, or custom memory/iterations |
| Padding | 4 KB buckets | None, 1/16/64 KB buckets |

**Always on, never configurable, in both formats:** sign-then-encrypt, key commitment, context binding, fail-closed sending. In the OpenPGP format the context binding rides in a non-critical signature notation (`gossip.context@openpgp.org`) — non-critical so gpg and Thunderbird, which ignore unknown notations, still accept the message; inside the signature's hashed subpackets so it cannot be stripped without invalidating it. Gossip is the party that enforces it.

### 2.1 Suite registry

The Gossip envelope's suite registry. A suite is five component IDs: `kem | sig | aead | kdf | pad`. All five appear in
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

- **Library (envelope):** [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  0.8.0 for ML-KEM, ML-DSA, and SLH-DSA; `@noble/ciphers` 2.5.0 for the AEADs;
  `@noble/curves` 2.5.0 for X25519/Ed25519; `@noble/hashes` 2.5.0 for SHA-2,
  SHA-3, HKDF, and HMAC. All are audited, dependency-free, and run unchanged in
  a service worker.
- **Library (OpenPGP default):** `openpgp.js` 6.3.3. Its algorithm registries
  were mapped empirically rather than from documentation — which is how IDEA,
  Camellia, and ChaCha20-Poly1305 were found to be absent, and how the
  version-6 AEAD packet that gpg 2.4 rejects was found at all. Rewriting a
  key's advertised preferences requires re-signing the self-signature in place
  (`packages/openpgp/src/preferences.ts`), because mutating it without
  re-signing leaves the key failing its own verification.
- **Hybrid KEM:** `ML-KEM + X25519` is composed with noble's `createKitchenSink`
  under the label `gossip-hybrid-v1`, which folds `ss0 || ss1 || ct || pk ||
  label` through HKDF-SHA-512 into one 32-byte shared secret. This is Gossip's
  own composition, not a standard, so it is covered by round-trip, determinism,
  and tamper tests rather than by an external answer file; the ML-KEM and X25519
  halves are covered by NIST's vectors. Hybrid secret keys have two storage
  forms — the root seed noble expands, or the imported-component blob of §4.2 —
  and both decapsulate to byte-identical secrets.
- **Known-answer tests:** `packages/core/test/vectors/kat.json` is generated
  from NIST ACVP/CAVP and RFC vectors by `pnpm vectors`; CI fails if it is
  stale. Provenance and refresh instructions are in
  `packages/core/test/vectors/README.md`.
- **Fuzzing:** `parseEnvelope` and `parseInner` are pure structural parsers that
  may throw only `ParseError`; `test/fuzz-parser.test.ts` drives both with
  fast-check and fails if any other exception escapes.

### 2.5 Identifying a message's format

Before the reading path can decrypt anything it must know which format
it is looking at: the OpenPGP default (`-----BEGIN PGP MESSAGE-----`,
the common case) or a Gossip envelope (`-----BEGIN GOSSIP MESSAGE-----`,
§2.3). `detectMessage` in `@gossip/core` answers that question over raw
message text, and it deliberately does the *least* work that can be
called an answer:

- **Locate, never parse.** It finds the earliest `BEGIN` delimiter of
  either kind and looks for the matching `END` of that same kind after
  it. No base64, no packets, no verification — those belong to the
  parsers of §2.3 and `packages/openpgp`, which run only once a format
  is known. The PGP delimiters are plain text constants in core: core
  has no `openpgp` dependency and gains no PGP knowledge beyond these
  two strings.
- **Three answers, not two.** `encrypted` (a complete block, with the
  exact text and offsets so the caller can lift it out verbatim),
  `truncated` (a `BEGIN` with no matching `END` — the reading path
  warns rather than rendering raw ciphertext as if it were plain), and
  `none`. A message that quotes an old ciphertext *and* contains a
  complete block is `encrypted`: it really is a block, and decrypting
  it is correct.
- **Earliest wins.** If both formats appear, the first `BEGIN` is the
  message's own ciphertext; later ones are quoted history.
- **Errors:** a non-string input is `ParseError` — a caller bug. A
  string of anything at all, hostile or malformed, produces one of the
  three answers and never throws: detection runs over arbitrary
  third-party text on every message the user opens.

## 3. Architecture

```
gossip/
  packages/core        crypto, wire format, keystore interfaces, tests (no DOM)
  packages/openpgp     OpenPGP default-format engine: keygen, preferences, message API
  packages/extension   MV3 background, Gmail content scripts, sandboxed iframes, UI
```

`packages/openpgp` wraps `openpgp.js` behind the same fail-closed error contract as `@gossip/core` (`ParseError` / `CryptoError` / `VerificationError`) and is the only place Gossip's algorithm names become OpenPGP algorithm IDs. It has no DOM dependency and is exercised against a real `gpg` in CI.

The background service worker holds unlocked keys. Content scripts never see key material; they pass ciphertext in and receive plaintext only inside the extension-owned iframe.

Every Gmail DOM selector — reading *and* composing — lives in `packages/extension/src/gmail/selectors.ts` — one file, no exceptions — and a canary test matches each selector against a checked-in synthetic snapshot of Gmail's markup (conversation view and compose dialog) while failing if any selector token appears in any other source file. Compose landmarks are keyed by Gmail's documented stable attributes (`role="dialog"`, `aria-label="To recipients"`, `name="subjectbox"`, `aria-label="Message Body"`, `aria-label^="Send"`) rather than obfuscated classes, and the isolation check tests a valued attribute as its whole clause — the *value* is the Gmail-specific knowledge, while bare names like `role` or `aria-label` are web vocabulary any file may use. Gmail's class names are obfuscated and change without notice (THREAT_MODEL risk #1); when they do, the fix happens in that one file and the canary forces it to happen before anything ships.

The frame boundary is narrow on purpose. The iframe is `sandbox="allow-scripts"` **without** `allow-same-origin`, so it runs at an opaque origin: the content script that created it cannot read back anything the renderer writes, and plaintext exists only inside. Traffic crosses as `postMessage` in exactly two shapes — `gossip-decrypt-request` (ciphertext the content script already read off the page, plus the format from §2.5, plus the message's thread id and Gmail's own subject line: page facts the frame needs to build a §8 index entry, plaintext in the page either way) in, `gossip-decrypt-status` out. The status carries a message id, an outcome, an optional failure reason, and an optional **signature verdict** (`valid`/`invalid`) — a verdict bit, never message content — and, when the frame built one, the message's **sealed** search-index entry: ciphertext under the index key (§8), produced where plaintext exists so only ciphertext ever crosses back. That verdict is the only path by which a badge may become `identity-signed` (§7.5): the content script recomputes the badge from it without ever seeing the plaintext it is about.

Inside the frame, the renderer (`gmail/renderer.ts`) is the only code that touches plaintext. It accepts requests solely from the embedding page's window with a well-formed payload, empties its document before every attempt (a retry can never show stale plaintext), writes the decrypted text with `textContent` into its own body, and answers with the status. Decryptors are injected — `gossipDecryptor` (core's fail-closed envelope) and `pgpDecryptor` (`@gossip/openpgp`) — so no key material lives in the protocol code; the background worker wires the vault's keys in. The same injection carries the index seal key and level: after a successful decrypt the renderer splits the text by the §7.6 rule, applies the §5 level, and seals the §8 entry *inside the frame*, attaching the sealed bytes to the status; with no key injected (the index off or locked) it simply renders, and a message with no thread id gets no entry. A seal failure fails the attempt loudly rather than showing a message the index never saw. A failure renders nothing and posts `status: "failed"`; `signature: "invalid"` appears only when the failure *was* a verification error, because a parse error or an AEAD tag failure proves nothing about signatures and the badge must never claim more than was proven (§7.5).

The content script's entry (`gmail/content.ts`) is two thin steps: `prepareReadingPorts` reads the §5 mode and the remembered thread choices from storage once, up front — so the per-message decision path stays synchronous — and `scanConversation` runs the pipeline over every message root. The `chrome.*` surface appears exactly once, behind `chromeSettingsPort`, so everything above it runs against a fake port in tests.

`gmail/start.ts` is the loop around those steps. It boots once per page — loudly, before anything watches the DOM, so a failed boot fails whole rather than half-working — and then rescans when Gmail's SPA adds a message root: a conversation opened after boot would otherwise stay undecrypted on a page that never reloads. Only an *added message root* triggers a scan; the script's own writes (a banner, a frame) never add one, so the loop cannot feed itself, and a message that already carries a frame is never given a second — one ciphertext, one frame, one plaintext render. The contact lookup answers "unknown sender" until contact pin storage exists, which is the fail-closed side of §7.2: it can cost the verified-contact fast path, never grant it. Disposing stops the observer and detaches every frame listener.

The extension has five entrypoints (`packages/extension/entrypoints/`), all adapters — `background.ts` wires the host to `runtime.onConnect`, `gmail.content.ts` boots the loop above against the live page, `options/` and `sidepanel/` mount their pages, `render/` is the frame's document — with the behavior behind them living in `src/` against structural interfaces so the whole wiring is testable without a browser. Two named runtime ports carry everything between contexts. `gossip:content` relays decrypt statuses from the content script to the worker — one-way, the sealed §8 bytes crossing as plain byte arrays so the message survives both Chrome's JSON serialization and Firefox's `structuredClone` — through a **reconnecting sender**: MV3 stops the worker whenever it idles, so a status arriving after that must find or make a live port rather than disappear, and one that cannot be delivered on either attempt goes to the report sink, never into the void. `gossip:ui` carries request/response pairs between the panel and settings pages and the worker's **host** (`background/host.ts`, which owns the index service): every request carries an id the response must echo, a refusal comes back as data (`ok: false` with its reason — the UI exists to display it), a malformed response rejects the request it names, and a disconnect rejects everything in flight rather than leaving a spinner that never resolves. The worker answers on exactly those two ports; any other port name gets no listener. The renderer's document ships as `render.html`, an *unlisted page* listed in `web_accessible_resources` for `mail.google.com` only — deliberately not a manifest `sandbox.pages` entry, which Firefox drops from the build.

## 4. Importing existing keys

OpenPGP is the default format, so a contact who has only a PGP key is the ordinary case, not an exception: encrypting to them is simply what Gossip does. What is *not* automatic is post-quantum protection for them — their key is RSA or elliptic-curve, so that mail is protected by the default OpenPGP profile and nothing more.

Each import type has a limited role:

| Import | What it can do | Post-quantum? |
| --- | --- | --- |
| Raw ML-KEM / ML-DSA keys (FIPS 203/204 format or seed) | Full use as your Gossip identity or subkeys | Yes |
| X25519 / Ed25519 (raw, PKCS8, OpenSSH, age) | Classical half of the hybrid KEM or co-signature | Hybrid only |
| Your own PGP private key | Your default identity key, and cross-certifies your Gossip identity bundle so contacts who already trust it can verify you | No |
| A contact's PGP public key | Pinned as an identity anchor and usable as a recipient straight away. It can verify their Gossip bundle if they cross-signed it. | No |
| Gossip backup file | Full restore | Yes |

Post-quantum protection for a contact needs their **Gossip** bundle, and a per-contact **offer post-quantum** toggle decides whether Gossip keeps trying the envelope format with them (§4.6). Where only their PGP key is known, the UI shows a permanent **classical only** badge on their mail rather than pretending the toggle changed anything.

Importing a private key into a browser extension widens its exposure, so the UI recommends importing public keys and cross-signing with local tooling where possible.

### 4.1 Address canonicalization — the identity binding

An identity is tied to one *canonical* address, and every spelling of the
mailbox must produce that same canonical form — otherwise a contact who pins
`John.Doe@gmail.com` never recognizes `johndoe@gmail.com`, and the pin fails
open at exactly the wrong moment:

- **Normalize first:** trim, then case-fold the whole address.
- **Gmail rules, `gmail.com` and `googlemail.com` only:** discard everything
  from the first `+` (the sub-address tag — including any dots inside it),
  then remove the remaining dots from the local part, and treat
  `googlemail.com` as `gmail.com`.
- **Any other domain is left alone.** Google Workspace and every other
  provider treat dots as significant; applying the Gmail rule there would
  merge two different mailboxes into one identity, which is the dangerous
  direction of error.
- **Invalid input is rejected (`ParseError`), never repaired.** RFC 5321
  syntax and length limits apply as written.

Key generation binds this way: `generateIdentityKey` canonicalizes the
address it is given and writes the canonical form into the key's user ID, so
the binding cannot be bypassed by an un-canonical spelling. The same
canonical form is the input to `addressBytes` for pins and commitments.

### 4.2 Raw post-quantum keys — seed, secret key, and the hybrid

The first row of the table takes ML-KEM and ML-DSA keys in either FIPS
shape: the **KeyGen seed**
(64 bytes `d || z` for ML-KEM, 32 bytes for ML-DSA) or the full **secret
key** (2400/3168 and 4032/4896 bytes). The parameter set is always given
explicitly — a 64-byte seed does not say whether it belongs to ML-KEM-768 or
ML-KEM-1024 — and only the offered sets exist: ML-KEM-512 and ML-DSA-44 are
not registered (§2.1) and are rejected like any unregistered algorithm,
with `CryptoError`. A wrong length or shape is a `ParseError` that names the
lengths which would have worked; bytes of a *valid* length import even when
they look random, because every byte string of that length is a possible
FIPS key and the standards define no validity check to apply.

An imported ML-DSA key is an ordinary identity key: it signs and verifies
through the same identity context as a generated one, with no parallel code
path.

An imported ML-KEM key becomes the post-quantum half of a **hybrid** key
(§2), composed with an X25519 key — imported (§4.3) or generated. Gossip-generated
hybrid keys store the 32-byte root seed that noble expands into the two
halves; a hybrid key built from imported component keys stores the halves
directly instead:

```
GSCK | version (1) | KEM component id (1) | ML-KEM dk | X25519 sk
```

Both forms derive the same public key (ML-KEM `ek` first, then the X25519
point), produce the same wire format, and decapsulate to byte-identical
shared secrets — the form is a storage detail that dispatches on the magic,
and `test/kemkeys.test.ts` proves the equality against a root-seeded
ciphertext rather than assuming it. A blob carrying the `GSCK` magic with
anything else unexpected — wrong version, wrong component id, wrong length —
is a `ParseError`, and a ciphertext of the wrong length is rejected before
any decapsulation runs.

### 4.3 Classical keys — raw, PKCS8, OpenSSH, age

The second row of the table imports classical keys for two jobs only: the
**X25519 half of a hybrid KEM** (§2, composed with an imported or generated
ML-KEM key as in §4.2) and the optional **Ed25519 co-signature**. The
algorithm is always explicit — a raw 32-byte string does not say whether it
is an X25519 scalar or an Ed25519 seed — and each format is parsed the way
its own specification defines it:

- **raw** — exactly 32 bytes (RFC 7748 scalar / RFC 8032 seed). Ed25519
  additionally accepts the 64-byte `seed || public key` form that some
  libraries export, and only when the embedded public key matches the seed:
  64 bytes that disagree with each other are rejected rather than imported
  as a key that cannot sign.
- **PKCS8** — RFC 8410's fixed 48-byte form, as DER or as PEM
  (`-----BEGIN PRIVATE KEY-----`). The two headers (OID 1.3.101.110 X25519,
  1.3.101.112 Ed25519) are matched byte for byte; an SPKI *public* key and
  an encrypted PKCS#8 block each get a targeted error (the latter naming
  the command that decrypts it), and anything else is `ParseError`. The
  attribute-carrying variant of RFC 8410 §10.3 is deliberately not
  reinterpreted: only the fixed form exists here.
- **OpenSSH** — `openssh-key-v1` files, armored or binary, **unencrypted
  only**, parsed exactly as PROTOCOL.key specifies: the checkints, the
  SSH-agent form of the secret key (64 bytes — seed ‖ public key), the
  comment field, and the sequential padding to the 8-byte boundary (empty
  when the section already lands on it, as real `ssh-keygen` output is).
  Every agreement is verified — file header against embedded public key,
  embedded public key against the stored one and against the one derived
  from the seed — so a file that disagrees with itself, or whose pieces
  agree with each other but not with the math, is rejected. An encrypted
  file is refused with the `ssh-keygen -p` command that converts it, and
  `ssh-rsa` or certificate key types are refused by name. OpenSSH cannot
  write X25519 keys (`ssh-keygen -t x25519` reports "unknown key type"),
  so this format carries Ed25519 only.
- **age** — an X25519 identity (age spec, "The X25519 recipient type"):
  BIP-173 bech32 with HRP `AGE-SECRET-KEY-`, as the bare string or as a
  whole identity file (comment lines ignored, exactly one key per input).
  Mixed case, invalid characters, a bad checksum, and non-canonical padding
  bits are all rejected — two strings that decode to the same key would be a
  malleability, not a convenience.

The capability matrix (which format can carry which algorithm) is checked
before the input is read: `age` and `openssh` name one algorithm each, and
asking for the other is `CryptoError`, like naming an unregistered
algorithm (§4.2). Everything about the *input* is `ParseError`.

Imported keys go straight into the existing paths with no parallel code: an
X25519 secret is the `x25519SecretKey` half of `kemKeyPairFromComponents`
(§4.2), an Ed25519 seed is a co-signing key for `cosign` (§2), and both
derive their public key through the library — so importing a key and
generating from the same bytes produce the same key, which is what the
RFC 7748, RFC 8032, RFC 8410, and age-specification test vectors in
`test/classicalkeys.test.ts` pin down. Real `ssh-keygen` and OpenSSL output
is exercised in `packages/openpgp/test/classical-interop.test.ts`, because
`packages/core` may not spawn processes (AGENTS.md §3).

### 4.4 Your own PGP key — identity import and cross-certification

The third row of the table takes the user's own OpenPGP **private** key and
makes it their default Gossip identity key. It is stricter than a parser,
because the key is becoming the identity everything else hangs off:

- **Private, parseable, and alive.** Malformed armor is `ParseError`; a
  *public* key is refused with a message that says so (paste-the-wrong-block
  is the ordinary mistake here). A **revoked** or **expired** key is refused
  outright — a key that says "do not use me" cannot become an identity, and
  an expired one cannot produce signatures anyone will accept.
- **Bound to the address, canonically.** The requested address is
  canonicalized first (§4.1) and the key must already carry a user ID for
  exactly that mailbox; every user ID on the key is canonicalized the same
  way, so `John.Doe@gmail.com` matches `johndoe@gmail.com`. A mismatch is
  `ParseError` and the message lists what the key *does* carry, so the user
  can see which account it belongs to. Nothing is retyped into place:
  importing someone else's key under your address fails here.
- **Opened, not re-sealed.** An encrypted key needs its passphrase; a
  missing or wrong one is `CryptoError` with one uniform message — the
  answer to "what is the passphrase" is the same either way, and no raw
  library error escapes. The output is armored **without** a passphrase:
  the passphrase only reads the user's existing key, and sealing the result
  at rest is the key vault's job (§5.1), not a second passphrase scheme
  layered into the import.
- **Rewritten to advertise what Gossip can use.** While the key is
  decrypted, the self-signature is re-signed with the full algorithm
  registry (`installFullPreferences` — the same rewrite `generateIdentityKey`
  performs, through the same code), so recipients of this key can be sent
  whatever the user picked instead of openpgp.js's short default list.

**Cross-certification** bridges the two worlds: a contact who already trusts
your PGP key has no way to connect that trust to the new Gossip bundle, so
your PGP key signs a *statement* naming your canonical address and your
bundle's public identity key, and the contact verifies it with the key they
already trust. The statement is one exact encoding:

```
statement = utf8("GossipCrossCertV1") || u32be(len(address)) || utf8(address)
          || bundleIdentityPublicKey
```

The address is canonicalized inside the builder (one mailbox, one
statement), and the length prefix makes the split unambiguous, so no two
(address, key) pairs can produce the same bytes. The signature is detached
and armored, and carries the Gossip context notation (§3, the notation
message context binding uses) with the cross-certification value;
verification **requires** it, so a plain `gpg` signature of the same bytes —
valid as a signature, wrong as a claim — is not a cross-certification.
`verifyCrossCertification` answers **`false`** for every "no" (wrong key,
wrong statement, tampered signature, missing notation), because "not
cross-signed" is a real answer the UI acts on; malformed inputs are still
`ParseError`, and a verification that cannot run at all is still a typed
crypto/verification error. The API signs Gossip statements only — a
statement without the domain separator is refused, so the identity key is
not usable as a general signing oracle through it.

Cross-certification is local and explicit: nothing is published, nothing is
automatic, and the contact's decision stays theirs.

### 4.5 A contact's PGP public key — the identity anchor

The fourth row of the table takes a contact's **public** key and pins it as
their identity anchor. A contact who has only a PGP key is the ordinary
case in Gossip (§4), so this import is deliberately the thin one: the key
goes in exactly as it arrived, and is usable as a recipient straight away —
no conversion, no bundle required, no post-quantum claim made on their
behalf. What the import guarantees is that the anchor *is* an anchor:

- **Public only.** A private block is `ParseError` naming what it is —
  the mistake this catches is a user pasting their own secret key into a
  contact field.
- **Alive.** A revoked or expired key is refused, through the same check
  the identity import (§4.4) runs: mail encrypted to a dead key is mail
  nobody can read. A key whose self-signatures cannot be validated at all
  is `ParseError` too, never a bare library error.
- **Bound to the address.** The pin is the pair *(canonical address, key)*,
  and the key must already carry a user ID for exactly that address —
  matched through the same canonicalization as §4.1, with the same
  "here is what it does carry" refusal as §4.4. A key that does not claim
  the mailbox cannot be pinned to it: an anchor that disagrees with the
  address it anchors is the mismatch the pin exists to prevent.

Verifying whether the contact cross-signed their Gossip bundle is the
§4.4 cross-certification check, and it answers a **boolean**: `true` only
for the exact statement signed by that exact key with the cross-
certification notation, `false` for every "no". Not being cross-signed is
an answer the UI acts on (the permanent **classical only** badge, §4), not
an error, and it never blocks using the key as a recipient.

### 4.6 The per-contact protection policy

Two facts decide how outgoing mail is protected: whether the contact has a
**Gossip identity bundle** (the only thing that can carry post-quantum
protection) and the user's per-contact **offer post-quantum** toggle
(default **on**, §5). `contactProtection` in `@gossip/core` turns them
into exactly one decision — a pure function, no I/O, no key material, no
clock — so the rule is a table rather than a vibe:

| Contact has bundle | Offer toggle | Mode | Badge |
| --- | --- | --- | --- |
| no | on or off | classical | **classical only** (permanent) |
| yes | on | post-quantum | none |
| yes | off | classical | none |

Two invariants hold in both directions:

- **Capability beats preference.** With no bundle the toggle is *not
  consulted* — it is a preference, not a capability — and the answer is
  permanently classical with the badge attached, so no switch can clear
  a badge that marks a real gap. The stronger mode is only ever chosen
  when the contact can actually receive it: this is the fail-closed
  direction.
- **Preference is honoured when capability exists.** Bundle but toggle
  off is classical *by choice* — no badge, because nothing is missing.

Nonsense input is `ParseError`, never a silent coercion: a policy fed a
non-boolean bundle status refuses to decide rather than guessing toward
one mode. The decision itself never fails for any well-typed pair of
booleans — every combination is in the table above.

## 5. Settings

Three presets (**Balanced** default, **Paranoid**, **Custom**) plus a searchable settings page. Anything that weakens security sits under **Advanced** with a warning. A settings export/import lets you move a profile between machines.

| Category | Examples (default in bold) |
| --- | --- |
| Cryptography | **Format: OpenPGP (default) / Gossip envelope**, cipher **AES-256**, hash **SHA-512**, compression **none**, key type **Ed25519 + Curve25519 (legacy)**, AEAD **off**; envelope settings (the suite, with the KDF and padding bucket it selects shown as that suite's properties) appear only when the envelope format is selected |
| Keys and rotation | **Rotation interval 90 days**/30/180/manual, expiry reminder **on** (7 days before due), rotate on key-change event **on** |
| Retired keys | **Kept (default)**, grace period 14 days, auto-burn after N days *(opt-in destruction — see §6)* |
| Contacts and trust | **Auto-accept signed rotations on**, **warn on unverified contacts on**, require verification before sending off *(default off)*, classical fallback **off**, offer post-quantum per contact **on where they have a Gossip bundle** (contacts with only a PGP key show a permanent **classical only** badge) |
| Reading | **Banner per message**/auto-decrypt verified contacts/never auto, remember choice per thread |
| Composing | **Encrypt by default for pinned contacts on, encrypt subject on**, signature on/off, block send on any unpinned recipient on |
| Rendering | **Plain text** / Markdown subset, link handling (inert, confirm-click), no remote content (fixed) |
| Lock and storage | **Idle timeout 15 min**, lock on browser close, passphrase strength minimum, panic wipe |
| Search index | **Off** / subjects only / full body, auto-expire, wipe |
| Appearance | **Banner style, theme, shortcuts, language** |
| Privacy | **Zero logging (default)**, local-only debug logs that never contain plaintext |

**Every value in that table is a closed set with a frozen default and a
fail-closed validator in core** (§7.2): an unknown property or a value
this build does not implement is an error, never a silent clamp back to
the default — a settings page that quietly turned a corrupt rendering
mode into "plain text" would be making a security decision on behalf of
whichever tampering wrote the corrupt value. Absence stays a different
fact from corruption: a *missing* category means "no preference" and the
default applies; a *present but unreadable* one refuses. The rotation,
retention, contacts, reading, composing, and lock slices are the
features' own modules; `rendering`, `appearance`, `privacy`, and the
`search index` knobs are `pagesettings.ts`. Three entries are **fixed
by design, not settings** — no remote content is ever loaded, the
browser always locks on close, and English is the only bundled locale
— so they appear as statements on the page rather than as knobs that
could be turned.

**Presets are structural, not labels.** A profile *is* Balanced or
Paranoid only if its values are exactly those presets' values — the
classifier reads the settings, so a profile cannot claim a preset it
does not carry, and anything else (including a Paranoid with one
field relaxed) is **Custom**. Paranoid strengthens only: it changes
what makes mail harder to weaken — 30-day rotation, no auto-accepted
rotations, verification required before sending, a 5-minute lock, a
7-day index expiry, AEAD on the default format, and the paranoid
envelope suite — and it never changes the format (interoperability
is the user's call, not a preset's) and never turns on retired-key
destruction: destruction stays an explicit opt-in (§6, issue #11).

**An export is a versioned JSON document** (`{"v":1,"settings":{…}}`)
that carries every category. A file this build cannot read — not
JSON, an unknown document property, a version it does not know — is
refused as *input* (`ParseError`); a file whose *values* it must not
act on is refused as *configuration* (`CryptoError`). The two
answers differ on purpose: "wrong file" and "wrong settings" are
different problems, and an export is written only from a profile
that validated — this build never writes a document it would refuse
to read.

**The page itself** renders the eleven categories in the table's
order behind one search box that narrows across all of them —
matching labels, hints, and keywords, so a search for *rotation*
finds the key schedule *and* the contact setting that accepts
rotations. Every control writes through the profile's validator
before the change is handed on: a value that fails validation is
refused with the reason in the status line and the control reverts
to the last good profile, so the page never emits a profile that
does not validate. Entries that weaken the posture sit under their
category's **Advanced**, which opens itself once one of its values
actually differs from the default — a changed weakening setting is
never folded out of sight. The Retired keys category states its
mode in words — *kept (default)* or *auto-burn after N days*
(issue #11) — and when a full-body index and auto-burn are both
configured it carries the conflict warning: burning keys does not
make already-indexed mail unreadable, so the index is wiped next to
the burn. Once auto-burn is armed the category also carries the
manual wipe control beside the timer (§8), and the Search category
carries the same control whenever the page is wired for it.

**Storage is the same document.** The profile the page emits is
persisted as the §5 export document itself — the file you export is
the record storage keeps, one format everywhere — under a single
storage key, validated on read by the same validator the page writes
through. Absence means the frozen default profile; a record present
but unreadable is *refused* (ParseError for a document this build
cannot parse, CryptoError for values it must not act on), never
replaced wholesale by defaults or by an older key, so a corrupted
profile cannot smuggle in a different reading of the mail. The
reader's mode comes from the profile when one exists — the page's
Reading choice is the wire from UI to behavior — and the compose
overlay takes its settings and contact gates from the same loaded
record.

### 5.1 The key vault

Every private key Gossip holds lives in one encrypted-at-rest blob, sealed
under a key derived from the user's passphrase. The blob layout is:

```
vault := header | ciphertext+tag
header := "GSKV"(4) | version(1) | presetId(1) | memoryKiB(4) | iterations(4)
        | parallelism(1) | salt(16) | nonce(24)
```

- **KDF:** Argon2id with the parameters *recorded in the header*, sealed with
  XChaCha20-Poly1305 under a fresh random salt and nonce per seal. The
  header is bound as the AEAD's associated data, so it is authenticated even
  though it is clear.
- **Why the header is clear:** a vault sealed under Paranoid still opens
  after the user switches to Fast, because the opener reads the cost from the
  blob instead of assuming the current setting. Because the header is bound
  (twice over — as associated data, and through the key derivation itself),
  editing it to downgrade the cost fails to open rather than succeeding more
  cheaply.
- **Bounded work:** opening a blob derives with whatever the header claims,
  so the parser enforces the KDF bounds (`memoryKiB ≤ 1 GiB`,
  `iterations ≤ 64`, `parallelism 1..255`) *before* any derivation runs. An
  imported backup cannot demand unbounded work.
- **Records** carry an id, a kind (`identity` / `encryption`), an optional
  canonical address (SPEC §4 — the identity binding input), creation,
  retirement, and burn timestamps, and the secret itself. The retention
  fields are what §6's keep-by-default policy is stored as: a rotated key is
  `retiredAt` set and `burnAt` null until the user explicitly destroys it.
  A burned record keeps its timestamps as a tombstone — so the UI can say
  "burned at T" — but its secret is gone, and `sealVault` refuses every
  other combination (empty secret without `burnAt`, or `burnAt` with a
  secret still present).
- **Errors:** a malformed header or record is a `ParseError`; a wrong
  passphrase or a tampered blob is a `CryptoError`, deliberately the same
  error for both so the opener never becomes an oracle for which part of a
  blob an attacker got right. Records are decoded only after the
  authentication tag passes.
- **Locking:** the vault locks after 15 minutes without activity (validated
  0–24 h in core), and *always* on browser close — unlocked state is never
  written to storage, so it cannot survive the process, and unlocking always
  means re-deriving the key from the passphrase through `openVault` again.
  The lock state is timestamps only; it contains no key material by
  construction, and an unreadable clock locks rather than staying open.
- **Backup:** a backup re-seals the records under the passphrase into a
  `GOSSIP BACKUP` armor block — different delimiters from messages, so a
  backup cannot be decrypted as mail and a captured message cannot be
  offered as a restore file. Restore is armor + `openVault` with the same
  passphrase; there is no other recovery path (THREAT_MODEL). A malformed
  document, a non-vault body, or hostile KDF parameters fail as
  `ParseError` *before* any derivation runs.
- **Panic wipe:** overwriting storage with a fixed 13-byte marker (`GSWP`,
  version, time) destroys the ciphertext that held every key and needs no
  passphrase — panic means there may be no time to type one. The marker is
  structurally incapable of carrying key material, `openVault` refuses it
  with a `ParseError` pointing at the backup path, and a half-written
  marker fails loudly rather than reading as "not wiped".

## 6. Rotation and old private keys

**Schedule** (§5 "Keys and rotation"): a key comes due for rotation 30, **90**
(default), or 180 days after it was created — or on a `manual` schedule, which
never comes due on its own. The expiry reminder fires 7 days before the due
date and keeps firing afterwards, so an overdue key cannot become invisible.
Rotation also fires on a **key-change event** when `rotate-on-key-change` is
set (default on): if the user's own key material is observed to have diverged
from what was last known — a restored backup, a replaced vault, a clone — a
fresh key is rotated in rather than letting the diverged state stand. Both
triggers default on because rotation is non-destructive: the old key is
retired and kept (see below), so an automatic rotation costs a new key and
loses nothing. Invalid schedule settings are rejected in core, not clamped —
an interval that silently parsed as `manual` would mean keys stop rotating.

**Private keys are kept by default; destruction is an explicit user choice** (issue #11).

- **Keep (default):** after you rotate, the old encryption private key stays in the vault, encrypted under your passphrase, so mail already in flight — and mail you haven't read yet — still decrypts.
- **Destroy (opt-in):** the user explicitly chooses auto-burn after N days or burns a retired key manually. Burn is irreversible.

Grace period behavior: in-flight mail encrypted to the pre-rotation key must decrypt for the grace period regardless of mode (minimum 14 days). The floor is enforced in `packages/core`: an auto-burn delay below 14 days (or above 10 years) is rejected with `CryptoError`, not clamped — a destruction timer the user never chose must fail visibly, not quietly become a different one.

**Search-index conflict:** if the local search index stores full bodies, old mail stays readable even after a key is burned. The settings UI says so when both are enabled, and **wipe index** is offered next to **burn keys**.

## 7. Contacts and trust

A contact starts out unknown: the first key that arrives for an address
arrives without context. This section is the machinery that turns
"someone sent me keys once" into something the user can see, compare, and
be warned about when it changes — the invite format, pinning, fingerprint
words and QR, and the rules for a contact's key when it rotates. The TOFU
first-contact gap is a named risk (§10); everything here either closes it
or makes it visible.

### 7.1 Invite format — keys out of band

An invite is how keys are exchanged before any mail exists: shown as a QR
code, read aloud as fingerprint words, pasted into a chat — any channel
that is not Gmail. It carries the sender's canonical address, their
Gossip bundle (identity and hybrid KEM public keys), optionally their PGP
public key, and a self-signature over all of it.

The self-signature is **tamper evidence, not authenticity**: it binds the
fields together, so an invite that was modified in transit fails to parse
as a valid one — but it is made by a key the invite itself carries, so
anyone can produce a valid invite claiming any address. Trust begins when
the receiver pins what they parsed; the invite's job is only to arrive
intact and complete.

Layout, inside the standard armor (§2):

```
invite    = "GSIV" | version(1) = 1 | address | identity | kem | pgp | signature
address   = u32be(len) | utf8 canonical address (§4.1)
identity  = identityAlgId(1) | u32be(len) | identity public key
kem       = kemId(1) | u32be(len) | hybrid KEM public key (§2)
pgp       = u32be(len) | utf8 armored PGP public key — len 0 when not carried
signature = u32be(len) | identity-key signature (§2), over every preceding byte
```

- **Armor:** `-----BEGIN GOSSIP INVITE-----` … `-----END GOSSIP INVITE-----`,
  with distinct delimiters like every other Gossip document (§2): an
  invite cannot be pasted into a composer and decrypted as mail, and a
  captured message cannot be offered as an invite.
- **Identity algorithm IDs:** 1 = ML-DSA-65, 2 = ML-DSA-87,
  3 = SLH-DSA-SHA2-128s, 4 = SLH-DSA-SHAKE-128s — the identity-key set of
  §2. KEM IDs are the §2 KEM registry (1 = ML-KEM-768+X25519,
  2 = ML-KEM-1024+X25519). An ID that names no registered algorithm is
  `CryptoError`, the same rule as §4.2.
- **The address is canonical on the wire** (§4.1): `createInvite`
  canonicalizes whatever spelling it is given, and `parseInvite` rejects
  an address that is not already canonical rather than repairing it — one
  mailbox, one invite.
- **Bounded fields:** the address obeys the §4.1 limits; key lengths are
  checked against the named algorithm's *exact* length before anything is
  verified; and the optional PGP block is capped (64 KiB), so no field can
  drive an unbounded allocation. The PGP block's contents are validated
  where PGP keys are parsed (§4.5), not here — this layer carries it as
  opaque text.
- **Error contract:** structure — magic, version, declared lengths,
  trailing bytes, invalid or non-canonical address — is `ParseError`; a
  well-formed invite whose self-signature does not verify is
  `VerificationError`. `parseInvite` never returns an unverified bundle of
  fields: verification is *part of* parsing, because a parsed-but-
  unverified invite is exactly the object that would get pinned.

Invites are fresh rather than byte-reproducible: the identity signature
carries FIPS 204's hedged randomness, so building the same invite twice
produces two different — equally valid — blocks. What is fixed is the
layout above: every invite contains exactly these fields in this order,
and only the signature bytes differ between builds.

### 7.2 Pinning and rotation acceptance

Every contact is a **pin**: the pair *(canonical address, key material)*,
stored with a `verified` flag that only the user can set — by comparing
fingerprints out of the words/QR display (§7.3). An invite builds a pin;
it never grants one. `receiveInvite` in `@gossip/core` is the one place
that decides what an arriving invite does to a pin, and it returns a
decision rather than performing storage, so the rule is testable as a
table:

| State | Arriving invite | Decision |
| --- | --- | --- |
| no pin | valid | **pin** — first contact is TOFU, `verified: false` |
| pinned | valid, same keys | **unchanged** — a re-send is not an event |
| pinned, same identity key | valid, different keys | **accept** — silent rotation, *only* if signed by the pinned identity key and auto-accept is on |
| pinned | valid, different identity key | **warn** (`identity-changed`) |
| pinned | signature does not verify | **warn** (`not-identity-signed`) |
| pinned | malformed, or an unregistered algorithm | **warn** (`malformed`) |
| pinned | valid rotation, auto-accept **off** | **warn** (`auto-accept-off`) |

- **What makes a rotation silent** is exactly one thing: the arriving
  invite's self-signature verifies under the **pinned** identity key —
  the same key the user already pinned, so the new keys arrive with the
  identity's own signature on them. That is the issue's rule made
  mechanical: *accepted silently only when it carries a valid identity
  signature; otherwise the user gets an explicit warning.*
- **An identity-key change is never silent.** A different identity key
  cannot have been signed by the pinned one through this format, so it
  warns (`identity-changed`) and the user re-verifies from scratch —
  `verified` never survives an identity change.
- **Warnings carry no key material.** Every warn decision returns
  `contact: null`: there is nothing to store, and nothing to pin from an
  invite that failed. The decision never throws for any invite *string* —
  malformed input is a warning, not a crash — but it does throw
  `ParseError` when the caller hands it a pin for a *different* address,
  and `CryptoError` for invalid settings, because those are caller bugs
  that must not be papered over as warnings.
- **`contactFromPgpKey`** builds the other kind of pin — a PGP-only
  contact from the row-4 import (§4.5), `bundle: null` — so both import
  paths land in one record type. A bundle arriving for a PGP-only contact
  warns rather than upgrading silently: there is no pinned identity key
  that could have signed it.

Settings (§5 "Contacts and trust"): **auto-accept signed rotations on**,
**warn on unverified contacts on**, **require verification before
sending off off**, **classical fallback off** — validated in core like
every other security-relevant setting (`CryptoError`, never clamped).

### 7.3 Fingerprint words and QR

Verification needs something the user can *compare*: short enough to
read aloud, exact enough that a different key cannot pass. Gossip uses
two renderings of one number — words to read, a QR code to scan.

**The fingerprint** is `SHA-256("GossipFingerprintV1" ‖ mode ‖ address
‖ key material)`, truncated to its first 16 bytes (128 bits):

- mode `0` (a bundle contact): *key material* is the identity public
  key;
- mode `1` (a PGP-only contact): *key material* is the armored PGP
  public key.

It covers the **address and the identity key only** — deliberately not
the KEM or PGP encryption keys. Those rotate under the pinned identity
signature (§7.2), and `verified` survives such a rotation, so the words
a user compared must survive it too: they answer *who is this*, not
*which key encrypts today*. An identity-key change moves the
fingerprint, which is exactly the event that resets `verified`.

**The words**: each of the 16 fingerprint bytes selects one word from
the fixed 256-word list (8 bits per word, `wordlist.ts`), giving 16
words. The list is sorted, unique, lowercase, and **stable forever** —
any edit would change every existing fingerprint's rendering. Display
is in four groups of four (`word1 word2 word3 word4 · …`) so a reader
can pause; the canonical string is the words separated by single
spaces.

**The QR payload** is one line, no armor:

```
GOSSIPFP1|<canonical address>|<word1> <word2> … <word16>
```

Scanning yields the *address* as well as the words, so a scan can tell
"this is a different person's fingerprint" apart from "this is the
right person with the wrong words" — comparing only the words would
conflate the two. The version prefix means a future format change is a
parse error, not a silent misread.

- **Error contract:** structure — prefix, field count, word count,
  unknown word, non-canonical address — is `ParseError`. Comparing is
  not parsing: `fingerprintMatches` returns a boolean and never claims
  a mismatch is malformed input. A fuzzed string can only ever produce
  `ParseError` from the parser.
- **Not a secret:** the fingerprint is derived from public keys; it is
  safe to display, scan, and read aloud. It authenticates nothing on
  its own — it is the thing the *user* compares out of band, which is
  what turns TOFU into verification.

### 7.4 Verification at send time

Two §5 settings act when the user is about to send — **warn on
unverified contacts** and **require verification before sending** — and
one decides what happens when a bundle cannot be used — **classical
fallback**. They are decisions, not side effects, so they are functions
in core that the compose path calls and the tests walk:

**`verificationGate(contact, settings)`** → `{ warnUnverified, blocked }`:

| Contact | warn on unverified | require verification | Result |
| --- | --- | --- | --- |
| verified | any | any | no warning, never blocked |
| unverified | on | off | `warnUnverified` |
| unverified | off | off | silent |
| unverified | on | on | `warnUnverified` **and** `blocked` |
| unverified | off | on | `blocked` |

`blocked` means the compose path refuses to send until the user
verifies the fingerprint out of band (§7.3) — it is a *setting*, off by
default, so the fail-closed default here is the warning, not the wall.
A verified contact is never warned about and never blocked, whatever
the settings say: verification is the thing the settings are asking
for.

**`sendProtection(input)`** decides the format, extending §4.6 with the
two facts it does not know — whether the bundle is *usable* (its KEM id
is registered and its keys are the right length) and whether the user
allows a **classical fallback**:

| Bundle | offer PQ | bundle usable | fallback | Result |
| --- | --- | --- | --- | --- |
| none | — | — | — | `send` classical + `classical-only` badge (capability, §4.6) |
| yes | off | — | — | `send` classical, no badge (choice, §4.6) |
| yes | on | yes | — | `send` post-quantum |
| yes | on | no | **off** (default) | **`refuse`** — `bundle-unusable` |
| yes | on | no | on | `send` classical, **`downgraded: true`** |

- **No silent downgrade, ever.** With the fallback off (default), an
  unusable bundle refuses the send — the compose path fails closed with
  an error naming the recipient, exactly as §2 demands of a
  substitution. With the fallback on, the send goes classical *and*
  reports `downgraded: true`, which the UI must show: the user turned
  this on, but the message still changed format, and a change of format
  is never invisible (AGENTS §7: never downgrade silently).
- **`refuse` carries the badge too**, so the UI can explain *why* —
  this contact is classical-capable only — rather than showing a
  generic failure.
- **Capability vs choice vs failure stay distinct**: the first row is
  "they can only receive classical" (badge, no downgrade flag), the
  second is "the user chose classical" (no badge), the last two are
  "the bundle we pinned stopped working" (refuse or flagged
  downgrade). Collapsing any two of these would either hide a real
  failure or cry wolf on a normal PGP contact.

Settings validation is unchanged (§7.2): an invalid setting is
`CryptoError`, never clamped — a gate reading garbage must not open.

### 7.5 Reading a message: banner decisions and the signature badge

Every encrypted message the user opens produces two decisions: *do I
decrypt this now, or ask?* and *what does the user need to see about
who sent it?* Both are pure functions in core (`reading.ts`), so the
content script only renders what they answer.

**`readingDecision(input)`** — the §5 Reading setting, the remembered
per-thread choice, and the sender's verification state:

| mode | thread choice | contact verified | action | reason |
| --- | --- | --- | --- | --- |
| `never` | any | any | `leave-plain` | `mode-never` |
| `banner` | `decrypt` | any | `auto-decrypt` | `thread-choice` |
| `banner` | `plain` | any | `leave-plain` | `thread-choice` |
| `banner` | none | any | `show-banner` | `mode-banner` |
| `auto-verified` | `decrypt` | any | `auto-decrypt` | `thread-choice` |
| `auto-verified` | `plain` | any | `leave-plain` | `thread-choice` |
| `auto-verified` | none | yes | `auto-decrypt` | `verified-contact` |
| `auto-verified` | none | no | `show-banner` | `unverified-contact` |

- **The three modes** (§5 "Reading"): `banner` (default) asks on every
  message; `auto-verified` decrypts verified contacts on its own and
  asks about everyone else; `never` is a kill switch — Gossip neither
  decrypts nor offers to, and the message is left exactly as Gmail
  rendered it.
- **`never` beats a remembered thread choice.** A click from last week
  must not override a switch the user threw this week; everywhere
  else, the thread choice wins over the mode, which is what "remember
  choice per thread" means.
- **A corrupt remembered choice is never "decrypt".** Storage that
  holds a value which is not one of the two names is treated as *no*
  memory: the worst case is the banner reappearing. No corrupted byte
  can cause an automatic decrypt.
- **`show-banner`** renders the Decrypt / Leave plain actions;
  **`auto-decrypt`** renders plaintext straight into the sandboxed
  iframe (§3 — the content script never sees it); **`leave-plain`**
  touches nothing.
- **The frame renders the message, not the encoding.** A plaintext
  that is the §7.6 versioned payload shows as the subject line, a
  blank line, and the body, with line breaks preserved in the frame;
  mail from other OpenPGP clients — and any payload shape this build
  does not know, a future version included — renders raw, exactly as
  it arrived. The decode is display-only and fail-safe: not exactly
  right degrades to the whole raw message, never to a partial read,
  never to a default.
- An unknown *mode* is `CryptoError` (§7.2): a security setting is
  refused, never defaulted into a permissive answer.
- **Persistence** (`settings.ts` in the extension): the mode and the
  per-thread choices live in extension storage behind a synchronous
  cache. An *absent* mode is the §5 default (`banner`); a
  *present-but-corrupt* one is `CryptoError` — absence and corruption
  are different facts, and clamping the second to the first would
  hide tampering behind a lucky default. Thread choices are written
  through memory and storage: a failed write keeps the click for the
  current page load and reports the error, so a lost write fails
  toward the banner reappearing next load, never toward an automatic
  decrypt. Stored choice values that are not exactly `decrypt` or
  `plain` are dropped on load — corrupt memory is no memory.

**`signatureBadge(input)`** — what the user is owed next to the
message:

| bundle | signature | contact verified | badge |
| --- | --- | --- | --- |
| no | any | any | `classical-only` |
| yes | valid | yes | `identity-signed` |
| yes | valid | no | `unverified` |
| yes | invalid or absent | any | `unverified` |

- **`classical-only` is permanent** (§4.6): a contact with no Gossip
  bundle sends mail that can never carry a Gossip identity signature —
  no setting clears it, and no signature state changes it.
- **A valid signature from a not-yet-verified contact is still
  `unverified`.** The signature proves the message was made by the key
  in the pin; it cannot prove the pin is the right person. That proof
  is the user comparing words (§7.3), and until they do, the badge
  says so — this is the TOFU gap made visible rather than closed.
- **The badge never claims more than was proven**: a missing or
  failed signature is `unverified`, never a silent pass.

### 7.6 Compose: settings, format choice, fail-closed send

The compose overlay's job is narrow: produce ciphertext for Gmail's
fields and never let plaintext reach a draft or the network. Every
decision it makes is a pure function in core (`composesettings.ts`,
`composepolicy.ts`), so the tables below are the implementation.

**Compose settings** — defaults frozen, unknown values refused
(`CryptoError`, §7.2; never clamped):

| Setting | Default | Meaning |
| --- | --- | --- |
| `encryptSubject` | **on** | The subject is folded into the encrypted payload; Gmail's subject field is never handed plaintext |
| `signature` | **on** | Sign the message — see the always-on rule below |
| `encryptByDefault` | **on** | Pinned recipients get encryption offered by default |
| `blockUnpinned` | **on** | Any recipient Gossip has no pin for blocks the send |

- **The overlay only ever sends ciphertext.** Plaintext lives in
  overlay state while the user types; Gmail's body and subject fields
  receive ciphertext or nothing, and an abandoned compose leaves
  nothing behind (deliverable: *no plaintext in Gmail drafts*). A
  message the user chooses *not* to encrypt is not a Gossip send —
  the overlay declines and the user is back in Gmail's own compose,
  outside this path. There is no plaintext fallback *through Gossip*,
  silent or otherwise.
- **The overlay enforces that mechanically, not by convention.**
  On mount it locks Gmail's own fields (body non-editable, subject
  read-only) so plaintext cannot be typed into anything Gmail would
  autosave as a draft, and `dispose()` restores them for the
  decline hand-back. Recipients are read only from committed chips
  *inside the compose dialog* — never from the free-text field — and
  a chip with no readable address blocks the send rather than
  dropping a person Gmail will still mail. The rendered status is
  built from the decision alone (addresses, modes, badges, picks,
  refusals) and never contains subject or body text. The send order
  is fixed: encrypt first, then write ciphertext into Gmail's
  fields, then hand the window to Gmail — an encryptor failure
  leaves the fields empty and shows the reason; the hand-off runs
  only after the fields already hold ciphertext.
- **Sign-then-encrypt is unconditional (§2).** The `signature` toggle
  exists in the interface, but the gate refuses
  `signature: false` + encryption with `CryptoError` — an encrypted
  message Gossip sends is always signed, and no setting produces an
  unsigned encrypted message.
- **The payload is versioned and strict.** What the envelope wraps is
  UTF-8 JSON `{"v":1,"subject":…,"body":…}`; `subject` is present
  only when `encryptSubject` folded it in. Decoding refuses anything
  else with `ParseError` — wrong version, missing or non-string body,
  wrong-typed subject, or any property this build does not know —
  because a payload that cannot be read *exactly* is not a message
  (§7.2). With the subject toggle off, the subject never enters the
  payload or the ciphertext: it travels as plaintext only in the
  subject line the user chose to leave plain, and the compose UI must
  show that choice. The overlay owns both fields until send and never
  writes the body — or the subject — into Gmail's draft, so Gossip
  itself never creates a plaintext draft.
- **`sealCompose` wraps one message key for every resolved recipient**
  (§2.2 `recipientKeys`): the key count must equal the decision's
  recipient rows, or the seal is refused by count — a row without a
  wrap would be a recipient who silently cannot read the mail. A
  decision that chose OpenPGP is refused with an error naming
  `@gossip/openpgp`: sealing a format the decision did not choose is
  the same substitution §7.6 forbids for algorithms.
- **Both formats wrap the same payload, and both are signed before
  they are encrypted.** The `gossip` format wraps the payload bytes
  in the envelope (`sealCompose`); the `openpgp` format encrypts the
  *same* bytes as a standard OpenPGP message to every row's
  published key — self included — signed with the sender's own
  OpenPGP key, so a recipient's own client opens Gossip's default
  format exactly like any other OpenPGP mail. Key material is checked
  per row against the *chosen* format before anything is written: a
  row without a usable key for that format (no Gossip bundle, or no
  published OpenPGP key) refuses the send with an error naming the
  address, and a request whose format is not the decision's format is
  refused as the substitution above. No signing key for the chosen
  format refuses too — §2's sign-then-encrypt rule means an
  encrypted message Gossip sends is signed, or it is not sent.
- **The format of a message is the strongest every recipient can
  open.** Per recipient, §7.4's `sendProtection` answers; then:
  any recipient's `refuse` refuses the *whole* send, naming that
  recipient and the reason; if every recipient would get the
  post-quantum envelope, that is the format; otherwise the message
  goes OpenPGP, with `downgraded: true` whenever *some external
  recipient* individually could have had the envelope (a group
  forcing a recipient's format down is shown, never silent), and no
  flag when nobody in the group could use it anyway (all
  classical-only or classical by choice). **Self is excluded from the
  downgrade flag** — the sender chose the group, and their own
  capability is not a loss the flag reports — but not from the format
  vote: a self-copy that cannot be opened is still a failed send.
  Per-recipient rows report what that recipient *actually gets* (the
  message's format), not their individual vote — the vote decides
  the format, the row describes the wire.
- **No silent algorithm substitution.** The per-format algorithm
  picks come from the §2 registries only. A recipient whose published
  preferences cannot accept the chosen cipher produces an error
  *naming the recipient and the cipher* before anything is written —
  the pick is refused, never replaced.
- **Self-copy is a recipient.** The sender's own address is appended
  to every send with the sender's own key material, so the sent copy
  is one the sender can open — one ciphertext, every recipient's key
  wrapped (§2.2), self included.
- **`blockUnpinned` is the fail-closed default**: a recipient with
  no pin refuses the send *before* any encryption runs, with an error
  naming the address. Turning it off re-enables sends to unpinned
  recipients, and §7.4's verification gate still warns or blocks per
  its own settings — the two settings answer different questions.

## 8. Local search index (opt-in)

Gmail's DOM only exposes messages you open, so the index fills as you read mail. A background crawl would need the Gmail API, which is out of scope for v1. The index lives in IndexedDB, encrypted under a key derived from your passphrase, with a side panel for search. Results link back to the Gmail thread.

**Encrypted at rest, one seal per entry.** A header record holds a
fresh random salt and the Argon2id cost parameters as plain JSON —
the header is not secret, it is the *input* to the KDF, and an
attacker holding it still has to run Argon2id over a guessed
passphrase. The key is derived from the passphrase with that salt
and a fixed personalization context (`gossip.search-index.v1`):
**domain separation**, so the same passphrase that opens the vault
derives an unrelated index key and vice versa. Every entry is sealed
on its own — `GSIX | version | nonce | ciphertext+tag`,
XChaCha20-Poly1305, with the store's salt bound into the tag as
associated data. An entry grafted from another store, edited,
truncated, or reordered fails the check. The judging property of
the milestone follows directly: **the raw bytes in IndexedDB
contain no plaintext** — subject, body, and thread id exist only as
ciphertext, so stealing the database file yields nothing without
the passphrase.

**Errors keep their lanes** (§4's contract, applied here): a blob
this format does not recognize — wrong magic, version, or length —
is `ParseError`; a blob that is well-formed but does not open is
`CryptoError`, and wrong passphrase, wrong store, and tampered bytes
deliberately give the *same* answer, so the index never becomes an
oracle for "was that the right password?".

**The store refuses before it writes.** Argon2id produces a key for
*any* passphrase, so nothing at derivation time distinguishes a typo
from the real one — opening an existing store with a typo would
otherwise let new entries be sealed under a key the real passphrase
cannot open, silently losing them. Every store therefore carries a
**verification probe**: one blob sealed under the store's key and
written *before* the header, opened on every `openSearchIndex` —
wrong passphrase and tampered probe are the same refusal, raised
before a single record can be written. One entry per thread:
re-reading a message replaces its entry, so fill-as-you-read cannot
grow duplicates. Search opens every blob it reads and **fails
loudly on the first one that will not open** — a partial result list
would read as "these are all the hits". Closing the index zeroes
the derived key; every later operation refuses.

**Filling: plaintext never leaves the frame.** The content script
reads ciphertext off the page and hands it to the sandboxed frame
(§3); the frame is where plaintext exists, so the frame is where
the index entry is *built* — it splits the decrypted text by the
§7.6 rule the renderer already uses (payload subject and body when
the plaintext is a payload, otherwise the whole text as body with
Gmail's own Subject header beside it — which is plaintext in the
page anyway), applies the §5 level *before* sealing (`subjects`
stores `body: null`, `off` builds no entry at all), seals the entry,
and hands only the sealed bytes back across the boundary. The
background's status consumer carries those bytes to the index
service, which re-opens them under the store's own key and checks
them against the thread and the level *before* the port sees
anything: bytes that will not open, were sealed for a different
thread, or carry a body the level forbids are refused at the write,
and that refusal propagates — swallowing it would leave the user
believing a message is indexed that never landed. A message with no
thread id is not indexed at all: §8 hits link back to a thread, and
a hit that cannot be opened is not a hit. A message read while the
index is off or locked is rendered but not indexed — and so is one
whose status arrives after a `lock`: the frame seals only what the
background has armed it to seal, and once the key is gone the
plaintext died with the frame, so there is nothing left to seal
later. The background worker holds the
**index service**: locked by default, `unlock` all-or-nothing (a
wrong passphrase leaves it locked, never half-open with a key that
cannot read what it writes), `lock` zeroes the key, and every
operation while locked refuses. The service owns the store because
MV3's worker owns extension-origin IndexedDB — a content script's
IndexedDB would be gmail.com's, which is where the raw store must
never live. The wire from the content script is the port of §3: the
worker parses the status, then **re-reads the §5 level from storage
for that status** — the level in force when the status arrives is
the level that decides the write, so tightening it between the seal
and the arrival refuses the entry rather than storing what the
current setting forbids, and loosening it does not retroactively
upgrade one. A refusal with a port to answer on lands in the report
sink; a refusal on the direct path throws. Neither is a silent
skip — only `off` and locked skip, on purpose.

**Levels are physical, not promised.** At *subjects only* the entry
is stored with `body: null` — no body is written for a later bug to
leak, rather than written and merely not searched. Each entry
carries its `indexedAt` stamp; auto-expiry (§5 Search settings)
deletes entries past the window and never touches the mail itself.
Manual wipe deletes every indexed entry — the KDF header and
verification probe are not indexed data and stay, so the same
passphrase still governs whatever is indexed next. The settings page
offers the
control only where a handler is wired for it — in the Search
category whenever it is, and beside the auto-burn controls in
Retired keys once those are armed — and the handler travels over the
UI port to the worker's service (the page never touches the store
itself), reports the outcome in the
status line like every other action (a refusal never reads as a
success), and renders no button at all without a handler: a control
that cannot act is worse than none. When a full-body index and
auto-burn are both configured, the §5 conflict warning points at
this same control: burning keys does not make already-indexed mail
unreadable, so wipe the index when you burn.

**The side panel is a window, not a vault.** It is a search box
over the background's index service: the panel holds no key, opens
nothing, and never touches IndexedDB — results arrive from the
background already opened under the store's key, and a locked index
surfaces as a *failed* search carrying its reason, never as "no
matches". Each query travels over the UI port with a request id, the
§5 expiry window **re-read from storage for that query** (a change
takes effect on the next keystroke, not the next page load), and
the panel's clock — the answer matching the id is the only one
rendered, and a disconnect fails the search visibly instead of
leaving it pending forever. Each hit is a link whose fragment is Gmail's own
`#inbox/<threadId>`; the wiring behind it navigates the open Gmail
tab, because a side panel document cannot navigate another
document. Subjects and bodies are mail-controlled text and are
written into the panel as text only — a subject can never become an
element — and a response from an older keystroke is dropped rather
than rendered over a newer query's results.

## 9. Milestones

| # | Milestone | Deliverables | Done when |
| --- | --- | --- | --- |
| M0 | Foundations | Repo, monorepo tooling, CI, license, THREAT_MODEL.md, SPEC.md skeleton | CI green on an empty build |
| M1 | Core crypto | Hybrid KEM, signatures, AEAD, key commitment, padding, armor format, suites | NIST known-answer tests pass, round-trip and tamper tests pass, fuzzed parser |
| M2 | Keystore and identity | Key generation, passphrase wrapping, rotation, retention modes, encrypted backup | Rotate, lock/unlock, and restore all tested |
| M3 | Import | Raw PQ keys, X25519/Ed25519, own PGP private key, contact PGP public keys, cross-certification | Each row of the import table has a test |
| M4 | Contacts and TOFU | Invite format, key pinning, address canonicalization, fingerprint words and QR, key-change warnings | Rotation accepted silently only if identity-signed |
| M5 | Reading | Gmail content script, banner, iframe renderer, per-contact auto-decrypt | Decrypts in place, signature badge correct |
| M6 | Composing | Compose overlay, fail-closed send, no plaintext in Gmail drafts, multi-recipient plus self | Network inspection shows no plaintext leaves |
| M7 | Settings | Full settings UI, presets, export/import, warnings | Every setting wired to behavior and covered by a test |
| M8 | Search index | Encrypted index, side panel, expiry and wipe | Search works and index is unreadable without passphrase |
| M9 | Hardening and release | Independent review of the format, reproducible build, Chrome and Firefox packages, docs | No open high-severity findings |

M1, M2, and M4 are the foundation. If they are right, the Gmail-facing milestones are mostly UI and DOM work — the part most likely to break over time.

**Landed ahead of schedule:** the OpenPGP default-format engine (`packages/openpgp`) shipped as its own issue (#12) rather than waiting for M3, because M3's import work and the M5/M6 mail paths both stand on it. Its gate is the same four commands plus a real-`gpg` interoperability suite.

## 10. Main risks

1. **Gmail DOM changes** can break reading and composing → selectors isolated in one module, plus a canary test.
2. **Unaudited PQ libraries.** `@noble/post-quantum` is well regarded but young, which is why the hybrid design matters.
3. **Memory hygiene in JavaScript.** Keys can't be reliably zeroed, so the idle timeout and lock are the real controls.
4. **TOFU first-contact gap.** The UI has to make verified and unverified contacts look clearly different.

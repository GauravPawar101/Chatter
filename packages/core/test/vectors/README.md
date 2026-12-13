# Test vectors

`kat.json` is the fixture every known-answer test in this package reads. It is
**generated — do not edit it by hand.** `kat.json.sha256` is its committed
digest.

```bash
pnpm vectors          # regenerate kat.json and kat.json.sha256
pnpm vectors:check    # fail if kat.json is stale or its digest has drifted
```

`vectors:check` rebuilds from `raw/` when those inputs are present, so on a
developer machine it catches a real staleness. In CI `raw/` is not checked out,
so it verifies `kat.json` against the committed digest instead — which still
forces any change to the fixture to be a deliberate edit of two files.

## Provenance

| Section | Source | Licence |
| --- | --- | --- |
| `mlKem` | NIST ACVP, `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` (FIPS 203) | Public domain (US Government work) |
| `mlDsa` | NIST ACVP, `ML-DSA-keyGen/sigGen/sigVer-FIPS204` (FIPS 204) | Public domain (US Government work) |
| `hkdf` | NIST ACVP, `KDA-HKDF-Sp800-56Cr1` (SP 800-56Cr1) | Public domain (US Government work) |
| `sha` | NIST ACVP, `SHA2-512-1.0` and `SHA3-256-2.0` (FIPS 180-4 / FIPS 202) | Public domain (US Government work) |
| `aesGcm256` | NIST CAVP `gcmEncryptExtIV256.rsp` / `gcmDecrypt256.rsp` (SP 800-38D) | Public domain (US Government work) |
| `aesGcmSiv256` | RFC 8452 Appendix C.2 | IETF Trust (BSD-style, RFC 5378 §4) |
| `xchacha20Poly1305` | `draft-irtf-cfrg-xchacha` Appendix A.1 | IETF Trust (BSD-style, RFC 5378 §4) |
| `argon2id` | RFC 9106 §5.3 (Argon2id test vector) | IETF Trust (BSD-style, RFC 5378 §4) |

ACVP vectors live at
`https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files`.
CAVP block-cipher vectors are published with the
[GCMVS](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program/CAVP-TESTING-BLOCK-CIPHER-MODES).

## Refreshing the raw inputs

`raw/` and `rfc/` are not committed — together they are about 30 MB, of which
almost all is test cases Gossip does not use. Re-fetch them before regenerating:

```bash
cd packages/core/test/vectors
mkdir -p raw rfc
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
for d in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 \
         ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204 \
         KDA-HKDF-Sp800-56Cr1 SHA2-512-1.0 SHA3-256-2.0 \
         ACVP-AES-GCM-1.0 ACVP-AES-GCM-SIV-1.0; do
  for f in prompt.json expectedResults.json; do
    curl -fsSL "$base/$d/$f" -o "raw/${d}_${f}"
  done
done

curl -fsSL "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip" -o /tmp/gcm.zip
unzip -o -q /tmp/gcm.zip -d /tmp/gcm
cp /tmp/gcm/gcmEncryptExtIV256.rsp /tmp/gcm/gcmDecrypt256.rsp raw/

curl -fsSL https://www.rfc-editor.org/rfc/rfc8452.txt -o rfc/rfc8452.txt
curl -fsSL https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt -o rfc/xchacha-draft.txt
curl -fsSL https://www.rfc-editor.org/rfc/rfc9106.txt -o rfc/rfc9106.txt

node ../../../../scripts/build-kat.mjs   # or, from the repo root: pnpm vectors
```

## What is deliberately *not* here

- **ML-KEM-512 and ML-DSA-44.** Gossip never offers them (SPEC.md §2), so
  pinning them in a fixture would only suggest they are supported.
- **The hybrid KEM's own vectors.** `ML-KEM + X25519` under the
  `gossip-hybrid-v1` label is Gossip's construction, not a standard, so there is
  no external answer file for it. It is covered by round-trip, determinism, and
  tamper tests instead, and the component ML-KEM and X25519 halves are covered
  by the NIST vectors here.

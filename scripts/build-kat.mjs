#!/usr/bin/env node
/**
 * Builds `packages/core/test/vectors/kat.json` from upstream known-answer
 * vectors.
 *
 * The raw inputs are large (the ACVP HKDF prompt alone is 8 MB) and are not
 * committed; this script normalises them down to only the parameter sets and
 * groups Gossip actually uses, so the committed file stays reviewable and the
 * provenance of every byte in it stays one command away.
 *
 * Usage:
 *   pnpm vectors          # regenerate kat.json + kat.json.sha256 from raw/
 *   pnpm vectors:check    # fail if kat.json is stale or does not match its digest
 *
 * `--check` rebuilds from `raw/` when those inputs are present (a developer
 * machine) and otherwise only verifies the committed digest (CI, where `raw/`
 * is not checked out). See `packages/core/test/vectors/README.md`.
 */

import fs from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const VECTORS = path.join(REPO, "packages/core", "test", "vectors");
const RAW = path.join(VECTORS, "raw");
const RFC = path.join(VECTORS, "rfc");
const OUT = path.join(VECTORS, "kat.json");

/** Parameter sets Gossip offers. ML-KEM-512 and ML-DSA-44 are excluded. */
const KEM_SETS = ["ML-KEM-768", "ML-KEM-1024"];
const DSA_SETS = ["ML-DSA-65", "ML-DSA-87"];

/** Per-group cap so one huge ACVP group cannot dominate the output. */
const CAP = 10;

const lc = (value) => String(value ?? "").toLowerCase();
const readJson = (name) =>
  JSON.parse(fs.readFileSync(path.join(RAW, name), "utf8"));

/**
 * Keep at most `perBucket` items from each bucket, in round-robin order of
 * appearance.
 *
 * Taking "the first N" from ACVP would sample one parameter set and one test
 * shape; taking from every bucket means each suite component gets the same
 * coverage while the fixture stays a few hundred kilobytes.
 */
function sampleBuckets(items, bucketOf, perBucket) {
  const buckets = new Map();
  for (const item of items) {
    const key = bucketOf(item);
    const list = buckets.get(key);
    if (list === undefined) buckets.set(key, [item]);
    else list.push(item);
  }
  const out = [];
  for (const list of buckets.values()) out.push(...list.slice(0, perBucket));
  return out;
}

/** Pair prompt and expected test groups by `tgId`, and tests by `tcId`. */
function pairGroups(prompt, expected) {
  const expectedById = new Map(expected.testGroups.map((g) => [g.tgId, g]));
  const pairs = [];
  for (const group of prompt.testGroups) {
    const eg = expectedById.get(group.tgId);
    if (eg === undefined) continue;
    const expectedByIdTest = new Map(eg.tests.map((t) => [t.tcId, t]));
    pairs.push({ group, expectedByIdTest });
  }
  return pairs;
}

// ---------------------------------------------------------------- ML-KEM

function buildMlKem() {
  const keyGen = [];
  const encap = [];
  const decap = [];

  for (const { group, expectedByIdTest } of pairGroups(
    readJson("ML-KEM-keyGen-FIPS203_prompt.json"),
    readJson("ML-KEM-keyGen-FIPS203_expectedResults.json"),
  )) {
    if (!KEM_SETS.includes(group.parameterSet)) continue;
    for (const test of group.tests.slice(0, CAP)) {
      const expected = expectedByIdTest.get(test.tcId);
      if (expected === undefined) continue;
      keyGen.push({
        set: group.parameterSet,
        d: lc(test.d),
        z: lc(test.z),
        ek: lc(expected.ek),
        dk: lc(expected.dk),
      });
    }
  }

  for (const { group, expectedByIdTest } of pairGroups(
    readJson("ML-KEM-encapDecap-FIPS203_prompt.json"),
    readJson("ML-KEM-encapDecap-FIPS203_expectedResults.json"),
  )) {
    if (!KEM_SETS.includes(group.parameterSet)) continue;
    for (const test of group.tests.slice(0, CAP)) {
      const expected = expectedByIdTest.get(test.tcId);
      if (expected === undefined) continue;
      if (group.function === "encapsulation") {
        encap.push({
          set: group.parameterSet,
          ek: lc(test.ek),
          m: lc(test.m),
          c: lc(expected.c),
          k: lc(expected.k),
        });
      } else if (group.function === "decapsulation") {
        decap.push({
          set: group.parameterSet,
          dk: lc(test.dk),
          c: lc(test.c),
          k: lc(expected.k),
        });
      }
    }
  }

  return {
    keyGen: sampleBuckets(keyGen, (v) => v.set, 3),
    encap: sampleBuckets(encap, (v) => v.set, 3),
    decap: sampleBuckets(decap, (v) => v.set, 3),
  };
}

// ---------------------------------------------------------------- ML-DSA

function buildMlDsa() {
  const keyGen = [];
  const sigGen = [];
  const sigVer = [];

  for (const { group, expectedByIdTest } of pairGroups(
    readJson("ML-DSA-keyGen-FIPS204_prompt.json"),
    readJson("ML-DSA-keyGen-FIPS204_expectedResults.json"),
  )) {
    if (!DSA_SETS.includes(group.parameterSet)) continue;
    for (const test of group.tests.slice(0, CAP)) {
      const expected = expectedByIdTest.get(test.tcId);
      if (expected === undefined) continue;
      keyGen.push({
        set: group.parameterSet,
        seed: lc(test.seed),
        pk: lc(expected.pk),
        sk: lc(expected.sk),
      });
    }
  }

  for (const { group, expectedByIdTest } of pairGroups(
    readJson("ML-DSA-sigGen-FIPS204_prompt.json"),
    readJson("ML-DSA-sigGen-FIPS204_expectedResults.json"),
  )) {
    if (!DSA_SETS.includes(group.parameterSet)) continue;
    if (group.signatureInterface !== "external") continue;
    if (group.preHash !== "pure") continue;
    for (const test of group.tests.slice(0, CAP)) {
      const expected = expectedByIdTest.get(test.tcId);
      if (expected === undefined) continue;
      sigGen.push({
        set: group.parameterSet,
        deterministic: group.deterministic === true,
        message: lc(test.message),
        sk: lc(test.sk),
        context: lc(test.context),
        // Hedged groups carry the32-byte `rnd` that deterministic groups lack.
        rnd: test.rnd === undefined ? null : lc(test.rnd),
        signature: lc(expected.signature),
      });
    }
  }

  for (const { group, expectedByIdTest } of pairGroups(
    readJson("ML-DSA-sigVer-FIPS204_prompt.json"),
    readJson("ML-DSA-sigVer-FIPS204_expectedResults.json"),
  )) {
    if (!DSA_SETS.includes(group.parameterSet)) continue;
    if (group.signatureInterface !== "external") continue;
    if (group.preHash !== "pure") continue;
    for (const test of group.tests.slice(0, CAP)) {
      const expected = expectedByIdTest.get(test.tcId);
      if (expected === undefined) continue;
      sigVer.push({
        set: group.parameterSet,
        message: lc(test.message),
        pk: lc(test.pk),
        context: lc(test.context),
        signature: lc(test.signature),
        valid: expected.testPassed === true,
      });
    }
  }

  return {
    keyGen: sampleBuckets(keyGen, (v) => v.set, 2),
    // One per (parameter set, signing mode) so both ML-DSA-65/87 and both the
    // deterministic and hedged paths are pinned against NIST's answers.
    sigGen: sampleBuckets(sigGen, (v) => `${v.set}/${v.deterministic}`, 1),
    sigVer: sampleBuckets(sigVer, (v) => v.set, 2),
  };
}

// ------------------------------------------------------------------ HKDF

/**
 * SP 800-56Cr1 fixed-info: `uPartyInfo || vPartyInfo || l`, where each party
 * info is `partyId || ephemeralData` (when present) and `l` is a 32-bit
 * big-endian length in bits. Gossip does not use this encoding itself — it is
 * the ACVP harness's — but reproducing it is what makes the expected DKM a
 * meaningful check on our HKDF.
 */
function buildHkdf() {
  const prompt = readJson("KDA-HKDF-Sp800-56Cr1_prompt.json");
  const expected = readJson("KDA-HKDF-Sp800-56Cr1_expectedResults.json");
  const wanted = ["SHA2-512", "SHA3-256"];
  const out = Object.fromEntries(wanted.map((name) => [name, []]));

  for (const { group, expectedByIdTest } of pairGroups(prompt, expected)) {
    const algorithm = group.kdfConfiguration?.hmacAlg;
    if (!wanted.includes(algorithm)) continue;
    if (group.testType !== "AFT") continue;
    for (const test of group.tests.slice(0, CAP)) {
      const exp = expectedByIdTest.get(test.tcId);
      if (exp === undefined) continue;
      out[algorithm].push({
        salt: lc(test.kdfParameter.salt),
        z: lc(test.kdfParameter.z),
        l: test.kdfParameter.l,
        partyUId: lc(test.fixedInfoPartyU?.partyId),
        partyUEphemeral: lc(test.fixedInfoPartyU?.ephemeralData),
        partyVId: lc(test.fixedInfoPartyV?.partyId),
        partyVEphemeral: lc(test.fixedInfoPartyV?.ephemeralData),
        dkm: lc(exp.dkm),
      });
    }
  }
  const capped = {};
  for (const name of wanted) {
    // Prefer short `z`: HKDF's behaviour does not depend on IKM length, and the
    // largest ACVP groups carry an 8 KB `z` that would dwarf the rest of the
    // fixture for no extra coverage.
    const sorted = [...out[name]].sort((a, b) => a.z.length - b.z.length);
    capped[name] = sampleBuckets(sorted, () => name, 4);
  }
  return capped;
}

// ------------------------------------------------------------------- SHA

function buildSha(promptName, expectedName, limit = 6) {
  const prompt = readJson(promptName);
  const expected = readJson(expectedName);
  const out = [];
  for (const { group, expectedByIdTest } of pairGroups(prompt, expected)) {
    for (const test of group.tests) {
      const exp = expectedByIdTest.get(test.tcId);
      if (exp === undefined) continue;
      if (typeof test.msg !== "string" || typeof exp.md !== "string") continue;
      // ACVP carries the message length in bits. A message whose length is not
      // a whole number of bytes exists only as a bit string, which no API Gossip
      // calls can express — every hash input here is a byte array — so those
      // vectors are skipped rather than approximated.
      const bytes = test.msg.length / 2;
      if (typeof test.len !== "number") continue;
      if (test.len % 8 !== 0 || test.len / 8 !== bytes) continue;
      out.push({ msg: lc(test.msg), md: lc(exp.md) });
    }
  }
  return out.slice(0, limit);
}

// -------------------------------------------------------------- AES-GCM

/**
 * Parse a NIST CAVP `.rsp` file. Each block is either a `[Name = value]`
 * header or a `Name = value` test; a decrypt test without a `PT =` line and
 * with a bare `FAIL` line is one that must be rejected.
 */
function parseCavp(file) {
  const text = fs.readFileSync(path.join(RAW, file), "utf8");
  const records = [];
  let header = {};

  for (const block of text.split(/\n\s*\n/)) {
    const lines = block
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== "" && !line.startsWith("#"));
    if (lines.length === 0) continue;

    if (lines[0].startsWith("[")) {
      header = {};
      for (const line of lines) {
        const match = line.match(/^\[(\w+) = (\d+)\]$/);
        if (match !== null) header[match[1]] = Number(match[2]);
      }
      continue;
    }

    const fields = {};
    let failed = false;
    for (const line of lines) {
      if (line === "FAIL") {
        failed = true;
        continue;
      }
      const match = line.match(/^([A-Za-z]+) = (.*)$/);
      if (match !== null) fields[match[1]] = match[2];
    }
    if (fields.Key === undefined) continue;
    // Gossip's AES-256-GCM uses a 96-bit nonce and a 128-bit tag.
    if (header.IVlen !== 96 || header.Taglen !== 128) continue;
    records.push({ fields, failed });
  }
  return records;
}

function buildAesGcm() {
  const encrypt = parseCavp("gcmEncryptExtIV256.rsp")
    .slice(0, 20)
    .map(({ fields }) => ({
      key: lc(fields.Key),
      iv: lc(fields.IV),
      pt: lc(fields.PT),
      aad: lc(fields.AAD),
      ct: lc(fields.CT),
      tag: lc(fields.Tag),
    }));

  const decryptRecords = parseCavp("gcmDecrypt256.rsp");
  const accepted = decryptRecords.filter((r) => !r.failed).slice(0, 10);
  const rejected = decryptRecords.filter((r) => r.failed).slice(0, 10);
  const decrypt = [...accepted, ...rejected].map(({ fields, failed }) => ({
    key: lc(fields.Key),
    iv: lc(fields.IV),
    ct: lc(fields.CT),
    aad: lc(fields.AAD),
    tag: lc(fields.Tag),
    pt: lc(fields.PT),
    valid: !failed,
  }));

  return { encrypt, decrypt };
}

// ----------------------------------------------------------- RFC vectors

/**
 * Parse `Label = value` blocks with indented hex continuation lines.
 *
 * Blank lines are *not* block separators: RFC 8452 is a paginated document, so
 * a single vector is routinely cut in half by a page header and footer. Lines
 * that are neither a label nor a hex continuation are ignored for the same
 * reason. A block ends when a label that has already been seen reappears — in
 * practice `Plaintext (N bytes)`, which opens every vector — or at the end of
 * the section.
 */
function parseLabelBlocks(section) {
  const blocks = [];
  let fields = null;
  let current = null;

  const flush = () => {
    if (fields !== null) blocks.push(fields);
    fields = null;
    current = null;
  };

  for (const line of section.split("\n")) {
    const label = line.match(
      /^ {3}([A-Za-z][A-Za-z0-9()/ ]*?)\s*=\s*(.*)$/,
    );
    if (label !== null) {
      const name = label[1].trim();
      const startsVector =
        name.startsWith("Plaintext") && fields !== null && hasPlaintext(fields);
      if (startsVector || (fields !== null && name in fields)) flush();
      fields ??= {};
      current = name;
      fields[name] = label[2].trim();
      continue;
    }
    if (fields === null || current === null) continue;
    if (/^\s+[0-9a-fA-F][0-9a-fA-F ]*$/.test(line)) {
      fields[current] += line.trim();
    }
  }
  flush();
  return blocks;
}

function hasPlaintext(fields) {
  return Object.keys(fields).some((name) => name.startsWith("Plaintext"));
}

function fieldStartingWith(fields, prefix) {
  for (const [name, value] of Object.entries(fields)) {
    if (name.startsWith(prefix)) return value;
  }
  return undefined;
}

/** Find a section heading at the start of a line, skipping the table of contents. */
function findSection(text, heading) {
  const pattern = new RegExp(
    `^${heading.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*$`,
    "m",
  );
  const match = pattern.exec(text);
  if (match === null) throw new Error(`could not locate section ${heading}`);
  return match.index;
}

/** RFC 8452 Appendix C.2 — AEAD_AES_256_GCM_SIV. `Result` is `ciphertext || tag`. */
function buildAesGcmSiv() {
  const text = fs.readFileSync(path.join(RFC, "rfc8452.txt"), "utf8");
  const start = findSection(text, "C.2.  AEAD_AES_256_GCM_SIV");
  const end = findSection(text.slice(start), "C.3.  Counter Wrap Tests") + start;

  const out = [];
  for (const fields of parseLabelBlocks(text.slice(start, end))) {
    const key = fields.Key;
    const nonce = fields.Nonce;
    const result = fieldStartingWith(fields, "Result");
    if (key === undefined || nonce === undefined || result === undefined) continue;
    if (key.length !== 64) continue; // 256-bit only
    const plaintext = fieldStartingWith(fields, "Plaintext") ?? "";
    const aad = fieldStartingWith(fields, "AAD") ?? "";
    out.push({
      key: lc(key),
      nonce: lc(nonce),
      pt: lc(plaintext),
      aad: lc(aad),
      ct: lc(result.slice(0, result.length - 32)),
      tag: lc(result.slice(-32)),
    });
  }
  if (out.length === 0) throw new Error("RFC 8452 C.2 produced no vectors");
  return out;
}

/**
 * draft-irtf-cfrg-xchacha Appendix A.1 — AEAD_XCHACHA20_POLY1305.
 * Sections are `Heading:` followed by RFC 4180-style hex dumps, except the tag
 * which is colon-separated.
 */
function buildXChaCha() {
  const text = fs.readFileSync(path.join(RFC, "xchacha-draft.txt"), "utf8");
  const start = findSection(
    text,
    "A.1.  Example and Test Vector for AEAD_XCHACHA20_POLY1305",
  );
  const end =
    findSection(text.slice(start), "A.2.  Example and Test Vectors for XChaCha20") +
    start;

  const sections = {};
  let current = null;
  for (const line of text.slice(start, end).split("\n")) {
    const heading = line.match(/^\s*([A-Za-z0-9][A-Za-z0-9 -]*):\s*$/);
    if (heading !== null) {
      current = heading[1].trim();
      sections[current] ??= "";
      continue;
    }
    if (current === null) continue;

    const dump = line.match(/^\s*([0-9a-f]{3})\s+(.*)$/);
    if (dump !== null) {
      const bytes = [];
      for (const token of dump[2].split(/\s+/)) {
        if (/^[0-9a-f]{2}$/.test(token)) bytes.push(token);
        else break;
      }
      sections[current] += bytes.join("");
      continue;
    }
    if (/^\s+[0-9a-f]{2}(?::[0-9a-f]{2})+\s*$/.test(line)) {
      sections[current] += line.trim().replace(/:/g, "");
    }
  }

  const required = ["Plaintext", "AAD", "Key", "IV", "Ciphertext", "Tag"];
  for (const name of required) {
    if (sections[name] === undefined) {
      throw new Error(`xchacha A.1 is missing its ${name} section`);
    }
  }
  return [
    {
      key: sections.Key,
      nonce: sections.IV,
      aad: sections.AAD,
      pt: sections.Plaintext,
      ct: sections.Ciphertext,
      tag: sections.Tag,
    },
  ];
}

// --------------------------------------------------------- RFC 9106 Argon2

/**
 * RFC 9106 §5.3 — the Argon2id test vector.
 *
 * The section prints one vector with its inputs and final tag; the interim
 * block dumps between them are ignored. Everything needed to re-run the
 * derivation is extracted: version, cost parameters, password, salt, secret,
 * associated data, and the expected tag.
 */
function buildArgon2id() {
  const text = fs.readFileSync(path.join(RFC, "rfc9106.txt"), "utf8");
  // Anchored to column 0: the table of contents carries the same "5.3.
  // Argon2id Test Vectors" string, indented, and matching that would slice
  // out the TOC instead of the section.
  const heading = /^5\.3\.\s+Argon2id Test Vectors$/m.exec(text);
  if (heading === null) throw new Error("RFC 9106 section 5.3 not found");
  const start = heading.index;
  const end = text.indexOf("6.  IANA Considerations", start);
  if (end < 0) throw new Error("RFC 9106 section 6 not found after 5.3");
  const section = text.slice(start, end);

  // A field's value runs from its label to the next label; the continuation
  // lines under it are bare hex pairs, so stripping everything that is not a
  // hex digit leaves exactly the bytes. The lookahead accepts both label
  // shapes in this RFC: `Salt[16]:` and `Pre-hashing digest:`.
  const field = (label, next) => {
    const match = section.match(
      new RegExp(`${label}\\[\\d+\\]:([\\s\\S]*?)(?=\\n\\s*${next}[\\[:])`),
    );
    if (match === null) throw new Error(`RFC 9106 §5.3 has no ${label} field`);
    return match[1].replace(/[^0-9a-f]/gi, "");
  };
  const scalar = (pattern) => {
    const match = section.match(new RegExp(pattern));
    if (match === null) throw new Error(`RFC 9106 §5.3 missing ${pattern}`);
    return Number(match[1]);
  };
  const tagMatch = section.match(/Tag:([\s\S]*?)\n\s*\n/);
  if (tagMatch === null) throw new Error("RFC 9106 §5.3 has no Tag");
  const tag = tagMatch[1].replace(/[^0-9a-f]/gi, "");

  const vector = {
    version: scalar("version number\\s*(\\d+)"),
    memoryKiB: scalar("Memory:\\s*(\\d+)\\s*KiB"),
    iterations: scalar("Passes:\\s*(\\d+)"),
    parallelism: scalar("Parallelism:\\s*(\\d+)\\s*lanes"),
    dkLen: scalar("Tag length:\\s*(\\d+)\\s*bytes"),
    password: field("Password", "Salt"),
    salt: field("Salt", "Secret"),
    secret: field("Secret", "Associated data"),
    ad: field("Associated data", "Pre-hashing digest"),
    tag,
  };

  // The vector is only useful if it is complete: a truncated hex field would
  // otherwise produce a wrong-but-plausible answer at test time.
  const expectedLengths = [
    ["password", 32],
    ["salt", 16],
    ["secret", 8],
    ["ad", 12],
    ["tag", 32],
  ];
  for (const [name, bytes] of expectedLengths) {
    if (vector[name].length !== bytes * 2) {
      throw new Error(
        `RFC 9106 §5.3 ${name} is ${vector[name].length / 2} bytes, expected ${bytes}`,
      );
    }
  }

  return { rfc9106: [vector] };
}

// ----------------------------------------------------------------- main

function build() {
  return {
    $comment:
      "Generated by scripts/build-kat.mjs — do not edit by hand. See test/vectors/README.md for provenance.",
    mlKem: buildMlKem(),
    mlDsa: buildMlDsa(),
    hkdf: buildHkdf(),
    sha: {
      "SHA2-512": buildSha("SHA2-512-1.0_prompt.json", "SHA2-512-1.0_expectedResults.json"),
      "SHA3-256": buildSha("SHA3-256-2.0_prompt.json", "SHA3-256-2.0_expectedResults.json"),
    },
    aesGcm256: buildAesGcm(),
    aesGcmSiv256: buildAesGcmSiv(),
    xchacha20Poly1305: buildXChaCha(),
    argon2id: buildArgon2id(),
  };
}

const DIGEST = path.join(VECTORS, "kat.json.sha256");
const checkOnly = process.argv.includes("--check");
const rawPresent = fs.existsSync(
  path.join(RAW, "ML-KEM-keyGen-FIPS203_prompt.json"),
);

const sha256Hex = (text) =>
  createHash("sha256").update(text, "utf8").digest("hex");

function recordedDigest() {
  if (!fs.existsSync(DIGEST)) return null;
  return fs.readFileSync(DIGEST, "utf8").trim().split(/\s+/)[0];
}

function summarize(serialised) {
  const counts = JSON.parse(serialised);
  const size = (value) =>
    Array.isArray(value)
      ? value.length
      : Object.values(value).reduce(
          (total, inner) => total + (Array.isArray(inner) ? inner.length : 0),
          0,
        );
  return (
    `  mlKem=${size(counts.mlKem)} mlDsa=${size(counts.mlDsa)} ` +
    `hkdf=${size(counts.hkdf)} sha=${size(counts.sha)} ` +
    `gcm=${size(counts.aesGcm256)} gcmSiv=${counts.aesGcmSiv256.length} ` +
    `xchacha=${counts.xchacha20Poly1305.length} ` +
    `argon2id=${size(counts.argon2id)}`
  );
}

if (checkOnly) {
  if (!fs.existsSync(OUT)) {
    console.error("test/vectors/kat.json is missing — run: pnpm vectors");
    process.exit(1);
  }
  const current = fs.readFileSync(OUT, "utf8");

  if (rawPresent) {
    // With the upstream inputs present we can do the real check: rebuild and
    // compare byte for byte.
    const rebuilt = `${JSON.stringify(build(), null, 2)}\n`;
    if (current !== rebuilt) {
      console.error("test/vectors/kat.json is stale — run: pnpm vectors");
      process.exit(1);
    }
  }

  // Always verify the committed digest, so a hand edit to kat.json (with or
  // without raw/ around) has to be a deliberate change to two files.
  const expected = recordedDigest();
  const actual = sha256Hex(current);
  if (expected === null) {
    console.error("test/vectors/kat.json.sha256 is missing — run: pnpm vectors");
    process.exit(1);
  }
  if (expected !== actual) {
    console.error(
      "test/vectors/kat.json does not match kat.json.sha256 — run: pnpm vectors",
    );
    process.exit(1);
  }
  console.log(
    rawPresent
      ? "test/vectors/kat.json is up to date (rebuilt from raw/)"
      : "test/vectors/kat.json matches kat.json.sha256 (raw/ absent, integrity check only)",
  );
} else {
  const serialised = `${JSON.stringify(build(), null, 2)}\n`;
  fs.writeFileSync(OUT, serialised);
  fs.writeFileSync(DIGEST, `${sha256Hex(serialised)}  kat.json\n`);
  console.log(
    `wrote ${path.relative(REPO, OUT)} (${Buffer.byteLength(serialised)} bytes)`,
  );
  console.log(summarize(serialised));
}

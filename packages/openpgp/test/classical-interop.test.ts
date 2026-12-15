/**
 * Interoperability of the classical key import (SPEC.md §4.3) with the real
 * tools that produce those formats.
 *
 * `packages/core` may not spawn processes or reach for `node:crypto`, so the
 * oracle work lives here: OpenSSL (through Node's `crypto`) mints PKCS#8 and
 * SPKI keys on both curves, and `ssh-keygen` writes an actual
 * `openssh-key-v1` file — including a passphrase-protected one — for the
 * OpenSSH branch. The core suite's builder covers field-by-field corruption
 * that a real tool will not produce on demand; this file proves the happy
 * path against bytes nobody on this team wrote.
 *
 * The `ssh-keygen` block skips quietly when the binary is absent (it is
 * present on GitHub's ubuntu runners), so a developer without OpenSSH still
 * gets a green suite rather than a red one.
 */

import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  ParseError,
  Reader,
  base64Decode,
  cosign,
  importClassicalKeyPair,
  toHex,
  verifyCosign,
} from "@gossip/core";

/**
 * `KeyObject.export` is typed `string | Buffer`; normalize to bytes without
 * a cast, so a Node type change cannot silently pick the wrong branch.
 */
function asBytes(exported: string | Buffer): Uint8Array {
  return typeof exported === "string"
    ? new TextEncoder().encode(exported)
    : new Uint8Array(exported);
}

// ---------------------------------------------------------------------------
// OpenSSL (node:crypto) oracle — always available; this suite runs under Node
// ---------------------------------------------------------------------------

describe("importing OpenSSL's own key output", () => {
  it("imports an Ed25519 PKCS#8 key (PEM and DER) to OpenSSL's public key", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const pem = asBytes(privateKey.export({ type: "pkcs8", format: "pem" }));
    const der = asBytes(privateKey.export({ type: "pkcs8", format: "der" }));
    const spki = asBytes(publicKey.export({ type: "spki", format: "der" }));

    const fromPem = importClassicalKeyPair("ed25519", "pkcs8", pem);
    const fromDer = importClassicalKeyPair("ed25519", "pkcs8", der);

    // RFC 8410 SPKI is a 12-byte header followed by the 32-byte key: the
    // public key OpenSSL publishes must be exactly the one our import
    // derives from the private key bytes — otherwise the two halves are
    // not the same key and every signature below would prove nothing.
    const opensslPublicKey = spki.subarray(12);
    expect(toHex(fromPem.publicKey)).toBe(toHex(opensslPublicKey));
    expect(toHex(fromDer.secretKey)).toBe(toHex(fromPem.secretKey));
    expect(toHex(fromDer.publicKey)).toBe(toHex(fromPem.publicKey));
    expect(fromPem.secretKey.length).toBe(32);

    // A signature made with the imported secret key must verify under the
    // public key OpenSSL published, through our verification path.
    const message = new TextEncoder().encode("openssl ed25519");
    const signature = cosign(message, fromPem.secretKey);
    expect(verifyCosign(signature, message, opensslPublicKey)).toBe(true);
    expect(verifyCosign(signature, message, fromPem.publicKey)).toBe(true);
  });

  it("imports an X25519 PKCS#8 key (PEM and DER) to OpenSSL's public key", () => {
    const { privateKey, publicKey } = generateKeyPairSync("x25519");
    const pem = asBytes(privateKey.export({ type: "pkcs8", format: "pem" }));
    const der = asBytes(privateKey.export({ type: "pkcs8", format: "der" }));
    const spki = asBytes(publicKey.export({ type: "spki", format: "der" }));

    const fromPem = importClassicalKeyPair("x25519", "pkcs8", pem);
    const fromDer = importClassicalKeyPair("x25519", "pkcs8", der);

    // Same argument as for Ed25519: the derived public key must equal
    // OpenSSL's published one, which proves the extracted scalar is the
    // private key (a different scalar derives a different point).
    expect(toHex(fromPem.publicKey)).toBe(toHex(spki.subarray(12)));
    expect(toHex(fromDer.secretKey)).toBe(toHex(fromPem.secretKey));
    expect(fromPem.secretKey.length).toBe(32);

    // Re-importing the extracted scalar through the raw door must land on
    // the same point — one key path, not two that agree today.
    const fromRaw = importClassicalKeyPair("x25519", "raw", fromPem.secretKey);
    expect(toHex(fromRaw.publicKey)).toBe(toHex(fromPem.publicKey));
  });

  it("refuses OpenSSL's public keys with the message that says why", () => {
    const cases = [
      { algorithm: "ed25519" as const, keys: generateKeyPairSync("ed25519") },
      { algorithm: "x25519" as const, keys: generateKeyPairSync("x25519") },
    ];
    for (const { algorithm, keys } of cases) {
      const spkiDer = asBytes(keys.publicKey.export({ type: "spki", format: "der" }));
      const spkiPem = asBytes(keys.publicKey.export({ type: "spki", format: "pem" }));
      // Both spellings of a *public* key get the targeted refusal, and the
      // refusal is the typed error the contract promises.
      expect(() => importClassicalKeyPair(algorithm, "pkcs8", spkiDer)).toThrow(
        ParseError,
      );
      expect(() => importClassicalKeyPair(algorithm, "pkcs8", spkiDer)).toThrow(
        /public key/,
      );
      expect(() => importClassicalKeyPair(algorithm, "pkcs8", spkiPem)).toThrow(
        /public key/,
      );
    }
  });
});

// ---------------------------------------------------------------------------
// ssh-keygen oracle
// ---------------------------------------------------------------------------

/**
 * Whether `ssh-keygen` is on PATH.
 *
 * Evaluated at module load, not in `beforeAll`: `describe.skipIf` runs while
 * the file is being collected, which happens before any hook, so a flag set
 * inside a hook would still be `false` when the decision is made (the same
 * reason `gpg-interop.test.ts` probes at load time). A missing binary
 * surfaces as `error` in spawnSync's result; a present one prints usage and
 * exits 1 when given nothing to do — so only the absence of `error` counts.
 */
const sshKeygenAvailable = (() => {
  const probe = spawnSync("ssh-keygen", [], { stdio: "ignore" });
  return probe.error === undefined;
})();

let workDir = "";
let plainKeyPath = "";
let encryptedKeyPath = "";
/** The public key line from `ssh-keygen -y` — the oracle for our import. */
let publishedKeyLine = "";

beforeAll(() => {
  if (!sshKeygenAvailable) return;
  workDir = mkdtempSync(join(tmpdir(), "gossip-ssh-"));
  plainKeyPath = join(workDir, "id_ed25519");
  encryptedKeyPath = join(workDir, "id_ed25519_enc");

  // Throwaway keys in a throwaway directory; the passphrase below exists
  // only so the file is genuinely encrypted, and is obviously synthetic.
  const plain = spawnSync(
    "ssh-keygen",
    [
      "-t", "ed25519", "-f", plainKeyPath, "-N", "", "-q",
      "-C", "gossip-interop",
    ],
    { encoding: "utf8" },
  );
  if (plain.status !== 0) {
    throw new Error(`ssh-keygen failed to mint a key: ${plain.stderr}`);
  }
  const encrypted = spawnSync(
    "ssh-keygen",
    [
      "-t", "ed25519", "-f", encryptedKeyPath,
      "-N", "gossip-interop-passphrase", "-q",
      "-C", "gossip-interop",
    ],
    { encoding: "utf8" },
  );
  if (encrypted.status !== 0) {
    throw new Error(`ssh-keygen failed to mint an encrypted key: ${encrypted.stderr}`);
  }

  const published = spawnSync("ssh-keygen", ["-y", "-f", plainKeyPath], {
    encoding: "utf8",
  });
  if (published.status !== 0) {
    throw new Error(`ssh-keygen -y failed: ${published.stderr}`);
  }
  publishedKeyLine = published.stdout;
});

afterAll(() => {
  if (workDir !== "") rmSync(workDir, { recursive: true, force: true });
});

/** The 32-byte key inside `ssh-keygen -y` output (`ssh-ed25519 <b64>`). */
function publishedKey(line: string): Uint8Array {
  const parts = line.trim().split(/\s+/);
  expect(parts[0]).toBe("ssh-ed25519");
  const blob = base64Decode(parts[1] ?? "");
  const reader = new Reader(blob);
  // The blob is length-prefixed fields: uint32 type length, type, uint32
  // key length, key — the same wire shape the file header uses.
  const typeLength = reader.u32("key type length");
  expect(typeLength).toBe("ssh-ed25519".length);
  expect(toHex(reader.take(typeLength, "key type"))).toBe(
    toHex(new TextEncoder().encode("ssh-ed25519")),
  );
  const keyLength = reader.u32("public key length");
  expect(keyLength).toBe(32);
  const key = reader.take(keyLength, "public key");
  reader.expectEnd("ssh public key");
  return key;
}

describe.skipIf(!sshKeygenAvailable)("ssh-keygen interoperability", () => {
  it("imports an ssh-keygen file to the key ssh-keygen published", () => {
    const armored = readFileSync(plainKeyPath, "utf8");
    expect(armored).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");

    const fromArmored = importClassicalKeyPair(
      "ed25519",
      "openssh",
      new TextEncoder().encode(armored),
    );
    expect(toHex(fromArmored.publicKey)).toBe(
      toHex(publishedKey(publishedKeyLine)),
    );
    expect(fromArmored.secretKey.length).toBe(32);

    // The same file as the bare binary blob ssh-keygen armored over: both
    // spellings must import to one key, not two that differ by a byte.
    const lines = armored.trim().split("\n");
    const binary = base64Decode(lines.slice(1, lines.length - 1).join(""));
    const fromBinary = importClassicalKeyPair("ed25519", "openssh", binary);
    expect(toHex(fromBinary.secretKey)).toBe(toHex(fromArmored.secretKey));
    expect(toHex(fromBinary.publicKey)).toBe(toHex(fromArmored.publicKey));
  });

  it("produces a live signing key: the imported pair signs and verifies", () => {
    const imported = importClassicalKeyPair(
      "ed25519",
      "openssh",
      new TextEncoder().encode(readFileSync(plainKeyPath, "utf8")),
    );
    const message = new TextEncoder().encode("ssh-keygen key");
    const signature = cosign(message, imported.secretKey);
    // Verifies under the public key *ssh-keygen* published — not just under
    // the one our import derived — so the whole chain agrees.
    expect(verifyCosign(signature, message, publishedKey(publishedKeyLine))).toBe(
      true,
    );
    expect(
      verifyCosign(signature, new TextEncoder().encode("tampered"), imported.publicKey),
    ).toBe(false);
  });

  it("refuses a passphrase-protected file with the command that converts it", () => {
    const encrypted = readFileSync(encryptedKeyPath, "utf8");
    expect(encrypted).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");
    const importEncrypted = (): unknown =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        new TextEncoder().encode(encrypted),
      );
    expect(importEncrypted).toThrow(ParseError);
    expect(importEncrypted).toThrow(/ssh-keygen -p/);
  });
});

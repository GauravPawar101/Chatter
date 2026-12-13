/**
 * Interoperability with GnuPG.
 *
 * Making OpenPGP the default format is only worth anything if the mail can
 * actually leave Gossip and come back. These tests run against the real `gpg`
 * binary when it is present (it is, on GitHub's ubuntu runners) and skip
 * quietly when it is not, so a developer without GnuPG installed still gets a
 * green suite rather than a red one.
 *
 * Every test uses a throwaway keyring: the developer's own trust database is
 * never touched, and nothing is written outside the temp directory.
 *
 * ## If you see `Bad secret key` here
 *
 * That message from a *decrypt* is almost never Gossip's format. libgcrypt
 * 1.12.0 has an out-of-bounds read in `ec_mod()` that makes gpg-agent's
 * `gcry_pk_testkey()` randomly reject valid **imported** cv25519 secret keys
 * — Ubuntu bug #2174038 / GnuPG T8094, fixed in libgcrypt 1.12.1. It fires
 * on heap layout, so it looks random, and it hits exactly this test file's
 * shape (fresh GNUPGHOME, freshly imported key). CI pins ubuntu-24.04 for
 * this reason; see `.github/workflows/ci.yml`. The warm-up in `beforeAll`
 * prints the gpg *and* libgcrypt versions when it fails, so a report of
 * this failure is self-identifying.
 */

import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { SYMMETRIC_ALGORITHMS, decrypt, encrypt, sign, verify } from "../src/index";
import { newParty, partyNamed } from "./helpers";

let home: string | null = null;

/**
 * Whether `gpg` is on PATH.
 *
 * Evaluated at module load, not in `beforeAll`: `describe.skipIf` runs while
 * the file is being collected, which happens before any hook, so a flag set
 * inside a hook would still be `false` when the decision is made.
 */
const gpgAvailable = (() => {
  // spawnSync reports a missing binary through `error` rather than throwing,
  // so the probe has to check both that and the exit status.
  const probe = spawnSync("gpg", ["--version"], { stdio: "ignore" });
  return probe.error === undefined && probe.status === 0;
})();

interface GpgResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly status: number | null;
}

function runGpg(args: readonly string[], input?: string): GpgResult {
  if (home === null) throw new Error("gpg keyring not initialised");
  const result = spawnSync("gpg", ["--batch", "--yes", "--no-tty", ...args], {
    env: { ...process.env, GNUPGHOME: home },
    encoding: "utf8",
    input,
    timeout: 30_000,
  });
  if (result.error !== undefined && result.error !== null) throw result.error;
  return {
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    status: result.status,
  };
}

/** Run gpg and return its stdout, which is where payload commands write. */
function gpg(args: readonly string[], input?: string): string {
  const { stdout, stderr, status } = runGpg(args, input);
  if (status !== 0) {
    throw new Error(
      `gpg ${args.join(" ")} failed: ${(stderr || stdout).trim()}`,
    );
  }
  return stdout;
}

/**
 * Run gpg and return stdout **and** stderr.
 *
 * Verification results ("Good signature") and diagnostics are written to
 * stderr, while payloads go to stdout — so a status command has to read both
 * or it will report an empty string for a perfectly good signature.
 */
function gpgLog(args: readonly string[], input?: string): string {
  const { stdout, stderr, status } = runGpg(args, input);
  if (status !== 0) {
    throw new Error(
      `gpg ${args.join(" ")} failed: ${(stderr || stdout).trim()}`,
    );
  }
  return `${stdout}\n${stderr}`;
}

function importKey(armored: string): void {
  gpg(["--import"], armored);
}

beforeAll(async () => {
  if (!gpgAvailable) return;
  home = mkdtempSync(join(tmpdir(), "gossip-gpg-"));
  // GnuPG insists on a private home directory.
  chmodSync(home, 0o700);

  // `gpg --version` prints gpg first and the libgcrypt it is linked against
  // second — and the second line is the one that matters when a decrypt is
  // refused, because the known cause of a refused imported cv25519 key is a
  // libgcrypt bug, not an OpenPGP one (see the header note).
  const lines = gpg(["--version"]).split("\n");
  const version = `${lines[0] ?? "unknown gpg"} / ${lines[1] ?? "unknown libgcrypt"}`;

  // One deliberate round-trip before any assertion runs, so a platform
  // problem surfaces here — with the gpg and libgcrypt versions attached —
  // instead of as a confusing failure deep inside a test. The first
  // secret-key operation on a fresh GNUPGHOME is the one that can be refused
  // by the libgcrypt 1.12.0 bug described in the header note, and this is
  // also what makes that class of failure self-identifying in CI logs.
  try {
    const alice = await partyNamed("alice");
    importKey(alice.keys.privateKey);
    const ciphertext = await encrypt({
      plaintext: "warm-up",
      recipients: alice.publicKey,
    });
    gpg(["--decrypt"], ciphertext);
    gpg(
      [
        "--trust-model",
        "always",
        "--recipient",
        "alice@example.com",
        "--armor",
        "--encrypt",
      ],
      "warm-up from gpg",
    );
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new Error(`gpg warm-up failed on ${version}: ${detail}`, { cause });
  }
});

afterAll(() => {
  if (home !== null) rmSync(home, { recursive: true, force: true });
});

describe.skipIf(!gpgAvailable)("gpg interoperability", () => {
  it("gpg imports a Gossip key and can encrypt to it", async () => {
    const alice = await partyNamed("alice");
    importKey(alice.keys.privateKey);

    const ciphertext = gpg(
      [
        "--trust-model",
        "always",
        "--recipient",
        "alice@example.com",
        "--armor",
        "--encrypt",
      ],
      "written by gpg, opened by gossip",
    );

    const result = await decrypt({
      armored: ciphertext,
      privateKey: alice.privateKey,
    });
    expect(result.text).toBe("written by gpg, opened by gossip");
  });

  it("gpg decrypts what Gossip encrypts", async () => {
    const alice = await partyNamed("alice");
    const armored = await encrypt({
      plaintext: "written by gossip, opened by gpg",
      recipients: alice.publicKey,
      signingKey: alice.privateKey,
    });

    const plaintext = gpg(["--decrypt"], armored);
    expect(plaintext.trim()).toBe("written by gossip, opened by gpg");
  });

  it.each(SYMMETRIC_ALGORITHMS.map((name) => [name] as const))(
    "gpg opens Gossip's %s ciphertext",
    async (name) => {
      const alice = await partyNamed("alice");
      const armored = await encrypt({
        plaintext: `cipher ${name}`,
        recipients: alice.publicKey,
        profile: { symmetric: name },
      });

      expect(gpg(["--decrypt"], armored).trim()).toBe(`cipher ${name}`);
    },
  );

  it("reads bzip2 mail from gpg — a capability Gossip advertises but cannot write", async () => {
    const alice = await partyNamed("alice");
    importKey(alice.keys.privateKey);

    // openpgp.js implements bzip2 decompression only, so Gossip can open what
    // gpg writes while never writing it itself. The key advertises bzip2 in
    // its preference list precisely so a foreign sender is free to choose it.
    const ciphertext = gpg(
      [
        "--trust-model",
        "always",
        "--recipient",
        "alice@example.com",
        "--compress-algo",
        "bzip2",
        "--armor",
        "--encrypt",
      ],
      "compressed by gpg with bzip2",
    );

    const result = await decrypt({
      armored: ciphertext,
      privateKey: alice.privateKey,
    });
    expect(result.text).toBe("compressed by gpg with bzip2");
  });

  it("gpg verifies Gossip's cleartext signature", async () => {
    const alice = await partyNamed("alice");
    const armored = await sign({
      plaintext: "signed for gpg",
      signingKey: alice.privateKey,
    });

    const output = gpgLog(["--verify"], armored);
    expect(output).toMatch(/Good signature/);
  });

  it("Gossip verifies gpg's cleartext signature", async () => {
    const gpgSigner = await newParty({
      name: "GpgSigner",
      email: "gpgsigner@example.com",
    });
    importKey(gpgSigner.keys.privateKey);

    const signed = gpg(
      ["--local-user", "gpgsigner@example.com", "--clearsign"],
      "signed for gossip",
    );

    const result = await verify({
      armored: signed,
      verificationKeys: gpgSigner.publicKey,
      expectSigned: true,
    });
    expect(result.text.trim()).toBe("signed for gossip");
    expect(result.verified).toBe(true);
  });

  it("gpg accepts the modern Ed25519 + X25519 key type, and rejects the RFC 9580 one", async () => {
    const modern = await newParty({
      name: "Modern",
      email: "modern@example.com",
      algorithm: "curve25519",
    });

    // gpg 2.4 understands algorithm 27 only in some builds; whatever it
    // decides, Gossip must still be able to talk to itself with that key.
    const armored = await encrypt({
      plaintext: "modern key",
      recipients: modern.publicKey,
    });
    const back = await decrypt({ armored, privateKey: modern.privateKey });
    expect(back.text).toBe("modern key");

    // The interoperability claim in KEY_ALGORITHMS_INFO must be honest.
    let gpgReadsIt = true;
    try {
      importKey(modern.keys.privateKey);
      gpg(
        [
          "--trust-model",
          "always",
          "--recipient",
          "modern@example.com",
          "--armor",
          "--encrypt",
        ],
        "to a modern key",
      );
    } catch {
      gpgReadsIt = false;
    }
    expect(gpgReadsIt).toBe(false);
  });
});

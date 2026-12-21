/**
 * The production compose encryptor (SPEC.md §7.6, issue #7).
 *
 * The properties under test are §7.6's sealing rules made
 * mechanical, each asserted through the public wrappers the
 * production path walks:
 *
 * - **One payload, two wrappers.** Both formats wrap the *same*
 *   `encodeComposePayload` bytes; the tests open each format back
 *   through `openCompose` / `@gossip/openpgp`'s `decrypt` and decode
 *   with `decodeComposePayload`, so a payload rule that drifted for
 *   one format would fail here.
 * - **Every row gets a wrap, self included.** Multi-recipient sends
 *   are opened with *each* recipient's own key — a ciphertext only
 *   one key opens is not a group send.
 * - **Signed before encrypted, always** (§2): both paths refuse when
 *   the signing key is absent rather than producing an unsigned
 *   encrypted message.
 * - **Fail closed with the address named**: a row without usable key
 *   material *for the chosen format*, a format the decision did not
 *   choose, an unknown format, or anything that is not a send
 *   decision each refuse before any ciphertext exists.
 * - **The pick on the wire is the registry's** (§2): the session
 *   key read back out of an OpenPGP ciphertext and the suite header
 *   on a Gossip envelope both name exactly what the §2 registries
 *   default to — a silent substitution would change one of them.
 *
 * The wire assertions use space-bearing phrases: base64/armor cannot
 * carry them, so "not on the wire" cannot flake.
 */

import { beforeAll, describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_COMPOSE_SETTINGS,
  DEFAULT_CONTACT_SETTINGS,
  DEFAULT_SUITE,
  ParseError,
  VerificationError,
  composeDecision,
  decodeComposePayload,
  generateIdentity,
  generateKemKeyPair,
  openCompose,
  type ComposeDecision,
  type ComposeInput,
  type Contact,
  type MessageFormat,
} from "@gossip/core";
import {
  DEFAULT_PROFILE,
  decrypt as decryptPgp,
  generateIdentityKey,
  readPrivate,
  readPublic,
  type GossipKeyPair,
  type PrivateKey,
} from "@gossip/openpgp";
import { decryptSessionKeys, readMessage } from "openpgp";

import {
  createComposeEncryptor,
  type ComposeEncryptorOptions,
} from "../src/gmail/composeencrypt";
import type {
  ComposeResolve,
  EncryptComposeRequest,
} from "../src/gmail/overlay";

const SENDER = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x21));
const OTHER = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x22));
const KEM_CAROL = generateKemKeyPair(1);
const KEM_ME = generateKemKeyPair(1);

const PLAIN_SUBJECT = "Budget numbers — internal only";
const PLAIN_BODY = "The Q4 forecast says 12%. Do not forward this.";

/** The sender's and Carol's OpenPGP identities (async keygen). */
let pgp: { readonly sender: GossipKeyPair; readonly carol: GossipKeyPair };

beforeAll(async () => {
  pgp = {
    sender: await generateIdentityKey({
      name: "Me",
      email: "me@example.com",
    }),
    carol: await generateIdentityKey({
      name: "Carol",
      email: "carol@example.com",
    }),
  };
});

function bundleContact(address: string, kemPublicKey: Uint8Array): Contact {
  return {
    address,
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: SENDER.publicKey,
      kemId: 1,
      kemPublicKey,
    },
    pgpPublicKey: null,
    verified: true,
    source: "invite",
  };
}

function pgpContact(address: string, publicKey: string | null): Contact {
  return {
    address,
    bundle: null,
    pgpPublicKey: publicKey,
    verified: true,
    source: "pgp",
  };
}

const KEM_KEYS = new Map<string, Uint8Array>([
  ["carol@example.com", KEM_CAROL.publicKey],
  ["me@example.com", KEM_ME.publicKey],
]);

/** Pins for the Gossip-format group; unknown addresses are unpinned. */
const bundleResolve = (address: string): ComposeResolve => {
  const kem = KEM_KEYS.get(address);
  return { contact: kem === undefined ? null : bundleContact(address, kem) };
};

const SELF = {
  address: "me@example.com",
  contact: bundleContact("me@example.com", KEM_ME.publicKey),
};

function input(overrides: Partial<ComposeInput>): ComposeInput {
  return {
    recipients: [],
    self: null,
    settings: { ...DEFAULT_COMPOSE_SETTINGS },
    contactSettings: { ...DEFAULT_CONTACT_SETTINGS },
    encrypt: true,
    ...overrides,
  };
}

function sendDecision(
  composeInput: ComposeInput,
): Extract<ComposeDecision, { action: "send" }> {
  const decision = composeDecision(composeInput);
  if (decision.action !== "send") {
    throw new Error(
      `fixture decision did not send: ${
        decision.action === "refuse" ? decision.detail : decision.reason
      }`,
    );
  }
  return decision;
}

/** What the overlay hands the encryptor: subject folded in iff non-null. */
function requestFor(
  decision: Extract<ComposeDecision, { action: "send" }>,
  payloadSubject: string | null,
  body: string,
): EncryptComposeRequest {
  return { decision, format: decision.format, payloadSubject, body };
}

/** Wrap any decision for the boundary tests (runtime guards, §7.6). */
function rawRequest(
  decision: ComposeDecision,
  format: MessageFormat,
  body: string,
): EncryptComposeRequest {
  return {
    decision: decision as Extract<ComposeDecision, { action: "send" }>,
    format,
    payloadSubject: null,
    body,
  };
}

const GOSSIP_OPTIONS: ComposeEncryptorOptions = {
  resolve: bundleResolve,
  self: SELF,
  identitySecretKey: SENDER.secretKey,
};

function gossipDecision(): Extract<ComposeDecision, { action: "send" }> {
  return sendDecision(
    input({
      recipients: [
        {
          address: "carol@example.com",
          contact: bundleContact("carol@example.com", KEM_CAROL.publicKey),
        },
      ],
      self: SELF,
    }),
  );
}

describe("the Gossip envelope path", () => {
  it("seals one payload every recipient — and the self-copy — can open", async () => {
    const decision = gossipDecision();
    expect(decision.format).toBe("gossip");
    expect(decision.recipients.map((row) => row.address)).toEqual([
      "carol@example.com",
      "me@example.com",
    ]);

    const seal = createComposeEncryptor(GOSSIP_OPTIONS);
    const ciphertext = await seal(
      requestFor(decision, PLAIN_SUBJECT, PLAIN_BODY),
    );

    expect(ciphertext).toContain("-----BEGIN");
    // Not on the wire: base64 cannot carry a space or a percent sign.
    expect(ciphertext).not.toContain("Do not forward");
    expect(ciphertext).not.toContain("Budget numbers");
    expect(ciphertext).not.toContain("12%");

    // Each row opens it with its own key, over the sender's pin (§2.2).
    expect(
      openCompose(ciphertext, {
        recipientSecretKey: KEM_CAROL.secretKey,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toEqual({ subject: PLAIN_SUBJECT, body: PLAIN_BODY });
    expect(
      openCompose(ciphertext, {
        recipientSecretKey: KEM_ME.secretKey,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toEqual({ subject: PLAIN_SUBJECT, body: PLAIN_BODY });
  });

  it("binds the send to the pinned sender, not merely any key", async () => {
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);
    const ciphertext = await seal(
      requestFor(gossipDecision(), PLAIN_SUBJECT, PLAIN_BODY),
    );

    // The right recipient key, the wrong sender: the envelope refuses
    // before any key material is derived (§2.2 sender check).
    expect(() =>
      openCompose(ciphertext, {
        recipientSecretKey: KEM_CAROL.secretKey,
        senderPublicKey: OTHER.publicKey,
      }),
    ).toThrow(VerificationError);
  });

  it("keeps the subject out of the bytes when the toggle leaves it clear", async () => {
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);
    const ciphertext = await seal(
      requestFor(gossipDecision(), null, PLAIN_BODY),
    );

    expect(
      openCompose(ciphertext, {
        recipientSecretKey: KEM_CAROL.secretKey,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toEqual({ subject: null, body: PLAIN_BODY });
    // The explicit choice, honored: the line is not in the ciphertext.
    expect(ciphertext).not.toContain("Budget numbers");
  });

  it("puts the registry suite on the wire — no silent substitution (§2)", async () => {
    // The compose layer does not choose suites: it seals with the
    // §2 registry default. The armor header names the suite that
    // actually went out — a round trip alone would pass even if
    // something had been substituted, because both directions would
    // agree on the substitution.
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);
    const ciphertext = await seal(
      requestFor(gossipDecision(), PLAIN_SUBJECT, PLAIN_BODY),
    );

    expect(ciphertext).toContain(`Suite: ${DEFAULT_SUITE.name}`);
  });
});

describe("the OpenPGP default path", () => {
  /** Options for the default-format group (signing key per call). */
  function pgpOptions(signingKey?: PrivateKey): ComposeEncryptorOptions {
    return {
      resolve: (address) => ({
        contact:
          address === "carol@example.com"
            ? pgpContact(address, pgp.carol.publicKey)
            : pgpContact(address, pgp.sender.publicKey),
      }),
      self: {
        address: "me@example.com",
        contact: pgpContact("me@example.com", pgp.sender.publicKey),
      },
      ...(signingKey !== undefined ? { pgpSigningKey: signingKey } : {}),
    };
  }

  async function openpgpDecision(): Promise<
    Extract<ComposeDecision, { action: "send" }>
  > {
    const decision = sendDecision(
      input({
        recipients: [
          {
            address: "carol@example.com",
            contact: pgpContact("carol@example.com", pgp.carol.publicKey),
          },
        ],
        self: {
          address: "me@example.com",
          contact: pgpContact("me@example.com", pgp.sender.publicKey),
        },
      }),
    );
    // Nobody in this group has a Gossip bundle: the vote picks the
    // default format (§7.6) rather than refusing classical mail.
    expect(decision.format).toBe("openpgp");
    return decision;
  }

  async function openWith(armor: string, recipient: GossipKeyPair) {
    return decryptPgp({
      armored: armor,
      privateKey: await readPrivate(recipient.privateKey),
      verificationKeys: await readPublic(pgp.sender.publicKey),
    });
  }

  it("seals the same payload for every recipient and the self-copy", async () => {
    const decision = await openpgpDecision();
    const seal = createComposeEncryptor(
      pgpOptions(await readPrivate(pgp.sender.privateKey)),
    );

    const ciphertext = await seal(
      requestFor(decision, PLAIN_SUBJECT, PLAIN_BODY),
    );

    expect(ciphertext).toContain("-----BEGIN PGP MESSAGE");
    expect(ciphertext).not.toContain("Do not forward");
    expect(ciphertext).not.toContain("Budget numbers");

    // Both the recipient and the self-copy open it, and the signature
    // checks out against the sender's published key (§2 sign-then-encrypt).
    for (const recipient of [pgp.carol, pgp.sender]) {
      const opened = await openWith(ciphertext, recipient);
      expect(opened.signed).toBe(true);
      expect(opened.verified).toBe(true);
      expect(
        decodeComposePayload(new TextEncoder().encode(opened.text)),
      ).toEqual({ subject: PLAIN_SUBJECT, body: PLAIN_BODY });
    }
  });

  it("leaves the subject out of the payload when the toggle says so", async () => {
    const decision = await openpgpDecision();
    const seal = createComposeEncryptor(
      pgpOptions(await readPrivate(pgp.sender.privateKey)),
    );

    const ciphertext = await seal(requestFor(decision, null, PLAIN_BODY));

    const opened = await openWith(ciphertext, pgp.carol);
    expect(
      decodeComposePayload(new TextEncoder().encode(opened.text)),
    ).toEqual({ subject: null, body: PLAIN_BODY });
    expect(ciphertext).not.toContain("Budget numbers");
  });

  it("puts the registry pick on the wire — no silent substitution (§2)", async () => {
    // The compose layer does not pick ciphers either: the default
    // profile is the §2 registry's, the same pick the overlay
    // displays for this format. Reading the session key back out of
    // the ciphertext proves the pick reached the packet — a round
    // trip alone would pass even if the engine had silently
    // substituted, because both directions would agree on it. (The
    // refusal for a pick a recipient will not take lives in
    // `encrypt`'s `assertCipherAcceptable`, pinned with the
    // recipient and cipher named in the openpgp package's tests;
    // the compose layer never makes a pick that could trip it.)
    const decision = await openpgpDecision();
    const seal = createComposeEncryptor(
      pgpOptions(await readPrivate(pgp.sender.privateKey)),
    );
    const ciphertext = await seal(
      requestFor(decision, PLAIN_SUBJECT, PLAIN_BODY),
    );

    const sessionKeys = await decryptSessionKeys({
      message: await readMessage({ armoredMessage: ciphertext }),
      decryptionKeys: await readPrivate(pgp.carol.privateKey),
    });
    expect(sessionKeys[0]?.algorithm).toBe(DEFAULT_PROFILE.symmetric);
    expect(sessionKeys[0]?.algorithm).toBe("aes256");
  });

  it("refuses a recipient with no OpenPGP key, naming them", async () => {
    // Carol has no Gossip bundle (classical-only) and Bob has one but
    // opted out of the envelope (classical by choice, §4.6): the vote
    // picks OpenPGP — and Bob has never published an OpenPGP key, so
    // the seal must refuse rather than leave his row unwrapped.
    const bob: Contact = {
      address: "bob@example.com",
      bundle: {
        identityAlgorithm: "ml-dsa-65",
        identityPublicKey: SENDER.publicKey,
        kemId: 1,
        kemPublicKey: KEM_CAROL.publicKey,
      },
      pgpPublicKey: null,
      verified: true,
      source: "invite",
    };
    const decision = sendDecision(
      input({
        recipients: [
          {
            address: "carol@example.com",
            contact: pgpContact("carol@example.com", pgp.carol.publicKey),
          },
          {
            address: "bob@example.com",
            contact: bob,
            offerPostQuantum: false,
          },
        ],
        self: {
          address: "me@example.com",
          contact: pgpContact("me@example.com", pgp.sender.publicKey),
        },
      }),
    );
    expect(decision.format).toBe("openpgp");

    const seal = createComposeEncryptor({
      resolve: (address) => ({
        contact:
          address === "bob@example.com"
            ? bob
            : pgpContact(address, pgp.sender.publicKey),
      }),
      self: {
        address: "me@example.com",
        contact: pgpContact("me@example.com", pgp.sender.publicKey),
      },
      pgpSigningKey: await readPrivate(pgp.sender.privateKey),
    });

    const request = requestFor(decision, PLAIN_SUBJECT, PLAIN_BODY);
    await expect(seal(request)).rejects.toThrow(CryptoError);
    await expect(seal(request)).rejects.toThrow("bob@example.com");
    await expect(seal(request)).rejects.toThrow("no OpenPGP key");
  });
});

describe("fail-closed refusals — no ciphertext, address named", () => {
  it("refuses a Gossip-format row with no bundle, naming the address", async () => {
    const decision: Extract<ComposeDecision, { action: "send" }> = {
      action: "send",
      format: "gossip",
      recipients: [
        {
          address: "x@example.com",
          mode: "post-quantum",
          badge: null,
          verified: true,
        },
      ],
      downgraded: false,
      warnUnverified: false,
    };
    const seal = createComposeEncryptor({
      resolve: () => ({ contact: pgpContact("x@example.com", null) }),
      self: null,
      identitySecretKey: SENDER.secretKey,
    });

    await expect(
      seal(rawRequest(decision, "gossip", PLAIN_BODY)),
    ).rejects.toThrow("x@example.com");
    await expect(
      seal(rawRequest(decision, "gossip", PLAIN_BODY)),
    ).rejects.toThrow("no Gossip key");
  });

  it("treats a resolver that answers with nothing as no pin", async () => {
    const seal = createComposeEncryptor({
      resolve: () => null as unknown as ComposeResolve,
      self: null,
      identitySecretKey: SENDER.secretKey,
    });

    await expect(
      seal(rawRequest(gossipDecision(), "gossip", PLAIN_BODY)),
    ).rejects.toThrow(CryptoError);
  });

  it("refuses a request whose format is not the decision's", async () => {
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);

    // The decision chose the envelope; the request asks for OpenPGP.
    // Sealing it anyway would be the substitution §7.6 forbids.
    await expect(
      seal({
        decision: gossipDecision(),
        format: "openpgp",
        payloadSubject: null,
        body: PLAIN_BODY,
      }),
    ).rejects.toThrow("substitution");
  });

  it("refuses to seal a format it does not know", async () => {
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);
    const decision = {
      ...gossipDecision(),
      format: "smoke-signal" as unknown as MessageFormat,
    };

    await expect(
      seal(rawRequest(decision, decision.format, PLAIN_BODY)),
    ).rejects.toThrow("unknown compose format");
  });

  it("refuses an unsigned Gossip send with no identity key", async () => {
    const seal = createComposeEncryptor({
      resolve: bundleResolve,
      self: SELF,
      // No identitySecretKey: the vault holds no signing key yet.
    });

    await expect(
      seal(requestFor(gossipDecision(), PLAIN_SUBJECT, PLAIN_BODY)),
    ).rejects.toThrow("identity key");
  });

  it("refuses an unsigned OpenPGP send with no OpenPGP key", async () => {
    const decision = sendDecision(
      input({
        recipients: [
          {
            address: "carol@example.com",
            contact: pgpContact("carol@example.com", pgp.carol.publicKey),
          },
        ],
        self: null,
      }),
    );
    const seal = createComposeEncryptor({
      resolve: (address) => ({
        contact: pgpContact(address, pgp.carol.publicKey),
      }),
      self: null,
      // No pgpSigningKey: the user never imported their own key (§4.4).
    });

    await expect(
      seal(requestFor(decision, PLAIN_SUBJECT, PLAIN_BODY)),
    ).rejects.toThrow("OpenPGP private key");
  });

  it("refuses anything that is not a send decision", async () => {
    const seal = createComposeEncryptor(GOSSIP_OPTIONS);

    await expect(
      seal(
        rawRequest(
          {
            action: "refuse",
            reason: "unpinned-recipient",
            address: "x@example.com",
            detail: "gossip: no pinned key for x@example.com",
          },
          "gossip",
          PLAIN_BODY,
        ),
      ),
    ).rejects.toThrow(ParseError);
    await expect(
      seal(
        rawRequest(
          { action: "decline", reason: "encryption-off" },
          "gossip",
          PLAIN_BODY,
        ),
      ),
    ).rejects.toThrow(ParseError);
  });

  it("fails at wiring time when the options are unusable", () => {
    expect(() =>
      createComposeEncryptor(null as unknown as ComposeEncryptorOptions),
    ).toThrow(ParseError);
    expect(() =>
      createComposeEncryptor({
        resolve: "nope" as unknown as (address: string) => ComposeResolve,
        self: null,
      }),
    ).toThrow(ParseError);
    expect(() =>
      createComposeEncryptor({
        resolve: bundleResolve,
        self: "me@example.com" as unknown as ComposeInput["self"],
      }),
    ).toThrow(ParseError);
  });
});

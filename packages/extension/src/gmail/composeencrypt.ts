/**
 * The production compose encryptor (SPEC.md §7.6): the
 * `EncryptCompose` the overlay calls, wiring the vault's keys to the
 * two message formats.
 *
 * One payload rule, two wrappers (§7.6): what Gmail's body field
 * eventually receives is `encodeComposePayload(...)` — the subject
 * folded in exactly when the overlay handed a non-null
 * `payloadSubject` — wrapped either in the Gossip envelope
 * (`sealCompose`, format `gossip`) or in standard OpenPGP
 * (`@gossip/openpgp`'s `encrypt`, format `openpgp`). Both are signed
 * before they are encrypted: §2's sign-then-encrypt rule is
 * unconditional, so no path through this module produces an
 * unsigned encrypted message — a missing signing key refuses the
 * send instead.
 *
 * Fail-closed by construction: every recipient row of the decision
 * must have usable key material *for the chosen format* — a Gossip
 * bundle for the envelope, a published OpenPGP key for the default
 * format, self included — or the send is refused with an error
 * naming the address, before anything is written. A row without a
 * wrap would be a recipient who silently cannot read the mail
 * (§7.6), and a format quietly swapped would be the substitution
 * §7.6 forbids for algorithms: the request's format must equal the
 * decision's, or it is refused.
 *
 * The keys are injected ({@link ComposeEncryptorOptions}) so this
 * file holds no key material of its own — the background worker
 * wires the vault in, and tests drive real keys through here.
 */

import {
  CryptoError,
  ParseError,
  canonicalizeAddress,
  encodeComposePayload,
  sealCompose,
} from "@gossip/core";
import type { ComposeRecipient, Contact } from "@gossip/core";
import { encrypt as encryptPgp, readPublic } from "@gossip/openpgp";
import type { PrivateKey, PublicKey } from "@gossip/openpgp";

import type {
  ComposeResolve,
  EncryptCompose,
  EncryptComposeRequest,
} from "./overlay.js";

/** What the encryptor is given to seal with (keys stay in the vault). */
export interface ComposeEncryptorOptions {
  /** Pin lookup per address — the key material source (§4.6). */
  readonly resolve: (address: string) => ComposeResolve;
  /** The sender's self-copy recipient (§7.6); null when not pinned. */
  readonly self: ComposeRecipient | null;
  /**
   * The sender's Gossip identity secret key — signs the envelope
   * (§2.2). Optional because the vault may not hold one yet; the
   * `gossip` path refuses without it rather than sending unsigned.
   */
  readonly identitySecretKey?: Uint8Array;
  /**
   * The sender's own OpenPGP private key — signs the default format
   * (§2.1). Optional for the same reason; the `openpgp` path
   * refuses without it rather than sending unsigned.
   */
  readonly pgpSigningKey?: PrivateKey;
}

/**
 * Build the encryptor the overlay calls on send (SPEC.md §7.6).
 *
 * @param options - pin lookup, self recipient, and signing keys.
 * @returns the `EncryptCompose` that dispatches on the decision's
 *   format.
 * @throws {ParseError} If the options are missing or malformed —
 *   a caller that cannot say who to seal for must fail at wiring
 *   time, not at send time.
 */
export function createComposeEncryptor(
  options: ComposeEncryptorOptions,
): EncryptCompose {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip: createComposeEncryptor needs options");
  }
  const { resolve, self } = options;
  if (typeof resolve !== "function") {
    throw new ParseError("gossip: compose encryptor resolve must be a function");
  }
  if (
    self !== null &&
    (typeof self !== "object" || typeof self.address !== "string")
  ) {
    throw new ParseError(
      "gossip: compose encryptor self must be a recipient or null",
    );
  }
  // Canonical once: the self row is matched by canonical address so a
  // differently-spelled chip for the own address cannot resolve into
  // somebody else's pin (§4.1).
  const selfAddress = self === null ? null : canonicalizeAddress(self.address);

  function contactFor(address: string): Contact | null {
    if (self !== null && selfAddress !== null) {
      if (canonicalizeAddress(address) === selfAddress) {
        return self.contact;
      }
    }
    const resolved = resolve(address);
    // A resolver that answers with nothing is treated as "no pin" —
    // the row then fails closed below, never as an empty-string key.
    return resolved !== null && typeof resolved === "object"
      ? resolved.contact
      : null;
  }

  return async (request: EncryptComposeRequest): Promise<string> => {
    if (request === null || typeof request !== "object") {
      throw new ParseError("gossip: compose encrypt needs a request");
    }
    const { decision, format, payloadSubject, body } = request;
    if (
      decision === null ||
      typeof decision !== "object" ||
      decision.action !== "send" ||
      !Array.isArray(decision.recipients)
    ) {
      throw new ParseError(
        "gossip: compose encrypt needs a send decision with recipient rows",
      );
    }
    if (format !== decision.format) {
      throw new CryptoError(
        `gossip: the decision chose ${decision.format} but the request asks ` +
          `for ${format} — sealing a format the decision did not choose is ` +
          `the substitution §7.6 forbids`,
      );
    }
    if (
      format !== "gossip" &&
      format !== "openpgp"
    ) {
      throw new CryptoError(
        `gossip: unknown compose format ${String(format)} — only the ` +
          `decision's two formats can be sealed`,
      );
    }

    // One payload for both formats (§7.6): subject present exactly
    // when the overlay folded it in; `encodeComposePayload` refuses
    // anything else with the §7.2 error contract.
    const payload = encodeComposePayload(
      { subject: payloadSubject, body },
      payloadSubject !== null,
    );

    if (format === "gossip") {
      if (!(options.identitySecretKey instanceof Uint8Array)) {
        throw new CryptoError(
          "gossip: the Gossip envelope must be signed — no identity key is " +
            "available to sign it with (§2, sign-then-encrypt)",
        );
      }
      const kemPublicKeys: Uint8Array[] = [];
      for (const row of decision.recipients) {
        const contact = contactFor(row.address);
        if (contact === null || contact.bundle === null) {
          throw new CryptoError(
            `gossip: ${row.address} has no Gossip key to wrap for — every ` +
              `recipient (self included) needs exactly one wrap (§7.6)`,
          );
        }
        kemPublicKeys.push(contact.bundle.kemPublicKey);
      }
      return sealCompose({
        decision,
        payload: payload.bytes,
        kemPublicKeys,
        signingSecretKey: options.identitySecretKey,
      });
    }

    // format === "openpgp": the same bytes, standard OpenPGP, every
    // row's published key, signed with the sender's own key.
    if (
      options.pgpSigningKey === undefined ||
      options.pgpSigningKey === null
    ) {
      throw new CryptoError(
        "gossip: the OpenPGP format must be signed — no OpenPGP private key " +
          "is available to sign it with (§2, sign-then-encrypt)",
      );
    }
    const recipients: PublicKey[] = [];
    for (const row of decision.recipients) {
      const contact = contactFor(row.address);
      if (contact === null || contact.pgpPublicKey === null) {
        throw new CryptoError(
          `gossip: ${row.address} has no OpenPGP key to encrypt to — the ` +
            `OpenPGP format cannot be sealed for this recipient (§7.6)`,
        );
      }
      recipients.push(await readPublic(contact.pgpPublicKey));
    }
    return encryptPgp({
      plaintext: payload.bytes,
      recipients,
      signingKey: options.pgpSigningKey,
    });
  };
}

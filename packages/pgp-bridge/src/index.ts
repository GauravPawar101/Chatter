/**
 * @gossip/pgp-bridge — optional OpenPGP import module.
 *
 * Lazy-loaded; never part of the default bundle (SPEC.md §3). Parses a
 * contact's or the user's own PGP public/private key and exposes it to
 * @gossip/core as an identity anchor or cross-certification input
 * (SPEC.md §4). PGP keys are not post-quantum — their role is limited
 * and the UI must say so.
 *
 * Implemented in M3.
 */

export const PGP_BRIDGE_VERSION = "0.0.0";

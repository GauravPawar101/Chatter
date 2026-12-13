# Security Policy

Status: **skeleton (M0)** — disclosure process finalized before the first public release (M9).

## Reporting a vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/GauravPawar101/Chatter/security/advisories/new) rather than the public issue tracker.

Include:

- what the impact is (what an attacker can do),
- steps to reproduce,
- affected version / commit.

You should receive an acknowledgement within 72 hours. We will coordinate a fix and disclosure date with you.

## Scope

In scope: Gossip's cryptographic core, wire format, key handling, and extension code in this repository.

Out of scope: vulnerabilities in Gmail itself, browser vulnerabilities, and issues requiring an attacker who already has arbitrary code execution on the machine (see THREAT_MODEL.md).

## Supported versions

Pre-1.0: only the latest commit on `main` is supported. A supported-versions table lands with the first tagged release.

# Security policy

This policy covers `loquitur-verify-ts`, the repository of `@loquitur/verify`, the TypeScript
offline verifier for Loquitur evidence bundles. The package is a preview, maintained by one
person.

No independent cryptographic review of this protocol or its reference verifiers has been done yet.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Fixes land on the default branch only |

There is no earlier release, so there is nothing to backport to. A fix ships in the next 0.1.x
release.

Releases are built by `.github/workflows/release.yml`, which attaches `SHA256SUMS`, a CycloneDX
SBOM and GitHub artifact attestations to the files it builds;
[`docs/maintainers/releasing.md`](docs/maintainers/releasing.md) says how to check them.

## Reporting a vulnerability

**Use GitHub's private vulnerability reporting on this repository**: open the *Security* tab and
choose *Report a vulnerability*. The report is visible only to the maintainer, it carries no
address that can be scraped or spoofed, and it opens a draft security advisory with a fixed
identifier both sides can cite later. It is the primary channel and needs nothing set up on your
side.

If private reporting is unavailable to you, write to **security@loquitur.dev**. Keep the
details of the vulnerability out of the first message if you prefer: the maintainer replies and
agrees a private channel for them. Do not describe a vulnerability in a public issue.

Do not include real issuer evidence, private bundles, private keys, credentials, tokens,
personal data or confidential third-party material in a public issue, a pull request, a
discussion or an unencrypted report. A bundle built from test material reproduces a finding as
well.

## What to expect

- Acknowledgement within 5 working days.
- An assessment, including whether the report is in scope, within 10 working days.
- Coordinated disclosure: the maintainer agrees a publication date with you first, and
  credits you unless you ask not to be credited.
- The maintainer aims to publish a fix and an advisory within 90 days of the day the report is
  received, and may agree a different date with you.

These times are set for a project that one person maintains, with no one who stands in for the
maintainer. A report that arrives while the maintainer is away waits for their return, so its
acknowledgement and assessment can come later than the times above; the 90 days still count from the
day the report is received. The 90 days follow the deadline that Google Project Zero's vulnerability
disclosure policy set when it was read on 20 November 2026
(<https://projectzero.google/vulnerability-disclosure-policy.html>). That page announces shorter
deadlines from 2 February 2027, which this policy has not adopted. The steps of receiving,
assessing, fixing and disclosing a report are based on ISO/IEC 29147 (vulnerability disclosure) and
ISO/IEC 30111 (vulnerability handling processes); this is not a claim of conformance to either
standard.

## Advisories and identifiers

A confirmed vulnerability is published as a GitHub security advisory on this repository, with
the affected and fixed versions. Its `GHSA-` identifier is the reference. For a vulnerability in
a released version, the maintainer requests a CVE identifier through GitHub, and the advisory
carries it once assigned. A vulnerability in the specification itself is published on
`loquitur-protocol`, and this repository's advisory points to it.

## Scope

In scope, for this repository:

- a verdict, status or exit code that differs from what the specification requires for the
  same input, above all a `PASS` that the specification does not allow;
- canonicalization, strict JSON loading, hashing, signature verification, registry link,
  trust-registry authorization and trust-root authentication;
- the directory reader: containment, links, reparse points and member names;
- content of a bundle or a host document that makes the verifier throw, hang or exhaust memory,
  beyond the known costs the README states under "Scope and limits": a manifest that declares
  many deeply nested names, and a registry entry or trust registry of any size, can cost much
  memory and time, and where the Node.js heap is about 2 GB such a manifest ends the process
  without a report;
- a network access, or any path outside the allow-list of
  `scripts/check-verdict-path-isolation.mjs`, reachable from the verdict path;
- the package contents, the publication guard and the build;
- documentation that would lead an integrator to an unsafe use or to a trust assumption the
  verifier does not support.

Out of scope here:

- the specification's rules, which `loquitur-protocol` owns, and the Python verifier, which
  `loquitur-verify-py` owns: report those on the repository that owns them;
- what the README lists under "What it does not verify" and "Scope and limits", such as anchor
  finality, registry inclusion, archive intake or an issuer's real-world identity: stating that
  one of them is absent is a correct reading of the documentation, not a finding;
- legal ownership, valuation correctness, regulatory compliance and the operation of a
  registry, which this package does not claim to establish.

## Retired key: `demo-key-1`

The private key of `demo-key-1`, a demo issuer key of the synthetic examples, is in the public
history of the `loquitur-schemas` repository. Anyone can sign with it, so a signature made with it
shows nothing about who made it. The key is treated as compromised and is retired: it must never
be trusted for anything, and no trust registry or trust-root document that an operator supplies
should list it as `active`.

The example of the trust-registry schema, `trust_registry.schema.json` in the protocol and in the
`loquitur-schemas` package, still lists `demo-key-1` with the status `active`, as release 0.1.0
published it. Its window ends one second before that example registry takes effect, so no
evaluation time inside the registry's window finds the key in force, but the status is the one
this section says no registry should give it. A documentation release changes no schema, so the
example stays so in release 0.1.1; release 0.2 is planned to list the key as `revoked`. Do not copy
that entry, or the example registry, into a trust registry. Section 15 of the protocol's
[`threat-model.md`](https://github.com/loquitur-dev/loquitur-protocol/blob/main/docs/specification/threat-model.md)
says the same.

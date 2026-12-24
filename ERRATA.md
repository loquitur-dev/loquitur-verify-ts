# Errata

The errata of each release of `loquitur-verify-ts`, newest first. `CHANGELOG.md` lists the same
corrections under `Errata` (and, for a key, under `Security`) in the section of the release that
carries them.

A release tag and its files never change, and the specification is cited by its bytes, so a
correction of a published text is made in a new release, never by editing the old one. An erratum
only describes better what a release already requires or does. A correction that changes what a
normative sentence requires, or a schema, the reason-code catalog, a vocabulary, the corpus, a
vector or the behavior of a verifier, is not an erratum: it is a change, made and classified as
`GOVERNANCE.md` of `loquitur-protocol` says.

## Errata in 0.1.1

These correct the text of release 0.1.0.

- `README.md`: `OFFLINE_REVIEW` means that nothing failed and a review reason holds; every
  requested check can still be established (`report-contract.md` section 3.2). The earlier
  text said a requested check is not established.
- `CONTRIBUTING.md`: pull requests are merged with *Rebase and merge* only.
- `SECURITY.md` and `threat-model.md` §15 of the protocol: the private key of the demo
  issuer key `demo-key-1` is in the public history of `loquitur-schemas`; the key is treated
  as compromised, is retired and must never be trusted for anything. The example of the
  trust-registry schema still lists it as `active`, as release 0.1.0 published it, since a
  documentation release changes no schema; release 0.2 is planned to list it as `revoked`.
- `CONTRIBUTING.md`: Dependabot's commits carry Dependabot's own sign-off line, whose address
  is not that of their author, and the maintainer reads each before it is merged. The earlier
  text said that every commit carries a sign-off matching its author.
- `CODE_OF_CONDUCT.md`: a conduct report that involves a vulnerability goes through
  `SECURITY.md`, or through a private channel agreed with the maintainer. The earlier text
  spoke of a "secure reporting channel", which `SECURITY.md` does not offer.
- `README.md`, "Status": the package is not for use with real assets.
- `README.md`, "Requirements": continuous integration runs the suite on Linux only; the
  maintainer also runs it on Windows, with no published record. The earlier text said the
  suite passes on Windows, which nothing published records.
- `README.md`: `examples/verify-test-vectors.mjs` verifies five of the 29 recorded cases and
  compares status, verdict, exit code and per-check results; the shared vectors record those
  values, not full reports, and the comparison of full reports between the two verifiers is the
  corpus's. The earlier text said the example verifies the bundles and that the vectors are full
  reports.
- `README.md`, "Scope and limits": the maintainer keeps the copies of corpus files in step by
  checks that are not published, a reader can compare them with the archive in
  `loquitur-protocol`, and the repository the corpus is built from is not published.
- `README.md`, "Signatures": the domain prefix of the signing message, whose bytes begin with
  `LOQUITUR`, is a fixed technical constant that identifies the format; it is not a trademark
  claim and does not change if the project's name changes.

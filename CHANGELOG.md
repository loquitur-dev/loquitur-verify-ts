# Changelog

All notable changes to `@loquitur/verify` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project targets semantic versioning once the public API stabilizes.

## [0.1.1] - 2026-12-31

A release of the 0.1 preview. It corrects and adds text, adds release and repository checks, and
fixes one place where the verifier did not do what the specification requires (see "Fixed"); it
changes no rule, schema, reason-code catalog, vocabulary, corpus or vector. The package version is
0.1.1. `ERRATA.md` lists the errata of this release. `CONFORMANCE_CONSUMER.json` still names
`loquitur-protocol-0.1.0` and the release set `loquitur-release-set-0.1.0`: release 0.1.1 of the
protocol changes no normative artifact, and the corpus is the same.

### Errata
These corrections change wording only. None changes behavior, a schema, the reason-code catalog,
a vocabulary or a vector.
- `README.md`: `OFFLINE_REVIEW` means that nothing failed and a review reason holds; every
  requested check can still be established (`report-contract.md` section 3.2). The earlier
  text said a requested check is not established.
- `CONTRIBUTING.md`: pull requests are merged with *Rebase and merge* only.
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

### Fixed
- When the host fails to read a bundle member that the manifest, P1 or envelope layer reads (a
  file locked by another program, a file the user may not read), the run is now `OFFLINE_FAIL`,
  verdict `FAIL`, exit 1, with the host error (`manifest_read_failed`, `p1_read_failed` or
  `envelope_read_failed`) among its errors, as `report-contract.md` section 3.1 and
  `bundle-objects.md` section 6 of the protocol require: the failure refuses the layer, and a
  refused layer fails. Release 0.1.0 reported `HOST_FAILURE`, exit 5. A host failure on a document
  beside the bundle (the receipt, the registry entry, the trust registry, the trust roots) refuses
  no layer and is still `HOST_FAILURE`, exit 5, when nothing else fails.
- Beside a registry entry, the same failures no longer make `registry_link` `null`. The documents
  the link reads are the entry and the receipt; for a member a layer reads, the link is judged
  over the digests that layer still has (`registry-link.md` section 4): a `manifest.json` the
  host failed to read has no digest, so the link does not hold (`false`); a host failure on any
  other member leaves the manifest digest, and the link holds unless the receipt names a P1
  digest that a P1 the host failed to read cannot give.

### Changed
- `SECURITY.md`: the response times are set for one maintainer with no deputy; during an
  absence a report waits, and the 90 days count from the day it is received. The 90 days follow
  Google Project Zero's disclosure deadline, whose policy page is linked with the date it was
  read, and the process is based on ISO/IEC 29147 and ISO/IEC 30111.
- `README.md`: the status says that one person maintains the project and that the
  specification, the schemas package, both reference verifiers, their tools and their tests
  were written with the help of AI tools.
- `.github/workflows/ci.yml`, the `siblings` job: each sibling is checked out at a full commit
  SHA that the job names before the checkout and checks after it: on a tag, the sibling's tag of
  the same name, waited for up to 20 minutes; on a pull request, the sibling's branch of the same
  name as the pull request's, or else its default branch; on a push to the default branch, its
  default branch. The job read the head of each sibling's default branch on every run before.
  `test/release-workflow.test.ts` runs the step that names the commits and the step that
  checks them.
- `.github/workflows/ci.yml`, the `siblings` job: where `loquitur-protocol` is checked out, the
  job extracts the conformance archive it pins, once the archive matches the digest and size of
  its `CONFORMANCE_LOCK.json` and the pin in `CONFORMANCE_CONSUMER.json`, and the suite then
  verifies every run the corpus declares; a corpus it cannot read fails the job instead of being
  skipped. No workflow ran this verifier on the corpus before.
- `test/corpus-roots.test.ts`: every run declared per intake is compared with the outcome of
  `directory_only`, the one intake this verifier declares, and a declared `trust_registry` of
  `null` is matched only by `null`. The test accepted whichever intake matched each run, and
  ignored a declared `null`. Two controls made from corpus cases show both cases found. A report
  with no `trust_registry` member does not reproduce a declared `null` either.
- `.github/workflows/release.yml`: a release tag needs the date in the heading of its
  `CHANGELOG.md` section, a day of the calendar; a dry run accepts the undated heading, as before.
- `.github/workflows/ci.yml`, the `dco` job: a commit whose author is Dependabot, matched by name
  and address, is not held to a sign-off that matches its author, as `CONTRIBUTING.md` says of
  Dependabot's commits; every other commit still is. `test/release-workflow.test.ts` runs the
  step over commits it makes.

### Security
- `SECURITY.md` and `threat-model.md` §15 of the protocol: the private key of the demo
  issuer key `demo-key-1` is in the public history of `loquitur-schemas`; the key is treated
  as compromised, is retired and must never be trusted for anything. The example of the
  trust-registry schema still lists it as `active`, as release 0.1.0 published it, since a
  documentation release changes no schema; release 0.2 is planned to list it as `revoked`.

### Added
- `README.md`, "Scope and limits", and `SECURITY.md`: the known costs within the input bounds, as
  `docs/preview-limitations.md` of `loquitur-protocol` lists them. A manifest that declares many
  deeply nested names costs much memory and time, and neither the registry entry nor the trust
  registry has a size bound. Where the Node.js heap is about 2 GB, such a manifest ends the
  process without a report.
- `README.md`: a section "How this project is built", the same in the four repositories.
- `README.md`: the license section says that Apache-2.0 includes a patent license, that a
  recipient who chooses MIT does not receive it, and that the project makes no other patent
  commitment.
- `allowed_signers`: the public SSH key that signs release tags, and in
  `docs/maintainers/releasing.md` how to check a tag with it and what the maintainer does if
  the key is compromised.
- `tools/check_commit_messages.py`, run by the `dco` job of the CI: commit messages are held to
  the commit-message rules of the style, with Dependabot's commits exempt, Dependabot matched by
  name and address together, and to the shapes of personal data and credentials below. The
  public-boundary tool says that it does not read commit messages and names this check.
- The public-boundary tool holds every tracked text file to the shapes of personal data and
  credentials: an email address other than the maintainer's GitHub no-reply address,
  Dependabot's addresses, the project's reporting address and those of the domains reserved for
  examples and tests; a path under a user's home directory; and a token in the form of a common
  service (GitHub, AWS, Slack, npm, PyPI, Google). A finding names the kind, the file and the
  line, never the value.
- `REUSE.toml` and `LICENSES/`: the copyright and license of every file, in the REUSE 3.3
  format, as `NOTICE` states them; no file carries a header of its own. A CI job runs
  `reuse lint`.
- `STABILITY.md`, linked from the README: what may change before 1.0.0, how a change is
  announced, that a breaking change gets a new protocol version and earlier vectors stay
  published, the gates of a profile's 1.0.0, and that nothing should be used for real assets
  before an independent review. The same text is in the four repositories.
- `ERRATA.md`: the errata of each release, with the rule for what an erratum is.
- `.github/workflows/ci.yml`, the `dependency-audit` job: `npm audit --audit-level=low` over the
  tree `package-lock.json` pins fails the run on a known advisory of any severity.
- `docs/maintainers/releasing.md`: a release made with the other repositories follows the order
  that `docs/maintainers/releasing.md` of `loquitur-protocol` gives.

## [0.1.0] - 2026-10-20

First release of `@loquitur/verify`, the TypeScript offline verifier for Loquitur evidence
bundles, as a preview. README.md states its status and its limits.

### Added
- `verifyBundle`: offline verification of a directory bundle, its manifest and declared file
  hashes, P1 and its canonical-input hash, and the envelope and its links, with every JSON
  member held to its closed contract.
- The named checks `structure`, `integrity`, `link` and `authorization`: the registry link,
  the issuer signature and trust-registry authorization at the operator's evaluation time, and
  the trust registry's authentication against a trust root supplied out of band.
- Keys compared as secp256k1 points, whatever their labels: a trust entry or a pinned root
  whose point another one carries, in any SEC1 encoding, is `TRUST_REGISTRY_AMBIGUOUS_KEY` or
  `AMBIGUOUS_ROOT_KEY`, so a revoked key listed again under another id authorizes nothing.
- Version gates on every versioned object: a well-formed later version is reported as
  `UNSUPPORTED_VERSION`, exit 4.
- Signing Envelope v2 verification. No earlier signing payload is defined.
- The report of loquitur-protocol `docs/specification/report-contract.md`, with the outcome
  table, the checks requested and established, and the review reasons.

// The declared runs of every corpus root named by LOQUITUR_CORPUS_ROOTS, reproduced by this
// verifier.
//
// LOQUITUR_CORPUS_ROOTS names corpus roots separated by the host's path separator (`;` on Windows,
// `:` elsewhere): an extraction of the pinned conformance archive, or any tree laid out as one,
// with `vectors/verify.json` and optionally `vectors/additional-negatives/expected.json` and
// `vectors/bundles/manifest.json`. Each run is verified as scripts/conformance-adapter.mjs verifies
// it, each document read by readDocumentPath from the path the run names (the registered
// vocabularies the run names included, and the corpus's baseline for a kind it names none of), and
// the members conformance-testing.md section 6 item 1 compares are compared: status, verdict, exit
// code, reason, error codes, the checks requested and established, the review reasons, the
// evaluation time, the trust-registry statuses and the object and version a version gate names, or,
// for a run declared refused, the refusal and its exit code. A declared `trust_registry` of `null`
// is reproduced only by `null`, and an object only by an object. This verifier declares one intake,
// `directory_only`, and a run declared per intake is reproduced by the declaration of that intake,
// the same for every run (conformance-testing.md section 6 item 1); a run that declares no outcome
// for it is a disagreement. Without the variable the corpus test skips, saying why, unless
// LOQUITUR_REQUIRE_CORPUS is set, as the CI job that extracts the pinned corpus sets it: there a
// missing corpus fails. The two controls at the end are made from cases of the first root, and show
// the comparison refusing a mixed intake and an ignored `null`.
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import test from "node:test";

import { readDocumentPath, verifyBundle } from "../src/verify.ts";
import { resolveOptions } from "../src/verify-core.ts";
import { VOCABULARY_KINDS } from "../src/vocabulary.ts";

const ROOTS = (process.env.LOQUITUR_CORPUS_ROOTS ?? "")
  .split(delimiter)
  .map((part) => part.trim())
  .filter((part) => part.length > 0);
const CORPUS_REQUIRED = ["1", "true", "yes", "on"].includes((process.env.LOQUITUR_REQUIRE_CORPUS ?? "").trim().toLowerCase());
const NO_CORPUS = ROOTS.length === 0 && !CORPUS_REQUIRED ? "LOQUITUR_CORPUS_ROOTS names no corpus root" : false;
/** The one intake this verifier declares: it reads directory bundles and no archive. */
const INTAKE = "directory_only";
const COMPARED = [
  "status",
  "verdict",
  "exit_code",
  "reason",
  "errors",
  "checks_requested",
  "checks_established",
  "review_reasons",
  "evaluation_time",
  "unsupported_version",
] as const;

type Run = Record<string, any>;

function declaredRuns(root: string): Map<string, Run> {
  const vectors = join(root, "vectors");
  const runs = new Map<string, Run>();
  const sources: Array<[string, string | null]> = [
    ["verify.json", null],
    ["additional-negatives/expected.json", "cases"],
    ["bundles/manifest.json", "cases"],
  ];
  for (const [relative, member] of sources) {
    const path = join(vectors, relative);
    if (!existsSync(path)) {
      if (relative === "verify.json") throw new Error(`${path} is not a corpus declaration file`);
      continue;
    }
    const document = JSON.parse(readFileSync(path, "utf8"));
    const items: Array<[string, Run]> =
      member === null ? Object.entries(document) : document[member].map((run: Run) => [run.id, run]);
    for (const [name, run] of items) {
      if (runs.has(name)) throw new Error(`${root}: the run ${name} is declared twice`);
      runs.set(name, run);
    }
  }
  return runs;
}

function surface(report: Run): Run {
  return {
    status: report.status,
    verdict: report.verdict,
    exit_code: report.exit_code,
    reason: report.outcome?.reason,
    errors: (report.errors ?? []).map((error: Run) => error.code),
    // A report always carries the member, so one that lacks it is not one that says null.
    trust_registry: report.trust_registry === undefined ? "absent" : report.trust_registry,
    checks_requested: report.checks_requested,
    checks_established: report.checks_established,
    review_reasons: report.review_reasons,
    evaluation_time: report.evaluation_time ?? null,
    unsupported_version: unsupportedVersion(report),
  };
}

function unsupportedVersion(report: Run): Run | null {
  const gate = (report.errors ?? []).find((error: Run) => error.code === "unsupported_version");
  return gate === undefined ? null : { object: gate.object, version: gate.version };
}

function differences(expected: Run, actual: Run): string[] {
  const found: string[] = [];
  for (const member of COMPARED) {
    if (member in expected && JSON.stringify(actual[member]) !== JSON.stringify(expected[member])) {
      found.push(`${member} is ${JSON.stringify(actual[member])}, declared ${JSON.stringify(expected[member])}`);
    }
  }
  // An absent declaration leaves trust_registry unconstrained; a declared null is matched only by
  // null, and a declared object only by an object, whose three statuses are then compared.
  if ("trust_registry" in expected) {
    const declared = expected.trust_registry;
    const got = actual.trust_registry;
    if (declared === null || got === null || typeof got !== "object") {
      if (declared !== got) found.push(`trust_registry is ${JSON.stringify(got)}, declared ${JSON.stringify(declared)}`);
    } else {
      for (const [member, value] of Object.entries(declared as Run)) {
        if (got[member] !== value) found.push(`trust_registry.${member} is ${JSON.stringify(got[member])}, declared ${JSON.stringify(value)}`);
      }
    }
  }
  return found;
}

function runOnce(vectors: string, run: Run): { report: Run | null; code: number } {
  const target = "bundle" in run ? join(vectors, "bundles", run.bundle) : join(vectors, run.input);
  const opts: Run = {};
  if (run.registry_entry) opts.registryEntry = readDocumentPath(join(vectors, run.registry_entry));
  if (run.trust_registry) opts.trustRegistry = readDocumentPath(join(vectors, run.trust_registry));
  if (run.trust_root) opts.trustRoots = readDocumentPath(join(vectors, run.trust_root));
  if (run.evaluation_time !== undefined && run.evaluation_time !== null) opts.evaluationTime = run.evaluation_time;
  // conformance-testing.md section 4.1: the vocabulary a run names for a kind, else the corpus's
  // baseline for it; a corpus that carries no vocabularies leaves the verifier's own.
  const vocabularies: Run = {};
  for (const kind of VOCABULARY_KINDS) {
    const named = run.vocabularies?.[kind];
    const baseline = join(vectors, "vocabularies", "baseline", `${kind}.json`);
    if (named) vocabularies[kind] = readDocumentPath(join(vectors, named));
    else if (existsSync(baseline)) vocabularies[kind] = readDocumentPath(baseline);
  }
  if (Object.keys(vocabularies).length > 0) opts.vocabularies = vocabularies;
  // A refused trust-root document, evaluation time or vocabulary (VocabularyError) is exit 64.
  try {
    resolveOptions(opts);
  } catch {
    return { report: null, code: 64 };
  }
  return { report: verifyBundle(target, opts) as unknown as Run, code: 0 };
}

function disagreements(root: string, intake: string = INTAKE): { count: number; found: string[] } {
  const vectors = join(root, "vectors");
  const runs = declaredRuns(root);
  const found: string[] = [];
  for (const [name, run] of runs) {
    // One intake for the whole invocation: the declaration of the other intake never stands in.
    let expected: Run | undefined = run.expected;
    if (expected === undefined && run.expected_by_intake !== undefined) {
      expected = (run.expected_by_intake as Record<string, Run>)[intake];
      if (expected === undefined) {
        found.push(`${name}: declares no outcome for the intake ${intake}`);
        continue;
      }
    }
    if (expected === undefined) {
      found.push(`${name}: declares no outcome`);
      continue;
    }
    const { report, code } = runOnce(vectors, run);
    if (expected.report === null) {
      if (report !== null || code !== expected.exit_code) found.push(`${name}: declared a refusal with exit ${expected.exit_code}`);
      continue;
    }
    if (report === null) {
      found.push(`${name}: refused with exit ${code}, declared a report`);
      continue;
    }
    for (const difference of differences(expected, surface(report))) found.push(`${name}: ${difference}`);
  }
  return { count: runs.size, found };
}

for (const root of ROOTS) {
  test(`every declared run under ${root} is reproduced`, () => {
    const { count, found } = disagreements(root);
    assert.deepEqual(found, [], `${found.length} of ${count} runs disagree:\n${found.join("\n")}`);
  });
}

test("the corpus roots are named", { skip: NO_CORPUS }, () => {
  assert.ok(ROOTS.length > 0, "LOQUITUR_REQUIRE_CORPUS is set, but LOQUITUR_CORPUS_ROOTS names no corpus root");
  for (const root of ROOTS) assert.ok(existsSync(join(root, "vectors", "verify.json")), `${root} holds no vectors/verify.json`);
});

test("a changed declaration is a disagreement", () => {
  const root = mkdtempSync(join(tmpdir(), "corpus-roots-"));
  try {
    const vectors = join(root, "vectors");
    mkdirSync(join(vectors, "bundles", "empty_bundle"), { recursive: true });
    const { report } = runOnce(vectors, { bundle: "empty_bundle" });
    const declared = Object.fromEntries(Object.entries(surface(report!)).filter(([key]) => (COMPARED as readonly string[]).includes(key)));
    for (const changed of [false, true]) {
      const expected = { ...declared, ...(changed ? { exit_code: 99 } : {}) };
      writeFileSync(join(vectors, "verify.json"), JSON.stringify({ r: { bundle: "empty_bundle", expected } }));
      const { count, found } = disagreements(root);
      assert.equal(count, 1);
      assert.equal(found.length > 0, changed, found.join("\n"));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a declared null trust registry is matched only by null, and an object only by an object", () => {
  const object = { authorization_status: "AUTHORIZED_ACTIVE_KEY", signature_status: "VALID_SIGNATURE", trust_registry_root_signature_status: "NO_PINNED_TRUST_ROOT" };
  assert.deepEqual(differences({ trust_registry: null }, { trust_registry: null }), []);
  assert.deepEqual(differences({ trust_registry: object }, { trust_registry: { ...object } }), []);
  assert.equal(differences({ trust_registry: null }, { trust_registry: object }).length, 1);
  assert.equal(differences({ trust_registry: object }, { trust_registry: null }).length, 1);
  assert.equal(differences({ trust_registry: object }, { trust_registry: { ...object, signature_status: null } }).length, 1);
  // A report without the member reproduces neither a declared null nor a declared object.
  assert.equal(surface({ trust_registry: null }).trust_registry, null);
  assert.equal(differences({ trust_registry: null }, surface({})).length, 1);
  assert.equal(differences({ trust_registry: object }, surface({})).length, 1);
  // An absent declaration constrains nothing.
  assert.deepEqual(differences({}, { trust_registry: object }), []);
});

/**
 * A corpus root in a new temporary directory holding only the runs `names` of verify.json under
 * `source`, each changed by `change`, and the files they name.
 */
function corpusOf(source: string, names: string[], change: (runs: Record<string, Run>) => void): string {
  const from = join(source, "vectors");
  const declared = JSON.parse(readFileSync(join(from, "verify.json"), "utf8")) as Record<string, Run>;
  const root = mkdtempSync(join(tmpdir(), "corpus-control-"));
  const vectors = join(root, "vectors");
  const copy = (relative: string) => {
    const target = join(vectors, relative);
    mkdirSync(dirname(target), { recursive: true });
    cpSync(join(from, relative), target, { recursive: true });
  };
  const runs: Record<string, Run> = {};
  for (const name of names) {
    const run = declared[name];
    assert.ok(run !== undefined, `${source} declares no run ${name}`);
    runs[name] = structuredClone(run);
    if (run.bundle) copy(join("bundles", run.bundle));
    for (const member of ["input", "registry_entry", "trust_registry", "trust_root"]) if (run[member]) copy(run[member]);
    for (const named of Object.values(run.vocabularies ?? {})) if (named) copy(named as string);
  }
  if (existsSync(join(from, "vocabularies", "baseline"))) copy(join("vocabularies", "baseline"));
  change(runs);
  writeFileSync(join(vectors, "verify.json"), JSON.stringify(runs));
  return root;
}

test("a mixed intake is a disagreement: one intake answers every run", { skip: NO_CORPUS }, () => {
  // Two archive cases, the first with its two declarations swapped. A verifier of either intake
  // reproduces one of the two cases and not the other; matching each case against whichever
  // declaration it reproduces would pass both.
  const names = ["archive_intake_absolute_name", "archive_intake_bytes_after_end_record"];
  const unchanged = corpusOf(ROOTS[0]!, names, () => {});
  const swapped = corpusOf(ROOTS[0]!, names, (runs) => {
    const first = runs[names[0]!]!.expected_by_intake;
    [first.archive, first.directory_only] = [first.directory_only, first.archive];
  });
  const missing = corpusOf(ROOTS[0]!, names, (runs) => { delete runs[names[1]!]!.expected_by_intake.directory_only; });
  try {
    assert.deepEqual(disagreements(unchanged).found, []);
    const found = disagreements(swapped).found;
    assert.ok(found.length > 0, "the swapped declaration was not found");
    for (const line of found) assert.ok(line.startsWith(`${names[0]}: `), line);
    assert.deepEqual(disagreements(missing).found, [`${names[1]}: declares no outcome for the intake directory_only`]);
  } finally {
    for (const root of [unchanged, swapped, missing]) rmSync(root, { recursive: true, force: true });
  }
});

test("a declared null trust registry is part of the compared surface", { skip: NO_CORPUS }, () => {
  // The case stops at a trust-registry row, so its report carries the three statuses; declared
  // null, the report's object is a disagreement, and the other members alone would not show it.
  const name = "authorization_active_with_revocation_reason_only";
  const unchanged = corpusOf(ROOTS[0]!, [name], () => {});
  const nulled = corpusOf(ROOTS[0]!, [name], (runs) => { runs[name]!.expected.trust_registry = null; });
  try {
    assert.deepEqual(disagreements(unchanged).found, []);
    assert.deepEqual(disagreements(nulled).found, [
      `${name}: trust_registry is {"authorization_status":"INVALID_TRUST_REGISTRY","signature_status":null,"trust_registry_root_signature_status":"ROOT_SIGNATURE_NOT_EVALUATED"}, declared null`,
    ]);
  } finally {
    for (const root of [unchanged, nulled]) rmSync(root, { recursive: true, force: true });
  }
});

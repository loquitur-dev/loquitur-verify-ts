// Two names a host's listing gives that conflict (bundle-objects.md section 2) refuse the run, in
// a reader the host builds as in the Node reader: folded by ASCII letter case, two names are equal,
// or one is a directory the other implies. Neither name is declared, so only the listing can
// show the conflict.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Bundle, FAIL, REVIEW, outcome } from "./bundle-kit.ts";
import { bundleReaderFromMap, verifyBundleFiles } from "../src/verify-core.ts";

const CHECKS = ["manifest_sha256", "manifest_files", "p1_sha256", "envelope_links"];

/** The members of a sealed link-valid bundle, as a map reader takes them, with `extra` beside them. */
function listed(extra: Record<string, string>): Record<string, unknown> {
  const map: Record<string, string> = {};
  for (const [name, data] of Bundle.linkValid().seal().files) map[name] = new TextDecoder().decode(data);
  const report = verifyBundleFiles(bundleReaderFromMap({ ...map, ...extra }));
  return { ...outcome(report, CHECKS), errors: report.errors.map((e) => e.code) };
}

test("a map reader listing two names that conflict fails the run with bundle_member_name_invalid", () => {
  const refused = {
    ...FAIL, manifest_sha256: true, manifest_files: false, p1_sha256: true, envelope_links: true,
    errors: ["bundle_member_name_invalid"],
  };
  assert.deepEqual(
    {
      case: listed({ "extra.txt": "undeclared\n", "EXTRA.TXT": "undeclared\n" }),
      directory: listed({ "extra": "undeclared\n", "EXTRA/inner.txt": "undeclared\n" }),
    },
    { case: refused, directory: refused },
  );
});

test("a map reader listing one undeclared name, with no conflict, is REVIEW and not refused", () => {
  const { status, verdict, exit_code, errors } = listed({ "extra.txt": "undeclared\n" });
  assert.deepEqual({ status, verdict, exit_code, errors }, { ...REVIEW, errors: [] });
});

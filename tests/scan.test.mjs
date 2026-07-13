import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";
import test from "node:test";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const scan = path.join(root, "src", "scan.mjs");

function scanJson(fixture) {
  const stdout = execFileSync(
    process.execPath,
    [scan, "--format", "json", path.join(root, "fixtures", fixture)],
    { encoding: "utf8" },
  );
  return JSON.parse(stdout);
}

function scanMarkdown(fixture) {
  return execFileSync(
    process.execPath,
    [scan, path.join(root, "fixtures", fixture)],
    { encoding: "utf8" },
  );
}

test("documentation-only fixture produces a quiet JSON report", () => {
  const report = scanJson("benign-skill");

  assert.equal(report.schemaVersion, "1.0.0");
  assert.equal(report.summary.findings, 0);
  assert.equal(report.summary.high, 0);
  assert.deepEqual(report.capabilities.observed, []);
  assert.deepEqual(report.capabilities.undeclared, []);
  assert.match(report.disclaimer, /STATIC heuristic scan, not a security audit/);
});

test("risky fixture surfaces every v1 category without exposing the token", () => {
  const report = scanJson("risky-skill");
  const categories = new Set(report.findings.map((finding) => finding.category));

  assert.deepEqual(
    [...categories].sort(),
    [
      "declared-capabilities",
      "executable-files",
      "install-hooks",
      "mutable-ref-fetches",
      "network-endpoints",
      "secret-patterns",
      "shell-execution",
      "writes-outside-repo",
    ],
  );
  assert.ok(report.summary.high >= 4);
  assert.deepEqual(report.capabilities.declared, ["filesystem-read"]);
  assert.deepEqual(report.capabilities.undeclared, [
    "execute-code",
    "install-hooks",
    "network-access",
    "shell-execution",
    "writes-outside-repo",
  ]);
  assert.doesNotMatch(JSON.stringify(report), /ghp_1234567890abcdefghijklmnopqrstuvwxyz/);
});

test("published schema describes the emitted report contract", () => {
  const schema = JSON.parse(
    fs.readFileSync(path.join(root, "schemas", "surface-report.schema.json"), "utf8"),
  );
  const report = scanJson("risky-skill");

  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
  for (const required of schema.required) {
    assert.ok(Object.hasOwn(report, required), `report is missing ${required}`);
  }
  assert.deepEqual(schema.properties.summary.required, [
    "risk",
    "findings",
    "info",
    "low",
    "medium",
    "high",
    "critical",
  ]);
});

test("default Markdown is severity-tagged and the checked-in example is current", () => {
  const benign = scanMarkdown("benign-skill").trim();
  const risky = scanMarkdown("risky-skill").trim();
  const example = fs.readFileSync(
    path.join(root, "examples", "surface-report.md"),
    "utf8",
  );

  assert.match(risky, /\| PS001 \| \*\*HIGH\*\* \|/);
  assert.match(risky, /STATIC heuristic scan, not a security audit/);
  assert.ok(example.includes(benign));
  assert.ok(example.includes(risky));
});

test("shell patterns, pinned refs, and arbitrary absolute writes are classified", () => {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "permission-surface-"));
  fs.writeFileSync(
    path.join(fixture, "sample.mjs"),
    [
      'import { exec } from "node:child_process";',
      'eval("synthetic")',
      'writeFileSync("/custom/location/output.txt", "synthetic");',
      `const pinned = "https://raw.githubusercontent.com/example/project/${"a".repeat(40)}/file.txt";`,
    ].join("\n"),
  );

  const stdout = execFileSync(
    process.execPath,
    [scan, "--format", "json", fixture],
    { encoding: "utf8" },
  );
  const report = JSON.parse(stdout);
  const categories = report.findings.map((finding) => finding.category);

  assert.equal(categories.filter((category) => category === "shell-execution").length, 2);
  assert.ok(categories.includes("network-endpoints"));
  assert.ok(!categories.includes("mutable-ref-fetches"));
  assert.ok(categories.includes("writes-outside-repo"));
});

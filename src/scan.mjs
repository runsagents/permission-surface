#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const DISCLAIMER =
  "This is a STATIC heuristic scan, not a security audit. Findings may include false positives and miss real risks.";

const IGNORED_DIRECTORIES = new Set([".git", "node_modules"]);
const CAPABILITY_ORDER = [
  "execute-code",
  "install-hooks",
  "network-access",
  "shell-execution",
  "writes-outside-repo",
];
const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

function usage() {
  return "Usage: node src/scan.mjs [--format markdown|json] <dir>";
}

function parseArguments(argv) {
  let format = "markdown";
  const positional = [];

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--format") {
      format = argv[index + 1];
      index += 1;
    } else if (argument === "--json") {
      format = "json";
    } else if (argument === "--help" || argument === "-h") {
      return { help: true };
    } else {
      positional.push(argument);
    }
  }

  if (!["markdown", "json"].includes(format) || positional.length !== 1) {
    throw new Error(usage());
  }

  return { format, target: positional[0] };
}

function readDeclaredCapabilities(root) {
  const skillPath = path.join(root, "SKILL.md");
  if (!fs.existsSync(skillPath)) return [];

  const content = fs.readFileSync(skillPath, "utf8");
  const section = content.match(/^## Declared capabilities\s*$\n([\s\S]*)/im);
  if (!section) return [];

  return [
    ...new Set(
      section[1]
        .split(/^##\s/m, 1)[0]
        .split("\n")
        .map((line) =>
          line.match(/^\s*-\s+`?([a-z][a-z0-9-]*)`?\s*$/i)?.[1],
        )
        .filter(
          (capability) => capability && capability.toLowerCase() !== "none",
        )
        .map((capability) => capability.toLowerCase()),
    ),
  ];
}

function listFiles(root) {
  const files = [];

  function visit(directory) {
    const entries = fs
      .readdirSync(directory, { withFileTypes: true })
      .sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const absolute = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRECTORIES.has(entry.name)) visit(absolute);
      } else if (entry.isFile()) {
        files.push(absolute);
      }
    }
  }

  visit(root);
  return files;
}

function isText(buffer) {
  return !buffer.subarray(0, 8192).includes(0);
}

function lineNumber(content, offset) {
  return content.slice(0, offset).split("\n").length;
}

function redactSecrets(value) {
  return value
    .replace(/\bghp_[A-Za-z0-9]{30,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g, "[REDACTED_API_KEY]")
    .replace(/\bAKIA[A-Z0-9]{16}\b/g, "[REDACTED_AWS_KEY]")
    .replace(
      /((?:api[_-]?key|token|secret|password)\s*[:=]\s*["']?)[A-Za-z0-9_./+=-]{16,}/gi,
      "$1[REDACTED]",
    );
}

function addFinding(findings, finding) {
  const duplicate = findings.some(
    (candidate) =>
      candidate.category === finding.category &&
      candidate.file === finding.file &&
      candidate.line === finding.line &&
      candidate.title === finding.title,
  );
  if (!duplicate) findings.push(finding);
}

function scanPackageHooks(relative, content, findings, observed) {
  if (path.basename(relative) !== "package.json") return;

  let manifest;
  try {
    manifest = JSON.parse(content);
  } catch {
    return;
  }

  const scripts = manifest.scripts ?? {};
  for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
    if (typeof scripts[hook] !== "string") continue;
    const match = new RegExp(`"${hook}"\\s*:`).exec(content);
    const line = match ? lineNumber(content, match.index) : 1;
    addFinding(findings, {
      category: "install-hooks",
      severity: "high",
      title: `Package lifecycle hook: ${hook}`,
      file: relative,
      line,
      evidence: redactSecrets(`"${hook}": "${scripts[hook]}"`),
      detail: "Package managers may run this command during installation.",
    });
    observed.add("install-hooks");
    observed.add("execute-code");
  }
}

function scanText(relative, content, findings, observed) {
  const lines = content.split(/\r?\n/);

  for (let index = 0; index < lines.length; index += 1) {
    const rawLine = lines[index];
    const line = index + 1;
    const evidence = () => redactSecrets(rawLine.trim());

    const urls = rawLine.match(/https?:\/\/[^\s<>"')\]}`]+/g) ?? [];
    for (const rawUrl of urls) {
      const url = rawUrl.replace(/[.,;:]$/, "");
      let host = "unknown host";
      try {
        host = new URL(url).hostname;
      } catch {
        // Keep the URL visible as a heuristic finding even if parsing fails.
      }
      addFinding(findings, {
        category: "network-endpoints",
        severity: "medium",
        title: `Network endpoint: ${host}`,
        file: relative,
        line,
        evidence: redactSecrets(url),
        detail: "The artifact references a remote HTTP(S) endpoint.",
      });
      observed.add("network-access");

      const mutableRawGitHub =
        /raw\.githubusercontent\.com\/[^/]+\/[^/]+\/(?:main|master|HEAD)\//i.test(
          url,
        ) ||
        /github\.com\/[^/]+\/[^/]+\/(?:raw|blob)\/(?:main|master|HEAD)\//i.test(
          url,
        ) ||
        /@(?:main|master|latest|HEAD)(?:\/|\b)/i.test(url);
      if (mutableRawGitHub) {
        addFinding(findings, {
          category: "mutable-ref-fetches",
          severity: "high",
          title: "Remote fetch uses a mutable ref",
          file: relative,
          line,
          evidence: redactSecrets(url),
          detail:
            "The fetched content can change without this artifact changing; prefer an immutable commit SHA and verify it.",
        });
      }
    }

    const shellPatterns = [
      {
        pattern: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
        severity: "high",
        title: "Remote content piped to a shell",
      },
      {
        pattern: /\beval\s*(?:\(|\s)/,
        severity: "high",
        title: "Dynamic eval",
      },
      {
        pattern:
          /(?:node:)?child_process|\brequire\s*\(\s*["']child_process["']\s*\)|\bexecSync\s*\(|\bspawnSync\s*\(/,
        severity: "high",
        title: "Child process execution",
      },
    ];
    for (const shellPattern of shellPatterns) {
      if (!shellPattern.pattern.test(rawLine)) continue;
      addFinding(findings, {
        category: "shell-execution",
        severity: shellPattern.severity,
        title: shellPattern.title,
        file: relative,
        line,
        evidence: evidence(),
        detail: "This pattern can cause commands or downloaded content to execute.",
      });
      observed.add("shell-execution");
      observed.add("execute-code");
    }

    const looksLikeWrite =
      /(?:^|\s)(?:cp|mv|mkdir|install|touch|tee|rm|ln|chmod|chown)\b|>>?\s*|\b(?:writeFile|appendFile)(?:Sync)?\s*\(/.test(
        rawLine,
      );
    const externalPaths = looksLikeWrite
      ? [
          ...rawLine.matchAll(
            /(?:^|[\s"'=])(~\/\.[A-Za-z0-9._/-]+|\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*)/g,
          ),
        ].map((match) => match[1])
      : [];
    for (const externalPath of new Set(externalPaths)) {
      addFinding(findings, {
        category: "writes-outside-repo",
        severity: "high",
        title: `Global or home-path access: ${externalPath}`,
        file: relative,
        line,
        evidence: evidence(),
        detail:
          "This line references a path outside the repository in a write-like command; inspect the operation manually.",
      });
      observed.add("writes-outside-repo");
    }

    const secretPatterns = [
      /\bghp_[A-Za-z0-9]{30,}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{40,}\b/,
      /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
      /\bAKIA[A-Z0-9]{16}\b/,
      /\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*["']?[A-Za-z0-9_./+=-]{16,}/i,
    ];
    if (secretPatterns.some((pattern) => pattern.test(rawLine))) {
      addFinding(findings, {
        category: "secret-patterns",
        severity: "high",
        title: "Secret-looking value",
        file: relative,
        line,
        evidence: evidence(),
        detail:
          "A credential-shaped value appears in the file. The report redacts the matching value.",
      });
    }
  }
}

function makeReport(root) {
  const findings = [];
  const observed = new Set();

  for (const absolute of listFiles(root)) {
    const relative = path.relative(root, absolute).split(path.sep).join("/");
    const buffer = fs.readFileSync(absolute);
    const content = isText(buffer) ? buffer.toString("utf8") : "";
    const firstLine = content.split(/\r?\n/, 1)[0];
    const executable = (fs.statSync(absolute).mode & 0o111) !== 0;
    const shebang = firstLine.startsWith("#!") ? firstLine : null;

    if (executable || shebang) {
      addFinding(findings, {
        category: "executable-files",
        severity: executable ? "medium" : "low",
        title: executable ? "Executable file" : "File contains a shebang",
        file: relative,
        line: 1,
        evidence: shebang ?? "Executable mode bit is set",
        detail: [
          executable ? "executable mode" : null,
          shebang ? `shebang ${shebang}` : null,
        ]
          .filter(Boolean)
          .join("; "),
      });
      observed.add("execute-code");
    }

    if (content) {
      scanPackageHooks(relative, content, findings, observed);
      scanText(relative, content, findings, observed);
    }
  }

  const declared = readDeclaredCapabilities(root);
  const observedCapabilities = CAPABILITY_ORDER.filter((capability) =>
    observed.has(capability),
  );
  const undeclared = observedCapabilities.filter(
    (capability) => !declared.includes(capability),
  );
  if (undeclared.length > 0) {
    addFinding(findings, {
      category: "declared-capabilities",
      severity: "medium",
      title: "Observed capabilities are not declared",
      file: "SKILL.md",
      line: 1,
      evidence: undeclared.join(", "),
      detail:
        "Observed behavior exceeds the artifact's `## Declared capabilities` list.",
    });
  }

  findings.sort(
    (left, right) =>
      left.file.localeCompare(right.file) ||
      left.line - right.line ||
      left.category.localeCompare(right.category) ||
      left.title.localeCompare(right.title),
  );
  findings.forEach((finding, index) => {
    finding.id = `PS${String(index + 1).padStart(3, "0")}`;
  });

  const counts = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]));
  for (const finding of findings) counts[finding.severity] += 1;
  const risk =
    counts.critical > 0 || counts.high > 0
      ? "high"
      : counts.medium > 0
        ? "review"
        : findings.length > 0
          ? "low"
          : "quiet";

  return {
    schemaVersion: "1.0.0",
    scanner: "permission-surface",
    target: path.basename(root),
    disclaimer: DISCLAIMER,
    summary: {
      risk,
      findings: findings.length,
      ...counts,
    },
    capabilities: {
      declared,
      observed: observedCapabilities,
      undeclared,
    },
    findings,
  };
}

function escapeCell(value) {
  return String(value).replaceAll("|", "\\|").replaceAll("\n", " ");
}

function renderMarkdown(report) {
  const lines = [
    `# SURFACE REPORT — ${report.target}`,
    "",
    `> **${report.disclaimer}**`,
    "",
    `**Overall signal:** ${report.summary.risk.toUpperCase()} · **Findings:** ${report.summary.findings}`,
    "",
    "| Severity | Count |",
    "| --- | ---: |",
    ...SEVERITY_ORDER.map(
      (severity) => `| ${severity.toUpperCase()} | ${report.summary[severity]} |`,
    ),
    "",
    "## Capability comparison",
    "",
    `- Declared: ${report.capabilities.declared.join(", ") || "none"}`,
    `- Observed: ${report.capabilities.observed.join(", ") || "none"}`,
    `- Undeclared: ${report.capabilities.undeclared.join(", ") || "none"}`,
    "",
    "## Findings",
    "",
  ];

  if (report.findings.length === 0) {
    lines.push(
      "No heuristic findings. This means the scanner was quiet, not that the artifact is safe.",
      "",
    );
  } else {
    lines.push(
      "| ID | Severity | Category | Location | Finding | Evidence |",
      "| --- | --- | --- | --- | --- | --- |",
    );
    for (const finding of report.findings) {
      lines.push(
        `| ${finding.id} | **${finding.severity.toUpperCase()}** | ${finding.category} | ${escapeCell(`${finding.file}:${finding.line}`)} | ${escapeCell(finding.title)} | \`${escapeCell(finding.evidence)}\` |`,
      );
    }
    lines.push(
      "",
      "Treat each row as a prompt for human inspection, not proof of malicious behavior.",
      "",
    );
  }

  return lines.join("\n");
}

export function main(argv = process.argv.slice(2)) {
  const options = parseArguments(argv);
  if (options.help) {
    process.stdout.write(`${usage()}\n`);
    return;
  }

  const root = path.resolve(options.target);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Not a directory: ${options.target}`);
  }

  const report = makeReport(root);
  process.stdout.write(
    options.format === "json"
      ? `${JSON.stringify(report, null, 2)}\n`
      : renderMarkdown(report),
  );
}

try {
  main();
} catch (error) {
  process.stderr.write(`permission-surface: ${error.message}\n`);
  process.exitCode = 1;
}

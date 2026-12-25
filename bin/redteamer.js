#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { runAudit } from "../lib/report.js";
import { countBySeverity } from "../lib/rules.js";

const VERSION = "0.1.0";
const WEB_APP = "https://redteamer.vercel.app/local-audit";
const SEVERITIES = ["Critical", "High", "Medium", "Low"];

const HELP = `RedTeamer local audit (metadata only)

Usage:
  npx redteamer audit [dir] [options]
  npx redteamer --help
  npx redteamer --version

Commands:
  audit [dir]     Scan a project folder on this computer (default: current folder)
                  and write redteamer-report.json. No code or secrets leave the machine.

Options:
  --out <file>       Write the report to this file (default: redteamer-report.json in the scanned folder)
  --stack "<text>"   Set the projectStack line in the report (default: detected from package.json)
  --fail-on <level>  Exit with code 2 when a finding has this severity or worse
                     (critical, high, medium, low). Default: never fail.
  --help, -h         Show this help
  --version, -v      Show the version

Examples:
  npx redteamer audit
  npx redteamer audit ./my-app --out redteamer-report.json
  npx redteamer audit --fail-on high

Next step:
  Import redteamer-report.json at ${WEB_APP}
  so the web app can show one fix prompt for all findings and AI analysis.

Privacy:
  Metadata only: the report holds file paths, issue titles, short summaries,
  categories and severity. It never holds source code, secret values or env values.
`;

function fail(message) {
  process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
}

function parseArgs(argv) {
  const args = [...argv];
  const opts = {
    command: null,
    target: null,
    out: null,
    stack: null,
    failOn: "never",
    help: false,
    version: false,
  };

  while (args.length > 0) {
    const arg = args.shift();
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--version" || arg === "-v") {
      opts.version = true;
    } else if (arg === "--out") {
      opts.out = args.shift();
      if (!opts.out) fail("--out needs a file path.");
    } else if (arg.startsWith("--out=")) {
      opts.out = arg.slice("--out=".length);
    } else if (arg === "--stack") {
      opts.stack = args.shift();
      if (!opts.stack) fail("--stack needs a text value.");
    } else if (arg.startsWith("--stack=")) {
      opts.stack = arg.slice("--stack=".length);
    } else if (arg === "--fail-on") {
      const value = args.shift();
      if (!value) fail("--fail-on needs critical, high, medium or low.");
      opts.failOn = value.toLowerCase();
    } else if (arg.startsWith("--fail-on=")) {
      opts.failOn = arg.slice("--fail-on=".length).toLowerCase();
    } else if (arg.startsWith("-")) {
      fail(`Unknown option: ${arg}`);
    } else if (!opts.command) {
      opts.command = arg;
    } else if (!opts.target) {
      opts.target = arg;
    } else {
      fail(`Unexpected argument: ${arg}`);
    }
  }

  if (!["never", ...SEVERITIES.map((s) => s.toLowerCase())].includes(opts.failOn)) {
    fail("--fail-on must be critical, high, medium or low.");
  }
  return opts;
}

async function run() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (opts.help || !opts.command) {
    process.stdout.write(HELP);
    return;
  }
  if (opts.command !== "audit") {
    fail(`Unknown command: ${opts.command}. Run npx redteamer --help for help.`);
  }

  const root = path.resolve(process.cwd(), opts.target ?? ".");
  let report;
  let fileCount;
  try {
    ({ report, fileCount } = await runAudit({ root, stack: opts.stack ?? undefined }));
  } catch (err) {
    fail(err instanceof Error ? err.message : "The scan could not run.");
    return;
  }

  const outPath = opts.out ? path.resolve(process.cwd(), opts.out) : path.join(root, "redteamer-report.json");
  const text = `${JSON.stringify(report, null, 2)}\n`;
  if (Buffer.byteLength(text, "utf8") > 1_000_000) {
    fail("The report is larger than 1 MB. Scan a smaller folder.");
  }
  await writeFile(outPath, text, "utf8");

  const counts = countBySeverity(report.findings);
  const lines = [];
  lines.push("RedTeamer local audit");
  lines.push(`Folder: ${root}`);
  lines.push(`Files scanned: ${fileCount}`);
  lines.push(`Stack: ${report.projectStack}`);
  lines.push(
    `Findings: ${report.findings.length} (Critical ${counts.Critical}, High ${counts.High}, Medium ${counts.Medium}, Low ${counts.Low})`,
  );
  lines.push("");
  if (report.findings.length === 0) {
    lines.push("No common issues found. This is a basic pattern check, not a full audit.");
  } else {
    for (const f of report.findings) {
      lines.push(`  [${f.severity}] ${f.category} - ${f.filePath}`);
      lines.push(`      ${f.issueTitle}`);
      lines.push(`      ${f.summary}`);
    }
  }
  lines.push("");
  lines.push(`Report written: ${outPath}`);
  lines.push("Metadata only: no source code, secret values or env values are in the report.");
  lines.push(`Next: import redteamer-report.json at ${WEB_APP}`);
  process.stdout.write(`${lines.join("\n")}\n`);

  if (opts.failOn !== "never") {
    const limit = SEVERITIES.indexOf(opts.failOn.charAt(0).toUpperCase() + opts.failOn.slice(1));
    const hit = report.findings.some((f) => SEVERITIES.indexOf(f.severity) <= limit);
    if (hit) process.exitCode = 2;
  }
}

run().catch((err) => {
  fail(err instanceof Error ? err.message : "Unexpected error.");
});

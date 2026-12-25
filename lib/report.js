import { collectFiles } from "./scan.js";
import { detectStack, sanitizeStack } from "./stack.js";
import { scanFiles } from "./rules.js";
import { scanDeepFiles } from "./deep-rules.js";

// Shared limits with the RedTeamer web app validator.
export const LIMITS = {
  reportBytes: 1_000_000,
  findings: 500,
  stack: 120,
  title: 160,
  summary: 500,
  filePath: 300,
  id: 100,
};

const SEVERITY_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };

function clean(value, max) {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/`{3,}|~{3,}/g, "")
    .replace(/\s{2,}/g, " ")
    .trim()
    .slice(0, max);
}

export function buildReport({ projectStack, findings, now = new Date() }) {
  const cleanFindings = [];
  const seenIds = new Set();
  for (const item of findings.slice(0, LIMITS.findings)) {
    let id = clean(item.id, LIMITS.id);
    let n = 2;
    while (seenIds.has(id)) {
      id = clean(`${item.id.slice(0, LIMITS.id - 4)}-${n}`, LIMITS.id);
      n += 1;
    }
    seenIds.add(id);
    cleanFindings.push({
      id,
      category: item.category,
      severity: item.severity,
      filePath: clean(item.filePath, LIMITS.filePath),
      issueTitle: clean(item.issueTitle, LIMITS.title),
      summary: clean(item.summary, LIMITS.summary),
    });
  }
  return {
    projectStack: clean(projectStack, LIMITS.stack) || "Unknown stack",
    generatedAt: now.toISOString(),
    findings: cleanFindings,
  };
}

export async function runAudit({ root, stack }) {
  const files = await collectFiles(root);
  const projectStack = stack ? sanitizeStack(stack) : detectStack(root);
  const findings = [...scanFiles(files), ...scanDeepFiles(files)].sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (bySeverity !== 0) return bySeverity;
    return a.filePath.localeCompare(b.filePath) || a.issueTitle.localeCompare(b.issueTitle);
  });
  const report = buildReport({ projectStack, findings });
  return { report, fileCount: files.length };
}

import { createHash } from "node:crypto";
import { CODE_EXTS } from "./scan.js";

const SEVERITY_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const ID_PREFIX = { RLS: "rls", Secrets: "secret", Auth: "auth", API: "api", Config: "config" };

// These are metadata-only checks. The scanner never copies a matched value,
// code line, secret or URL into the report. It writes fixed, plain-English text.
const SECRET_PATTERNS = [
  { label: "an API key", re: /\bsk-[A-Za-z0-9_-]{16,}/ },
  { label: "a Stripe key", re: /\bsk_(?:live|test)_[A-Za-z0-9]{10,}/ },
  { label: "an AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "a GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/ },
  { label: "a Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}/ },
  { label: "a private key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { label: "a login token", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/ },
  {
    label: "a database URL with a password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/"']+:[^@\s/"']+@/i,
  },
];

const PUBLIC_SECRET_ENV =
  /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|API_KEY|TOKEN)[A-Z0-9_]*\b/g;

function oneLine(value, max) {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/`{3,}|~{3,}/g, "")
    .replace(/\s{2,}/g, " ")
    .trim()
    .slice(0, max);
}

function makeId(category, key, seen) {
  const digest = createHash("sha1").update(key).digest("hex").slice(0, 8);
  const base = `${ID_PREFIX[category]}-${digest}`;
  let id = base;
  let n = 2;
  while (seen.has(id)) {
    id = `${base}-${n}`;
    n += 1;
  }
  seen.add(id);
  return id;
}

function addFinding(list, seen, item) {
  const id = makeId(item.category, `${item.rule}:${item.filePath}:${item.key ?? ""}`, seen);
  list.push({
    id,
    category: item.category,
    severity: item.severity,
    filePath: oneLine(item.filePath, 300),
    issueTitle: oneLine(item.issueTitle, 160),
    summary: oneLine(item.summary, 500),
  });
}

function isClientFile(file) {
  return /^\s*["']use client["']/.test(file.content.slice(0, 300));
}

function isRouteFile(rel) {
  const posix = rel.replace(/\\/g, "/");
  return (
    /(?:^|\/)app\/api\/(?:.*\/)?route\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(posix) ||
    /(?:^|\/)pages\/api\/.*\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(posix)
  );
}

function checkSecrets(files, findings, seen) {
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext)) continue;

    for (const pattern of SECRET_PATTERNS) {
      if (!pattern.re.test(file.content)) continue;
      addFinding(findings, seen, {
        rule: "secret-value",
        filePath: file.rel,
        category: "Secrets",
        severity: "Critical",
        issueTitle: "Possible hardcoded secret in source",
        summary: `This file contains text that looks like ${pattern.label}. Move it to a server-only environment variable and rotate the old value.`,
      });
      break;
    }

    const envNames = new Set();
    for (const match of file.content.matchAll(PUBLIC_SECRET_ENV)) {
      envNames.add(match[0]);
    }
    if (envNames.size > 0) {
      const name = oneLine([...envNames][0], 80);
      addFinding(findings, seen, {
        rule: "public-secret-env",
        filePath: file.rel,
        category: "Secrets",
        severity: "High",
        issueTitle: "Secret-like value uses a public environment prefix",
        summary: `The name ${name} has a public client prefix. Use a server-only variable name and read it only in server code.`,
      });
    }

    if (isClientFile(file) && /SERVICE_ROLE/i.test(file.content)) {
      addFinding(findings, seen, {
        rule: "client-server-key",
        filePath: file.rel,
        category: "Secrets",
        severity: "High",
        issueTitle: "Server key name is used in a browser component",
        summary:
          "A file that starts with use client refers to a server key name. Move that code to a server route or server action so the key never reaches the browser.",
      });
    }
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function checkRls(files, findings, seen) {
  const sqlFiles = files.filter((file) => file.ext === ".sql");
  if (sqlFiles.length === 0) return;
  const allSql = sqlFiles.map((file) => file.content).join("\n");

  for (const file of sqlFiles) {
    const tableRe =
      /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(?:public)\.)?["`[]?([A-Za-z0-9_]+)["`\]]?/gi;
    const tables = new Set();
    for (const match of file.content.matchAll(tableRe)) {
      const table = match[1].toLowerCase();
      if (table) tables.add(table);
    }
    for (const table of tables) {
      const rlsRe = new RegExp(
        `alter\\s+table\\s+(?:only\\s+)?(?:(?:public)\\.)?["\`\\[]?${escapeRegExp(table)}["\`\\]]?\\s+enable\\s+row\\s+level\\s+security`,
        "i",
      );
      if (rlsRe.test(allSql)) continue;
      addFinding(findings, seen, {
        rule: "rls-missing",
        filePath: file.rel,
        category: "RLS",
        severity: "Critical",
        issueTitle: `Row Level Security is off on ${table}`,
        summary: `The ${table} table has no enable row level security statement in the SQL files. Turn it on and add a policy that checks auth.uid() against the owner column.`,
        key: table,
      });
    }

    if (/(?:using|with\s+check)\s*\(\s*true\s*\)/i.test(file.content)) {
      addFinding(findings, seen, {
        rule: "rls-policy-true",
        filePath: file.rel,
        category: "RLS",
        severity: "High",
        issueTitle: "Row Level Security policy allows every user",
        summary:
          "A Row Level Security policy uses using (true) or with check (true), so every row is open to every user. Replace it with a check that the row belongs to the signed-in user.",
      });
    }
  }
}

function checkRoutes(files, findings, seen) {
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext) || !isRouteFile(file.rel)) continue;

    const handlesData =
      /\.from\(|supabase|prisma|mongoose|drizzle|\bdb\.|sql`|query\(|stripe/i.test(file.content);
    const hasAuthCheck =
      /requireUser|getUser|getSession|getServerSession|currentUser|verifyToken|verifyAuth|withAuth|auth\s*\(|clerk|getAuth|jwt\.verify|session\.user|user_id/i.test(
        file.content,
      );

    if (handlesData && !hasAuthCheck) {
      addFinding(findings, seen, {
        rule: "route-no-auth",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: "API route may not check the signed-in user",
        summary:
          "This API route reads or writes data but no server-side sign-in check was found. Check the user on the server and confirm the user owns each record before you return or change it.",
      });
    }

    const authPath = /(login|signin|sign-in|signup|sign-up|register|auth)/i.test(file.rel);
    const checksPassword = /bcrypt|compare|createUser|signInWithPassword|password/i.test(file.content);
    const hasRateLimit = /rate.?limit|ratelimit|upstash|slowDown|throttle/i.test(file.content);
    if (authPath && checksPassword && !hasRateLimit) {
      addFinding(findings, seen, {
        rule: "route-no-rate-limit",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: "Login or signup route may have no rate limit",
        summary:
          "This login, signup or auth route accepts repeated attempts and no rate limit was found. Add a limit for each IP address and account.",
      });
    }
  }
}

function checkCodePatterns(files, findings, seen) {
  const codeFiles = files.filter((file) => CODE_EXTS.has(file.ext));

  for (const file of codeFiles) {
    const content = file.content;

    if (/\b(?:select|insert|update|delete)\b[^;\n]*(?:\+|\$\{)/i.test(content)) {
      addFinding(findings, seen, {
        rule: "sql-concat",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: "SQL query is built with text joins",
        summary:
          "A SQL query is built with joined text or template values, which can cause SQL injection. Use placeholders like $1 and pass the values in a list.",
      });
    }

    if (/\beval\s*\(|new\s+Function\s*\(/.test(content)) {
      addFinding(findings, seen, {
        rule: "eval",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: "Code runs text as code",
        summary:
          "eval or new Function can run attack text with your app access. Remove it and use a safe parser instead.",
      });
    }

    if (/dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\(/.test(content)) {
      addFinding(findings, seen, {
        rule: "xss",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: "HTML can inject scripts (XSS)",
        summary:
          "Raw HTML is written from code without a sanitizer. Render plain text or clean the HTML with a trusted sanitizer first.",
      });
    }

    if (/Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|cors\(\s*\)/i.test(content)) {
      addFinding(findings, seen, {
        rule: "cors-wildcard",
        filePath: file.rel,
        category: "Config",
        severity: "Medium",
        issueTitle: "CORS allows any origin",
        summary:
          "The CORS setting allows any website to call your API from a browser. Allow only your own domains in the origin list.",
      });
    }

    if (/http:\/\/(?!localhost|127\.0\.0\.1)/i.test(content)) {
      addFinding(findings, seen, {
        rule: "plain-http",
        filePath: file.rel,
        category: "Config",
        severity: "Low",
        issueTitle: "Plain HTTP link found",
        summary: "A plain HTTP address is used. Use https for every link and API call.",
      });
    }

    if (/console\.(?:log|debug|info)\([^)]*(?:token|key|secret|password|authorization)/i.test(content)) {
      addFinding(findings, seen, {
        rule: "log-private-data",
        filePath: file.rel,
        category: "Secrets",
        severity: "Medium",
        issueTitle: "Log may print private data",
        summary:
          "A log line mentions a token, key, password or authorization value. Remove the log or print only a safe id.",
      });
    }
  }
}

export function scanFiles(files) {
  const findings = [];
  const seen = new Set();

  checkSecrets(files, findings, seen);
  checkRls(files, findings, seen);
  checkRoutes(files, findings, seen);
  checkCodePatterns(files, findings, seen);

  findings.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (bySeverity !== 0) return bySeverity;
    return a.filePath.localeCompare(b.filePath) || a.issueTitle.localeCompare(b.issueTitle);
  });

  return findings;
}

export function countBySeverity(findings) {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

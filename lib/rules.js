import { createHash } from "node:crypto";
import { CODE_EXTS } from "./scan.js";

const SEVERITY_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const ID_PREFIX = { RLS: "rls", Secrets: "secret", Auth: "auth", API: "api", Config: "config" };

// These are metadata-only checks. The scanner never copies a matched value,
// code line, secret or URL into the report. It writes fixed, plain-English text
// plus safe location details such as line numbers, table names, route names,
// environment variable names and policy names.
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

function lineAt(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function lineOf(content, match) {
  return match ? lineAt(content, match.index ?? 0) : 1;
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
  const id = makeId(
    item.category,
    `${item.rule}:${item.filePath}:${item.key ?? ""}:${item.line ?? ""}`,
    seen,
  );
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

function routePath(rel) {
  const posix = rel.replace(/\\/g, "/");
  const appMatch = posix.match(/(?:^|\/)app(\/.*)\/route\.(?:ts|tsx|js|jsx|mjs|cjs)$/);
  if (appMatch) return appMatch[1] || "/";
  const pagesMatch = posix.match(/(?:^|\/)pages(\/api\/.*)\.(?:ts|tsx|js|jsx|mjs|cjs)$/);
  if (pagesMatch) return pagesMatch[1];
  return `/${posix}`;
}

function routeMethods(content) {
  const found = [];
  const re = /export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
  for (const match of content.matchAll(re)) found.push(match[1]);
  return [...new Set(found)];
}

function checkSecrets(files, findings, seen) {
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext)) continue;

    for (const pattern of SECRET_PATTERNS) {
      const match = pattern.re.exec(file.content);
      if (!match) continue;
      const line = lineOf(file.content, match);
      const label = pattern.label.replace(/^an? /, "");
      addFinding(findings, seen, {
        rule: "secret-value",
        filePath: file.rel,
        category: "Secrets",
        severity: "Critical",
        issueTitle: `Hardcoded ${label} found in source (line ${line})`,
        summary: `Line ${line} contains text that looks like ${pattern.label}. Move it to a server-only environment variable, rotate the old value and check your git history for the leaked key.`,
        key: "secret-value",
        line,
      });
      break;
    }

    const envNames = new Map();
    for (const match of file.content.matchAll(PUBLIC_SECRET_ENV)) {
      if (!envNames.has(match[0])) envNames.set(match[0], lineAt(file.content, match.index ?? 0));
    }
    if (envNames.size > 0) {
      const [name, line] = [...envNames.entries()][0];
      addFinding(findings, seen, {
        rule: "public-secret-env",
        filePath: file.rel,
        category: "Secrets",
        severity: "High",
        issueTitle: `Public environment prefix on ${oneLine(name, 60)} (line ${line})`,
        summary: `Line ${line} reads ${name}. The public prefix ships this value to the browser bundle. Rename it to a server-only variable and read it only in server code.`,
        key: name,
        line,
      });
    }

    if (isClientFile(file) && /SERVICE_ROLE/i.test(file.content)) {
      const match = /SERVICE_ROLE[^\n"'`]{0,80}/i.exec(file.content);
      const line = lineOf(file.content, match);
      addFinding(findings, seen, {
        rule: "client-server-key",
        filePath: file.rel,
        category: "Secrets",
        severity: "High",
        issueTitle: `Server key name is used in a browser component (line ${line})`,
        summary: `This file starts with use client and mentions a server key name at line ${line}. Move that call to a server route or server action so the key never reaches the browser.`,
        key: "client-server-key",
        line,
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

  const policyRe =
    /create\s+policy\s+(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z0-9_]+))\s+on\s+(?:(?:public)\.)?["`[]?([A-Za-z0-9_]+)["`\]]?([\s\S]*?);/gi;
  const tablesWithPolicies = new Set();
  for (const match of allSql.matchAll(new RegExp(policyRe.source, "gi"))) {
    const table = (match[5] ?? "").toLowerCase();
    if (table) tablesWithPolicies.add(table);
  }

  for (const file of sqlFiles) {
    const content = file.content;

    const disableRe =
      /alter\s+table\s+(?:only\s+)?(?:(?:public)\.)?["`[]?([A-Za-z0-9_]+)["`\]]?\s+disable\s+row\s+level\s+security/gi;
    for (const match of content.matchAll(disableRe)) {
      const table = match[1].toLowerCase();
      const line = lineAt(content, match.index ?? 0);
      addFinding(findings, seen, {
        rule: "rls-disabled",
        filePath: file.rel,
        category: "RLS",
        severity: "Critical",
        issueTitle: `Row Level Security is turned off on ${table} (line ${line})`,
        summary: `Line ${line} runs ALTER TABLE ... DISABLE ROW LEVEL SECURITY on public.${table}. Remove that statement, enable RLS again and keep owner-based policies on the table.`,
        key: table,
        line,
      });
    }

    const tableRe =
      /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(?:public)\.)?["`[]?([A-Za-z0-9_]+)["`\]]?/gi;
    const tables = new Map();
    for (const match of content.matchAll(tableRe)) {
      const table = match[1].toLowerCase();
      if (table && !tables.has(table)) tables.set(table, lineAt(content, match.index ?? 0));
    }

    for (const [table, createdLine] of tables) {
      const rlsRe = new RegExp(
        `alter\\s+table\\s+(?:only\\s+)?(?:(?:public)\\.)?["\\\`\\[]?${escapeRegExp(table)}["\\\`\\]]?\\s+enable\\s+row\\s+level\\s+security`,
        "i",
      );
      const enabledMatch = rlsRe.exec(allSql);
      if (!enabledMatch) {
        addFinding(findings, seen, {
          rule: "rls-missing",
          filePath: file.rel,
          category: "RLS",
          severity: "Critical",
          issueTitle: `Row Level Security is off on ${table} (line ${createdLine})`,
          summary: `public.${table} is created at line ${createdLine} and no enable row level security statement exists in the scanned SQL files. Turn on RLS and add owner-based policies for select, insert, update and delete.`,
          key: table,
          line: createdLine,
        });
        continue;
      }
      if (!tablesWithPolicies.has(table)) {
        addFinding(findings, seen, {
          rule: "rls-policy-missing",
          filePath: file.rel,
          category: "RLS",
          severity: "Medium",
          issueTitle: `RLS is on for ${table} but the table has no policy (line ${createdLine})`,
          summary: `public.${table} is created at line ${createdLine} and RLS is enabled, but no CREATE POLICY for this table exists in the scanned SQL files. Signed-in users cannot use the table until you add policies for each operation.`,
          key: table,
          line: createdLine,
        });
      }
    }

    const policyScanRe = new RegExp(policyRe.source, "gi");
    for (const match of content.matchAll(policyScanRe)) {
      const policy = (match[1] ?? match[2] ?? match[3] ?? match[4] ?? "unnamed").trim();
      const table = (match[5] ?? "unknown").toLowerCase();
      const body = match[6] ?? "";
      const openMatch = /(using|with\s+check)\s*\(\s*true\s*\)/i.exec(body);
      if (!openMatch) continue;
      const line = lineAt(content, match.index ?? 0);
      const clause = openMatch[1].toLowerCase().replace(/\s+/g, " ");
      addFinding(findings, seen, {
        rule: "rls-policy-true",
        filePath: file.rel,
        category: "RLS",
        severity: "High",
        issueTitle: `Row Level Security policy ${oneLine(policy, 50)} on ${table} allows every user (line ${line})`,
        summary: `Policy ${oneLine(policy, 60)} on public.${table} at line ${line} uses ${clause} (true), so every row is open. Replace it with an owner check such as auth.uid() = user_id, and test with two different users.`,
        key: `${table}:${policy}`,
        line,
      });
    }
  }

}

function checkRoutes(files, findings, seen) {
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext) || !isRouteFile(file.rel)) continue;

    const content = file.content;
    const path = routePath(file.rel);
    const methods = routeMethods(content);
    const methodLabel = methods.length > 0 ? methods.join(", ") : "handler";
    const routeLabel = `${methodLabel} ${oneLine(path, 70)}`;

    const dataMatch =
      /\.from\(|supabase|prisma|mongoose|drizzle|\bdb\.|sql`|query\(|stripe/i.exec(content);
    const handlesData = Boolean(dataMatch);
    const hasAuthCheck =
      /requireUser|getUser|getSession|getServerSession|currentUser|verifyToken|verifyAuth|withAuth|auth\s*\(|clerk|getAuth|jwt\.verify|session\.user|user_id/i.test(
        content,
      );

    if (handlesData && !hasAuthCheck) {
      const line = lineOf(content, dataMatch);
      addFinding(findings, seen, {
        rule: "route-no-auth",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `API route may not check the signed-in user (${routeLabel}; line ${line})`,
        summary: `Route ${routeLabel} touches data at line ${line} but no server-side sign-in check was found. Check the session on the server and confirm the user owns each record before you return or change it.`,
        key: "route-no-auth",
        line,
      });
    }

    const dynamicRoute = /\[[^\]]+\]/.test(path) || /searchParams|req\.query|request\.query|request\.nextUrl/.test(content);
    const hasOwnerCheck =
      /user_id|userId|owner|created_by|account_id|organisation_id|organization_id|tenant_id|team_id|auth\.uid|\.eq\(\s*["'](?:user|owner)/i.test(
        content,
      );
    if (handlesData && hasAuthCheck && dynamicRoute && !hasOwnerCheck) {
      const line = lineOf(content, dataMatch);
      addFinding(findings, seen, {
        rule: "route-no-owner-check",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `API route may not check the record owner (${routeLabel}; line ${line})`,
        summary: `Route ${routeLabel} takes a record id or filter from the request and uses data at line ${line}, but no owner check was found. Filter by the signed-in user id or return 404 when the row owner does not match.`,
        key: "route-no-owner-check",
        line,
      });
    }

    const authPath = /(login|signin|sign-in|signup|sign-up|register|auth)/i.test(file.rel);
    const checksPassword = /bcrypt|compare|createUser|signInWithPassword|password/i.test(content);
    const hasRateLimit = /rate.?limit|ratelimit|upstash|slowDown|throttle/i.test(content);
    if (authPath && checksPassword && !hasRateLimit) {
      const line = lineOf(content, /bcrypt|compare|createUser|signInWithPassword|password/i.exec(content));
      addFinding(findings, seen, {
        rule: "route-no-rate-limit",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `Login or signup route may have no rate limit (${routeLabel}; line ${line})`,
        summary: `Route ${routeLabel} handles a password at line ${line} and no rate limit was found. Add a limit for each IP address and each account, and return 429 with a short wait message.`,
        key: "route-no-rate-limit",
        line,
      });
    }

    const webhookRoute = /(webhook|stripe)/i.test(file.rel) || /webhook/i.test(content);
    const handlesPost = methods.includes("POST") || !methods.length;
    const hasSignatureCheck =
      /constructEvent|constructEventAsync|verifySignature|stripe-signature|svix|x-signature|timingSafeEqual|webhook.*secret|signature.*verify/i.test(
        content,
      );
    if (webhookRoute && handlesPost && !hasSignatureCheck) {
      const line = lineOf(content, /export\s+(?:async\s+)?(?:function|const)\s+POST\b|webhook/i.exec(content));
      addFinding(findings, seen, {
        rule: "webhook-no-signature",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `Webhook route may not verify the request signature (${routeLabel}; line ${line})`,
        summary: `Route ${routeLabel} looks like a webhook but no signature check was found. Read the raw body, verify the provider signature with the signing secret, reject invalid requests with 400 and then process the event.`,
        key: "webhook-no-signature",
        line,
      });
    }

    const readsJson = /await\s+(?:req(?:uest)?)\.json\s*\(/i.test(content);
    const writesData = methods.some((method) => ["POST", "PUT", "PATCH"].includes(method));
    const validatesInput =
      /zod|z\.object|yup|joi|valibot|safeParse|\.parse\(|schema|validate|typeof\s+\w+\s*===|is[A-Z]\w*\(/i.test(content);
    if (readsJson && writesData && !validatesInput) {
      const match = /await\s+(?:req(?:uest)?)\.json\s*\(/i.exec(content);
      const line = lineOf(content, match);
      addFinding(findings, seen, {
        rule: "route-no-input-validation",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `API route reads JSON without input validation (${routeLabel}; line ${line})`,
        summary: `Route ${routeLabel} reads the request body at line ${line} and no schema validation was found. Check every field with a schema before you use it, reject bad input with 400 and limit the body size.`,
        key: "route-no-input-validation",
        line,
      });
    }
  }
}

function checkCodePatterns(files, findings, seen) {
  const codeFiles = files.filter((file) => CODE_EXTS.has(file.ext));

  for (const file of codeFiles) {
    const content = file.content;

    const sqlMatch = /\b(?:select|insert|update|delete)\b[^;\n]*(?:\+|\$\{)/i.exec(content);
    if (sqlMatch) {
      const line = lineOf(content, sqlMatch);
      addFinding(findings, seen, {
        rule: "sql-concat",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `SQL query is built with text joins (line ${line})`,
        summary: `A SQL query at line ${line} is built with joined text or template values, which can cause SQL injection. Use placeholders like $1 and pass the values in a separate list.`,
        key: "sql-concat",
        line,
      });
    }

    const evalMatch = /\beval\s*\(|new\s+Function\s*\(/.exec(content);
    if (evalMatch) {
      const line = lineOf(content, evalMatch);
      addFinding(findings, seen, {
        rule: "eval",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Code runs text as code (eval) at line ${line}`,
        summary: `Line ${line} uses eval or new Function, which runs attack text with your app access. Remove it and use JSON.parse or a normal function instead.`,
        key: "eval",
        line,
      });
    }

    const xssMatch = /dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\(/.exec(content);
    if (xssMatch) {
      const line = lineOf(content, xssMatch);
      addFinding(findings, seen, {
        rule: "xss",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `HTML can inject scripts (XSS) at line ${line}`,
        summary: `Line ${line} writes raw HTML into the page and no sanitizer was found. Render plain text or clean the HTML with a trusted sanitizer first.`,
        key: "xss",
        line,
      });
    }

    const corsMatch =
      /Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|cors\(\s*\)/i.exec(content);
    if (corsMatch) {
      const line = lineOf(content, corsMatch);
      addFinding(findings, seen, {
        rule: "cors-wildcard",
        filePath: file.rel,
        category: "Config",
        severity: "Medium",
        issueTitle: `CORS allows any origin (line ${line})`,
        summary: `Line ${line} sets the CORS origin to a wildcard, so any website can call this API from a browser. Allow only your own domains in the origin list.`,
        key: "cors-wildcard",
        line,
      });
    }

    const httpMatch = /http:\/\/(?!localhost|127\.0\.0\.1)/i.exec(content);
    if (httpMatch) {
      const line = lineOf(content, httpMatch);
      addFinding(findings, seen, {
        rule: "plain-http",
        filePath: file.rel,
        category: "Config",
        severity: "Low",
        issueTitle: `Plain HTTP link found (line ${line})`,
        summary: `Line ${line} uses a plain HTTP address. Use https for every link, redirect and API call so traffic cannot be read or changed in transit.`,
        key: "plain-http",
        line,
      });
    }

    const logMatch = /console\.(?:log|debug|info)\([^)]*(?:token|key|secret|password|authorization)/i.exec(content);
    if (logMatch) {
      const line = lineOf(content, logMatch);
      addFinding(findings, seen, {
        rule: "log-private-data",
        filePath: file.rel,
        category: "Secrets",
        severity: "Medium",
        issueTitle: `Log may print private data (line ${line})`,
        summary: `A console log at line ${line} mentions a token, key, password or authorization value. Remove the log or print only a safe id.`,
        key: "log-private-data",
        line,
      });
    }

    const cookieMatch = /\b(secure|httpOnly)\s*:\s*false\b/i.exec(content);
    if (cookieMatch) {
      const flag = cookieMatch[1];
      const line = lineOf(content, cookieMatch);
      const lower = flag.toLowerCase();
      addFinding(findings, seen, {
        rule: "cookie-flag-false",
        filePath: file.rel,
        category: "Auth",
        severity: lower === "httponly" ? "High" : "Medium",
        issueTitle: `Session cookie flag ${flag} is turned off (line ${line})`,
        summary: `Line ${line} turns off the ${flag} flag on a cookie. Remove that setting so the cookie keeps ${flag}, use SameSite=Lax or Strict, and keep the session cookie small and encrypted.`,
        key: `cookie:${lower}`,
        line,
      });
    }

    const redirectMatch =
      /\b(?:NextResponse\.)?redirect\s*\([^)]*(?:searchParams|req\.(?:nextUrl\.)?searchParams|request\.(?:nextUrl\.)?searchParams|req\.query|request\.query|params\.)/i.exec(
        content,
      );
    if (redirectMatch) {
      const line = lineOf(content, redirectMatch);
      addFinding(findings, seen, {
        rule: "open-redirect",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `Redirect target comes from request input (line ${line})`,
        summary: `Line ${line} passes request input into a redirect. Only redirect to a fixed relative path or an allow-list of your own domains, and reject values that start with http, // or a backslash.`,
        key: "open-redirect",
        line,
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

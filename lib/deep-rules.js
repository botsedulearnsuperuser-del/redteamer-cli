import { createHash } from "node:crypto";
import { CODE_EXTS } from "./scan.js";

// Deeper, metadata-only checks. The scanner never copies a matched value,
// code line, secret or full URL into the report.

const ID_PREFIX = { RLS: "rls", Secrets: "secret", Auth: "auth", API: "api", Config: "config" };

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

function addFinding(list, seen, item) {
  const digest = createHash("sha1")
    .update(`${item.rule}:${item.filePath}:${item.key ?? ""}:${item.line ?? ""}`)
    .digest("hex")
    .slice(0, 8);
  const base = `${ID_PREFIX[item.category] ?? "deep"}-${digest}`;
  let id = base;
  let n = 2;
  while (seen.has(id)) {
    id = `${base}-${n}`;
    n += 1;
  }
  seen.add(id);
  list.push({
    id,
    category: item.category,
    severity: item.severity,
    filePath: oneLine(item.filePath, 300),
    issueTitle: oneLine(item.issueTitle, 160),
    summary: oneLine(item.summary, 500),
  });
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

const EXTRA_SECRETS = [
  { label: "a Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { label: "a SendGrid key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/ },
  { label: "an Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { label: "an OpenAI project key", re: /\bsk-proj-[A-Za-z0-9_-]{20,}/ },
  { label: "a Twilio key", re: /\bSK[0-9a-fA-F]{32}\b/ },
  { label: "an Azure storage key", re: /AccountKey=[A-Za-z0-9+/=]{20,}/i },
  { label: "a Google service account key", re: /"type"\s*:\s*"service_account"/ },
  { label: "a password or secret", re: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'][^"'\s]{8,}["']/i },
];

function checkDeepSecrets(files, findings, seen) {
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext)) continue;
    const content = file.content;

    for (const pattern of EXTRA_SECRETS) {
      const match = pattern.re.exec(content);
      if (!match) continue;
      const end = content.indexOf("\n", match.index ?? 0);
      const lineText = content.slice(content.lastIndexOf("\n", match.index ?? 0) + 1, end === -1 ? undefined : end);
      if (/process\.env|import\.meta\.env|example|placeholder|changeme|your[_-]?/i.test(lineText)) continue;
      const line = lineOf(content, match);
      const label = pattern.label.replace(/^an? /, "");
      addFinding(findings, seen, {
        rule: "deep-secret",
        filePath: file.rel,
        category: "Secrets",
        severity: "Critical",
        issueTitle: `Hardcoded ${label} found in source (line ${line})`,
        summary: `Line ${line} contains text that looks like ${pattern.label}. Move it to a server-only environment variable, rotate the old value and check git history for the leaked value.`,
        key: "deep-secret",
        line,
      });
      break;
    }

    const storage = /(?:localStorage|sessionStorage)\.(?:getItem|setItem)\([^)\n]*(?:token|jwt|session|auth)/i.exec(content);
    if (storage) {
      const line = lineOf(content, storage);
      addFinding(findings, seen, {
        rule: "token-in-web-storage",
        filePath: file.rel,
        category: "Auth",
        severity: "Medium",
        issueTitle: `Login token may be stored in browser storage (line ${line})`,
        summary: `Line ${line} stores a token, session or auth value in browser storage. Scripts can read it if XSS happens. Prefer an httpOnly, secure, SameSite cookie set by the server, or keep short-lived tokens in memory.`,
        key: "token-in-web-storage",
        line,
      });
    }

    const weakHash = /createHash\(\s*["'](md5|sha1)["']|crypto\.createHash\(\s*["'](md5|sha1)["']/i.exec(content);
    if (weakHash) {
      const line = lineOf(content, weakHash);
      addFinding(findings, seen, {
        rule: "weak-hash",
        filePath: file.rel,
        category: "Auth",
        severity: weakHash[1].toLowerCase() === "md5" ? "High" : "Medium",
        issueTitle: `Weak hash algorithm ${weakHash[1].toUpperCase()} is used (line ${line})`,
        summary: `Line ${line} hashes with ${weakHash[1].toUpperCase()}. Use bcrypt, scrypt or argon2 for passwords and SHA-256 or better for integrity checks. Never use MD5 or SHA-1 for passwords or signatures.`,
        key: `weak-hash:${weakHash[1].toLowerCase()}`,
        line,
      });
    }

    const weakRandom = /Math\.random\(\)[^\n]*(?:token|secret|password|otp|session|code)|(?:token|secret|password|otp|session|code)[^\n]*Math\.random\(\)/i.exec(content);
    if (weakRandom) {
      const line = lineOf(content, weakRandom);
      addFinding(findings, seen, {
        rule: "weak-random",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `Security value uses Math.random (line ${line})`,
        summary: `Line ${line} builds a token, code, password or session value with Math.random. Use crypto.randomBytes or crypto.randomUUID so attackers cannot guess it.`,
        key: "weak-random",
        line,
      });
    }

    const jwtNone = /(?:algorithm|algorithms)\s*:\s*\[?\s*["']none["']|ignoreExpiration\s*:\s*true|jwt\.decode\(/i.exec(content);
    if (jwtNone) {
      const line = lineOf(content, jwtNone);
      addFinding(findings, seen, {
        rule: "jwt-weak-verify",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `JWT check may skip signature or expiry (line ${line})`,
        summary: `Line ${line} allows an unsigned token, ignores expiry or decodes without verifying. Always verify the signature with the allowed algorithm list and check exp and aud. Never accept alg none.`,
        key: "jwt-weak-verify",
        line,
      });
    }
  }
}

function checkDeepRoutes(files, findings, seen) {
  const stateMethods = ["POST", "PUT", "PATCH", "DELETE"];
  for (const file of files) {
    if (!CODE_EXTS.has(file.ext)) continue;
    const content = file.content;
    const isRoute = isRouteFile(file.rel);
    const path = isRoute ? routePath(file.rel) : file.rel;
    const methods = isRoute ? routeMethods(content) : [];
    const methodLabel = methods.length > 0 ? methods.join(", ") : isRoute ? "handler" : "server action";
    const routeLabel = `${methodLabel} ${oneLine(path, 70)}`;

    const isServerAction = /^\s*["']use server["']/m.test(content);
    const touchesData = /\.from\(|supabase|prisma|mongoose|drizzle|\bdb\.|query\(/i.test(content);
    const hasAuth = /requireUser|getUser|getSession|getServerSession|currentUser|verifyToken|verifyAuth|withAuth|auth\s*\(|clerk|getAuth|jwt\.verify|session\.user|user_id/i.test(content);
    if (isServerAction && touchesData && !hasAuth) {
      const match = /\.from\(|prisma|mongoose|drizzle|\bdb\.|query\(/i.exec(content);
      const line = lineOf(content, match);
      addFinding(findings, seen, {
        rule: "server-action-no-auth",
        filePath: file.rel,
        category: "Auth",
        severity: "High",
        issueTitle: `Server action may not check the signed-in user (${routeLabel}; line ${line})`,
        summary: `This file uses "use server" and touches data at line ${line} but no server-side sign-in check was found. Check the session on the server and confirm the record owner before you read or change data.`,
        key: "server-action-no-auth",
        line,
      });
    }

    const cmd = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\([^)\n]*(?:req\.|request\.|params\.|searchParams|body\.|req\.query|request\.query)/i.exec(content);
    if (cmd) {
      const line = lineOf(content, cmd);
      addFinding(findings, seen, {
        rule: "command-injection",
        filePath: file.rel,
        category: "API",
        severity: "Critical",
        issueTitle: `Request input reaches a system command (${routeLabel}; line ${line})`,
        summary: `Line ${line} passes request input into a command runner. This can let an attacker run commands on your server. Remove the call or use a fixed command with an allow-list of safe argument values.`,
        key: "command-injection",
        line,
      });
    }

    const traversal = /\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync)\s*\([^)\n]*(?:req\.|request\.|params\.|searchParams|body\.)/i.exec(content);
    if (traversal) {
      const line = lineOf(content, traversal);
      addFinding(findings, seen, {
        rule: "path-traversal",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Request input builds a file path (${routeLabel}; line ${line})`,
        summary: `Line ${line} uses request input in a file path. An attacker may read or overwrite files outside the folder. Map ids to fixed file names, reject .. and /, and keep files outside the web root.`,
        key: "path-traversal",
        line,
      });
    }

    const ssrf = /\bfetch\s*\([^)\n]*(?:req\.|request\.|params\.|searchParams|body\.|new URL\(\s*(?:req|request))/i.exec(content);
    if (ssrf) {
      const line = lineOf(content, ssrf);
      addFinding(findings, seen, {
        rule: "ssrf",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Request input controls a server fetch URL (${routeLabel}; line ${line})`,
        summary: `Line ${line} fetches a URL built from request input. An attacker may reach internal services or cloud metadata. Allow only https URLs on an allow-list of domains and block private IP ranges and redirects.`,
        key: "ssrf",
        line,
      });
    }

    const deserialize = /\b(?:node-serialize|unserialize|yaml\.load|YAML\.load)\s*\(/i.exec(content);
    if (deserialize) {
      const line = lineOf(content, deserialize);
      addFinding(findings, seen, {
        rule: "unsafe-deserialization",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Unsafe data deserialization (${routeLabel}; line ${line})`,
        summary: `Line ${line} uses an unsafe deserializer. Use JSON.parse or a safe YAML parser with safe load enabled. Never deserialize request data into objects that can run code.`,
        key: "unsafe-deserialization",
        line,
      });
    }

    const massAssign = /\.(?:insert|update|upsert)\s*\(\s*(?:req\.body|request\.body|body)\b/.exec(content);
    if (massAssign) {
      const line = lineOf(content, massAssign);
      addFinding(findings, seen, {
        rule: "mass-assignment",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Request body is written to the database as-is (${routeLabel}; line ${line})`,
        summary: `Line ${line} sends the whole request body to the database. An attacker can set fields such as role, owner, price or credits. Pick allowed fields by name and validate each value before the write.`,
        key: "mass-assignment",
        line,
      });
    }

    const rawSql = /\.raw\s*\(|\$queryRawUnsafe|\$executeRawUnsafe/.exec(content);
    if (rawSql) {
      const line = lineOf(content, rawSql);
      addFinding(findings, seen, {
        rule: "raw-sql",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Raw SQL is used (${routeLabel}; line ${line})`,
        summary: `Line ${line} uses raw SQL. Make sure every value is passed as a placeholder, never joined as text. Prefer the query builder or a parameterized statement.`,
        key: "raw-sql",
        line,
      });
    }

    const nosql = /\$where|\$ne\s*:\s*(?:req\.|request\.|body|searchParams)/i.exec(content);
    if (nosql) {
      const line = lineOf(content, nosql);
      addFinding(findings, seen, {
        rule: "nosql-injection",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `NoSQL operator may come from request input (${routeLabel}; line ${line})`,
        summary: `Line ${line} uses a NoSQL operator such as $where or $ne with request data. Cast inputs to plain strings or numbers and reject objects in query filters.`,
        key: "nosql-injection",
        line,
      });
    }

    const protoPollution = /(?:merge|defaultsDeep)\s*\([^)\n]*(?:req\.body|request\.body|body)|Object\.assign\([^,\n]+,\s*(?:req\.body|request\.body)/.exec(content);
    if (protoPollution) {
      const line = lineOf(content, protoPollution);
      addFinding(findings, seen, {
        rule: "prototype-pollution",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `Request body is merged into an object (${routeLabel}; line ${line})`,
        summary: `Line ${line} merges request data into an object. Keys such as __proto__ or constructor can change object behavior. Pick known keys by hand or use a safe schema parser.`,
        key: "prototype-pollution",
        line,
      });
    }

    const formData = /await\s+(?:req(?:uest)?)\.formData\s*\(/i.exec(content);
    const hasUploadGuard = /maxSize|max_size|file\.size|file\.type|mime|allowedTypes|accept|[Ss]ize\s*[<>]=?\s*\d+/.test(content);
    if (formData && !hasUploadGuard) {
      const line = lineOf(content, formData);
      addFinding(findings, seen, {
        rule: "upload-no-limits",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `Upload route has no file type or size check (${routeLabel}; line ${line})`,
        summary: `Line ${line} reads formData with no file type or size guard. Limit size, allow only safe MIME types and extensions, store files in a private bucket, and serve them with a safe Content-Type.`,
        key: "upload-no-limits",
        line,
      });
    }

    const errorLeak = /(?:Response|NextResponse)\.json\s*\([^)\n]*(?:error|err)\.(?:message|stack)|res\.(?:status\([^)]*\)\.)?(?:json|send)\s*\([^)\n]*(?:error|err)\.(?:message|stack)/i.exec(content);
    if (errorLeak) {
      const line = lineOf(content, errorLeak);
      addFinding(findings, seen, {
        rule: "error-detail-leak",
        filePath: file.rel,
        category: "API",
        severity: "Medium",
        issueTitle: `API response may return raw error details (${routeLabel}; line ${line})`,
        summary: `Line ${line} sends error.message or error.stack to the client. Return a short generic message with a request id and log the real error on the server only.`,
        key: "error-detail-leak",
        line,
      });
    }

    if (isRoute && methods.some((method) => stateMethods.includes(method))) {
      const usesCookies = /cookies\(\)|req\.cookies|request\.cookies|getCookie|session/i.test(content);
      const hasCsrf = /csrf|xsrf|origin\s*(?:===|!==|==|!=)|referer|sameSite/i.test(content);
      if (usesCookies && !hasCsrf) {
        const match = /cookies\(\)|req\.cookies|request\.cookies|getCookie|session/i.exec(content);
        const line = lineOf(content, match);
        addFinding(findings, seen, {
          rule: "csrf-missing",
          filePath: file.rel,
          category: "Auth",
          severity: "Medium",
          issueTitle: `State-changing route may be open to CSRF (${routeLabel}; line ${line})`,
          summary: `Route ${routeLabel} changes data and uses cookies or a session at line ${line}, but no CSRF token or Origin check was found. Check the Origin or Referer header on every POST, PUT, PATCH and DELETE request, and keep SameSite=Lax or Strict on the session cookie.`,
          key: "csrf-missing",
          line,
        });
      }
    }
  }
}

function checkDeepSql(files, findings, seen) {
  const sqlFiles = files.filter((file) => file.ext === ".sql");
  if (sqlFiles.length === 0) return;
  const allSql = sqlFiles.map((file) => file.content).join("\n");

  for (const file of sqlFiles) {
    const content = file.content;

    const grantAll = /grant\s+all[^;\n]*\bto\s+(?:anon|authenticated|public)\b/gi;
    for (const match of content.matchAll(grantAll)) {
      const role = match[0].match(/\bto\s+(anon|authenticated|public)\b/i)?.[1]?.toLowerCase() ?? "public";
      const line = lineAt(content, match.index ?? 0);
      addFinding(findings, seen, {
        rule: "grant-all",
        filePath: file.rel,
        category: "RLS",
        severity: role === "public" ? "Critical" : "High",
        issueTitle: `Database grants ALL privileges to ${role} (line ${line})`,
        summary: `Line ${line} gives ALL privileges on a table to ${role}. Grant only the operations each role needs and keep RLS on user tables. Remove broad writes from anon and authenticated roles.`,
        key: `grant:${role}`,
        line,
      });
    }

    const openStorage = /create\s+policy\s+(?:"([^"]+)"|([A-Za-z0-9_]+))\s+on\s+storage\.objects[\s\S]*?using\s*\(\s*true\s*\)/gi;
    for (const match of content.matchAll(openStorage)) {
      const policy = (match[1] ?? match[2] ?? "unnamed").trim();
      const line = lineAt(content, match.index ?? 0);
      addFinding(findings, seen, {
        rule: "storage-policy-true",
        filePath: file.rel,
        category: "RLS",
        severity: "High",
        issueTitle: `Storage policy ${oneLine(policy, 50)} on storage.objects allows every user (line ${line})`,
        summary: `Storage policy ${oneLine(policy, 60)} at line ${line} uses using (true) on storage.objects. Any user can read or change files. Restrict each policy by bucket and compare the folder name with auth.uid().`,
        key: `storage:${policy}`,
        line,
      });
    }

    const publicBucket = /insert\s+into\s+storage\.buckets[\s\S]*?public[\s\S]*?true|update\s+storage\.buckets[\s\S]*?set[\s\S]*?public\s*=\s*true/gi;
    for (const match of content.matchAll(publicBucket)) {
      const line = lineAt(content, match.index ?? 0);
      addFinding(findings, seen, {
        rule: "public-bucket",
        filePath: file.rel,
        category: "RLS",
        severity: "High",
        issueTitle: `Storage bucket is set to public (line ${line})`,
        summary: `Line ${line} sets a storage bucket to public. Anyone with the file URL can read it. Keep private files in a private bucket and serve them through signed URLs or an owner check.`,
        key: "public-bucket",
        line,
      });
    }

    const secDef = /security\s+definer/gi;
    for (const match of content.matchAll(secDef)) {
      const start = Math.max(0, match.index ?? 0);
      const chunk = content.slice(start, start + 700);
      if (/set\s+search_path/i.test(chunk)) continue;
      const line = lineAt(content, match.index ?? 0);
      addFinding(findings, seen, {
        rule: "security-definer-search-path",
        filePath: file.rel,
        category: "RLS",
        severity: "Medium",
        issueTitle: `Security definer function has no fixed search_path (line ${line})`,
        summary: `Line ${line} defines a security definer function without set search_path. Add set search_path = public, pg_temp and check auth.uid() inside the function so callers cannot redirect table lookups.`,
        key: "security-definer",
        line,
      });
    }

    const tableRe = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(?:public)\.)?["`[]?([A-Za-z0-9_]+)["`\]]?/gi;
    const tables = new Map();
    for (const match of content.matchAll(tableRe)) {
      const table = match[1].toLowerCase();
      if (table && !tables.has(table)) tables.set(table, lineAt(content, match.index ?? 0));
    }
    for (const [table, line] of tables) {
      const escaped = table.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const rlsOn = new RegExp(
        `alter\\s+table\\s+(?:only\\s+)?(?:(?:public)\\.)?["\\\`\\[]?${escaped}["\\\`\\]]?\\s+enable\\s+row\\s+level\\s+security`,
        "i",
      ).test(allSql);
      if (!rlsOn) continue;
      const policyRe = new RegExp(
        `create\\s+policy\\s+[^;]+?\\son\\s+(?:(?:public)\\.)?["\\\`\\[]?${escaped}["\\\`\\]]?([^;]*);`,
        "gi",
      );
      let hasPolicy = false;
      let coversAll = false;
      const ops = new Set();
      for (const match of allSql.matchAll(policyRe)) {
        hasPolicy = true;
        const body = match[1] ?? "";
        const forMatch = /\bfor\s+(select|insert|update|delete|all)\b/i.exec(body);
        if (!forMatch || forMatch[1].toLowerCase() === "all") coversAll = true;
        else ops.add(forMatch[1].toLowerCase());
      }
      if (hasPolicy && !coversAll) {
        const missing = ["select", "insert", "update", "delete"].filter((op) => !ops.has(op));
        if (missing.length > 0) {
          addFinding(findings, seen, {
            rule: "rls-policy-gaps",
            filePath: file.rel,
            category: "RLS",
            severity: "Medium",
            issueTitle: `RLS policies on ${table} do not cover every operation (line ${line})`,
            summary: `public.${table} at line ${line} has RLS on, but no policy covers: ${missing.join(", ")}. Add owner-based policies for those operations. Do not leave an operation without a policy unless you want it blocked.`,
            key: `rls-gaps:${table}`,
            line,
          });
        }
      }
    }
  }
}

function checkDeepConfig(files, findings, seen) {
  const codeFiles = files.filter((file) => CODE_EXTS.has(file.ext));
  if (codeFiles.length === 0) return;
  const joined = codeFiles.map((file) => file.content).join("\n");
  const hasNext =
    codeFiles.some((file) => /(?:^|\/)next\.config\.(?:ts|js|mjs|cjs)$/.test(file.rel)) ||
    /from\s+["']next\//.test(joined) ||
    codeFiles.some((file) => isRouteFile(file.rel));
  const hasHeaderConfig = /Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|headers\s*\(/.test(joined);
  if (hasNext && !hasHeaderConfig) {
    const file = codeFiles.find((candidate) => /(?:^|\/)next\.config\.|(?:^|\/)middleware\./.test(candidate.rel)) ?? codeFiles[0];
    addFinding(findings, seen, {
      rule: "security-headers-missing",
      filePath: file.rel,
      category: "Config",
      severity: "Medium",
      issueTitle: "Security headers may be missing",
      summary: "No Content-Security-Policy, HSTS, nosniff, referrer policy or frame protection header was found in the scanned code. Add them in next.config.ts headers() or middleware and check a response with curl -I.",
      key: "security-headers-missing",
      line: 1,
    });
  }

  for (const file of codeFiles) {
    if (/dangerouslySetInnerHTML/.test(file.content) && !/DOMPurify|sanitize(?:Html|HTML)?|xss/.test(file.content)) {
      const match = /dangerouslySetInnerHTML/.exec(file.content);
      const line = lineOf(file.content, match);
      addFinding(findings, seen, {
        rule: "xss-unsanitized",
        filePath: file.rel,
        category: "API",
        severity: "High",
        issueTitle: `Raw HTML is rendered with no sanitizer (line ${line})`,
        summary: `Line ${line} renders raw HTML without a sanitizer. Clean the HTML with DOMPurify or render plain text. Never pass user input or stored text into raw HTML output without cleaning it first.`,
        key: "xss-unsanitized",
        line,
      });
    }
    const blankLink = /target\s*=\s*["']_blank["']/.exec(file.content);
    if (blankLink) {
      const lineStart = file.content.lastIndexOf("\n", blankLink.index ?? 0) + 1;
      const lineEnd = file.content.indexOf("\n", blankLink.index ?? 0);
      const lineText = file.content.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);
      if (!/rel\s*=\s*["'][^"']*noopener/i.test(lineText) && !/rel\s*=\s*["'][^"']*noreferrer/i.test(lineText)) {
        const line = lineAt(file.content, blankLink.index ?? 0);
        addFinding(findings, seen, {
          rule: "tabnabbing",
          filePath: file.rel,
          category: "Config",
          severity: "Low",
          issueTitle: `External link opens a new tab without noopener (line ${line})`,
          summary: `Line ${line} uses target _blank without rel=noopener noreferrer. Add rel="noopener noreferrer" so the new page cannot control your tab.`,
          key: "tabnabbing",
          line,
        });
      }
    }
  }
}

export function scanDeepFiles(files) {
  const findings = [];
  const seen = new Set();
  checkDeepSecrets(files, findings, seen);
  checkDeepRoutes(files, findings, seen);
  checkDeepSql(files, findings, seen);
  checkDeepConfig(files, findings, seen);
  return findings;
}

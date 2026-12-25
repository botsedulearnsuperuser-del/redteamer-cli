import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.resolve(here, "..", "bin", "redteamer.js");

async function runCli(args, cwd) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [bin, ...args], { cwd });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code ?? 1, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
  }
}

async function makeFixture() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "redteamer-test-"));
  await mkdir(path.join(dir, "app", "api", "invoices"), { recursive: true });
  await mkdir(path.join(dir, "app", "api", "login"), { recursive: true });
  await mkdir(path.join(dir, "app", "dashboard"), { recursive: true });
  await mkdir(path.join(dir, "supabase", "migrations"), { recursive: true });
  await mkdir(path.join(dir, "src", "lib"), { recursive: true });

  await writeFile(
    path.join(dir, "package.json"),
    JSON.stringify({
      name: "fixture-app",
      dependencies: { next: "15.0.0", react: "19.0.0", "@supabase/supabase-js": "2.0.0" },
    }),
  );

  await writeFile(
    path.join(dir, "supabase", "migrations", "001.sql"),
    [
      "create table public.invoices (",
      "  id uuid primary key,",
      "  user_id uuid,",
      "  total numeric",
      ");",
      "create table public.profiles (id uuid primary key);",
      "alter table public.profiles enable row level security;",
      "create policy open_profiles on public.profiles using (true);",
    ].join("\n"),
  );

  // Fake key shape only. It is not a real key. The test checks it is not copied.
  const fakeKey = "sk-" + "test".repeat(6) + "1234";
  await writeFile(
    path.join(dir, "src", "lib", "client.ts"),
    [
      "// fake fixture value, not a real key",
      `export const apiKey = "${fakeKey}";`,
      "export const publicName = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;",
      'export const link = "http://example.com/pay";',
      "export function render(html: string) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }",
      "export const q = 'select * from users where id = ' + userId;",
    ].join("\n"),
  );

  await writeFile(
    path.join(dir, "src", "lib", "server.ts"),
    [
      '"use client";',
      "export const adminKeyName = process.env.SUPABASE_SERVICE_ROLE_KEY;",
      "export const cors = { 'Access-Control-Allow-Origin': '*' };",
    ].join("\n"),
  );

  await writeFile(
    path.join(dir, "app", "api", "invoices", "route.ts"),
    'import { db } from "@/lib/db";\nexport async function GET() { return Response.json(await db.from("invoices").select("*")); }\n',
  );

  await writeFile(
    path.join(dir, "app", "api", "login", "route.ts"),
    'export async function POST(req: Request) { const { email, password } = await req.json(); return Response.json({ ok: await compare(password, email) }); }\n',
  );

  await writeFile(
    path.join(dir, "app", "dashboard", "page.tsx"),
    'export default function Page() { return <main>Dashboard</main>; }\n',
  );

  return { dir, fakeKey };
}

const isoRe = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const CATEGORIES = ["RLS", "Secrets", "Auth", "API", "Config"];
const SEVERITIES = ["Critical", "High", "Medium", "Low"];

test("audit writes a metadata-only report accepted by the web validator rules", async () => {
  const { dir, fakeKey } = await makeFixture();
  try {
    const res = await runCli(["audit"], dir);
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /Report written:/);

    const raw = await readFile(path.join(dir, "redteamer-report.json"), "utf8");
    assert.ok(Buffer.byteLength(raw, "utf8") < 1_000_000);
    assert.ok(!raw.includes(fakeKey), "secret value must not appear in the report");
    assert.ok(!raw.includes("dangerouslySetInnerHTML"), "code must not appear in the report");
    assert.ok(!raw.includes("example.com"), "full URL must not appear in the report");
    assert.ok(!raw.includes(String.fromCharCode(96).repeat(3)));

    const report = JSON.parse(raw);
    assert.deepEqual(Object.keys(report).sort(), ["findings", "generatedAt", "projectStack"]);
    assert.equal(report.projectStack, "Next.js · React · Supabase");
    assert.match(report.generatedAt, isoRe);
    assert.ok(Array.isArray(report.findings));
    assert.ok(report.findings.length >= 7, `expected at least 7 findings, got ${report.findings.length}`);

    const ids = new Set();
    for (const f of report.findings) {
      assert.deepEqual(
        Object.keys(f).sort(),
        ["category", "filePath", "id", "issueTitle", "severity", "summary"],
      );
      assert.match(f.id, /^[a-z]+-[0-9a-f]{8}(-\d+)?$/);
      assert.ok(!ids.has(f.id), "ids must be unique");
      ids.add(f.id);
      assert.ok(CATEGORIES.includes(f.category));
      assert.ok(SEVERITIES.includes(f.severity));
      for (const key of ["filePath", "issueTitle", "summary", "id"]) {
        assert.equal(typeof f[key], "string");
        assert.ok(f[key].length > 0);
        assert.ok(!/[\r\n]/.test(f[key]), `${key} must be one line`);
      }
      assert.ok(f.filePath.length <= 300);
      assert.ok(f.issueTitle.length <= 160);
      assert.ok(f.summary.length <= 500);
      assert.ok(!f.filePath.startsWith("/"));
      assert.ok(!f.filePath.includes(".."));
    }

    const titles = report.findings.map((f) => f.issueTitle);
    assert.ok(titles.some((t) => t.includes("Row Level Security is off on invoices (line 1)")));
    assert.ok(titles.some((t) => t.includes("allows every user")));
    assert.ok(titles.some((t) => t.includes("open_profiles") && t.includes("(line 8)")));
    assert.ok(titles.some((t) => t.includes("Public environment prefix") || t.includes("public environment prefix")));
    assert.ok(titles.some((t) => t.includes("API route may not check the signed-in user")));
    assert.ok(titles.some((t) => t.includes("rate limit")));
    assert.ok(titles.some((t) => t.includes("SQL query")));
    assert.ok(titles.some((t) => t.includes("XSS")));
    assert.ok(titles.some((t) => t.includes("CORS")));
    assert.ok(titles.some((t) => t.includes("Plain HTTP")));

    // Sorted by severity.
    const ranks = report.findings.map((f) => SEVERITIES.indexOf(f.severity));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("audit --fail-on high exits 2 when a high finding exists and 0 when not", async () => {
  const { dir } = await makeFixture();
  try {
    const high = await runCli(["audit", "--fail-on", "high"], dir);
    assert.equal(high.code, 2);

    const clean = await mkdtemp(path.join(os.tmpdir(), "redteamer-clean-"));
    try {
      await writeFile(path.join(clean, "package.json"), JSON.stringify({ dependencies: { react: "19.0.0" } }));
      await writeFile(path.join(clean, "index.js"), "export const answer = 42;\n");
      const ok = await runCli(["audit", ".", "--out", "report.json", "--fail-on", "low"], clean);
      assert.equal(ok.code, 0, ok.stderr);
      const report = JSON.parse(await readFile(path.join(clean, "report.json"), "utf8"));
      assert.equal(report.findings.length, 0);
      assert.equal(report.projectStack, "React");
    } finally {
      await rm(clean, { recursive: true, force: true });
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("options: --stack, --out, --version, --help and bad input", async () => {
  const { dir } = await makeFixture();
  try {
    const res = await runCli(
      ["audit", ".", "--out", "custom.json", "--stack", "  My   custom\nstack  "],
      dir,
    );
    assert.equal(res.code, 0, res.stderr);
    const report = JSON.parse(await readFile(path.join(dir, "custom.json"), "utf8"));
    assert.equal(report.projectStack, "My custom stack");

    const version = await runCli(["--version"], dir);
    assert.equal(version.code, 0);
    assert.equal(version.stdout.trim(), "0.1.0");

    const help = await runCli(["--help"], dir);
    assert.equal(help.code, 0);
    assert.match(help.stdout, /npx redteamer audit/);
    assert.match(help.stdout, /Metadata only/);

    const badCommand = await runCli(["scan"], dir);
    assert.equal(badCommand.code, 1);
    assert.match(badCommand.stderr, /Unknown command/);

    const badLevel = await runCli(["audit", "--fail-on", "huge"], dir);
    assert.equal(badLevel.code, 1);

    const missing = await runCli(["audit", path.join(dir, "does-not-exist")], dir);
    assert.equal(missing.code, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("deep checks pinpoint exact locations, routes, policies and missing guards", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "redteamer-deep-"));
  try {
    await mkdir(path.join(dir, "supabase", "migrations"), { recursive: true });
    await mkdir(path.join(dir, "app", "api", "webhooks", "stripe"), { recursive: true });
    await mkdir(path.join(dir, "app", "api", "notes", "[id]"), { recursive: true });
    await mkdir(path.join(dir, "src", "lib"), { recursive: true });

    await writeFile(
      path.join(dir, "supabase", "migrations", "002.sql"),
      [
        "create table public.notes (id uuid primary key, user_id uuid);",
        "alter table public.notes enable row level security;",
        "create table public.logs (id uuid primary key, user_id uuid);",
        "alter table public.logs enable row level security;",
        'create policy "open notes" on public.notes using (auth.uid() = user_id);',
      ].join("\n"),
    );

    await writeFile(
      path.join(dir, "app", "api", "webhooks", "stripe", "route.ts"),
      'export async function POST(req: Request) { const event = await req.json(); return Response.json({ ok: event.id }); }\n',
    );

    await writeFile(
      path.join(dir, "app", "api", "notes", "[id]", "route.ts"),
      'import { getUser } from "@/lib/auth";\nexport async function GET(req: Request, { params }: { params: { id: string } }) { const user = await getUser(req); return Response.json(await db.from("notes").select("*").eq("id", params.id)); }\n',
    );

    await writeFile(
      path.join(dir, "app", "api", "notes", "route.ts"),
      "export async function POST(req: Request) { const body = await req.json(); return Response.json({ ok: true, title: body.title }); }\n",
    );

    await writeFile(
      path.join(dir, "src", "lib", "session.ts"),
      "export const cookieOptions = { httpOnly: false, secure: false };\n",
    );

    await writeFile(
      path.join(dir, "src", "lib", "redirect.ts"),
      'export function go(req: Request) { return Response.redirect(new URL(req.nextUrl.searchParams.get("next") ?? "/", req.url)); }\n',
    );

    const res = await runCli(["audit"], dir);
    assert.equal(res.code, 0, res.stderr);
    const report = JSON.parse(await readFile(path.join(dir, "redteamer-report.json"), "utf8"));
    const titles = report.findings.map((f) => f.issueTitle);

    assert.ok(titles.some((t) => t.includes("RLS is on for logs but the table has no policy (line 3)")));
    assert.ok(titles.some((t) => t.includes("Webhook route may not verify the request signature") && t.includes("POST /api/webhooks/stripe") && t.includes("line 1")));
    assert.ok(titles.some((t) => t.includes("API route may not check the record owner") && t.includes("GET /api/notes/[id]") && t.includes("line 2")));
    assert.ok(titles.some((t) => t.includes("API route reads JSON without input validation") && t.includes("POST /api/notes") && t.includes("line 1")));
    assert.ok(titles.some((t) => t.includes("Session cookie flag httpOnly is turned off (line 1)")));
    assert.ok(titles.some((t) => t.includes("Redirect target comes from request input (line 1)")));

    // The terminal summary shows the exact problem text, not only the title.
    assert.match(res.stdout, /line 3/);
    assert.match(res.stdout, /no CREATE POLICY/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

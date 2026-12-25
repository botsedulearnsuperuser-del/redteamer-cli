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

test("deep threat checks name exact files, lines and risky patterns without leaking values", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "redteamer-threats-"));
  try {
    await mkdir(path.join(dir, "app", "api", "fetch"), { recursive: true });
    await mkdir(path.join(dir, "supabase", "migrations"), { recursive: true });
    await mkdir(path.join(dir, "src", "lib"), { recursive: true });
    await writeFile(path.join(dir, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0", react: "19.0.0" } }));
    await writeFile(
      path.join(dir, "app", "api", "fetch", "route.ts"),
      [
        'import { execSync } from "node:child_process";',
        "export async function POST(req: Request) {",
        "  const body = await req.json();",
        '  await db.from("files").insert(body);',
        "  execSync('ls ' + req.query.dir);",
        "  await fetch(req.body.url);",
        "  } catch (error) {",
        "    return Response.json({ error: error.message });",
        "  }",
        "}",
      ].join("\n"),
    );
    await writeFile(
      path.join(dir, "supabase", "migrations", "003.sql"),
      [
        "create table public.notes (id uuid primary key, user_id uuid);",
        "alter table public.notes enable row level security;",
        "create policy read_notes on public.notes for select using (auth.uid() = user_id);",
        "grant all on public.notes to authenticated;",
        "create policy open_files on storage.objects using (true);",
      ].join("\n"),
    );
    await writeFile(
      path.join(dir, "src", "lib", "auth.ts"),
      [
        "export const password = 'hunter2hunter2';",
        "export const token = Math.random().toString(36);",
        "localStorage.setItem('auth_token', token);",
      ].join("\n"),
    );

    const res = await runCli(["audit"], dir);
    assert.equal(res.code, 0, res.stderr);
    const raw = await readFile(path.join(dir, "redteamer-report.json"), "utf8");
    assert.ok(!raw.includes("hunter2hunter2"), "hardcoded password must not be copied");
    const report = JSON.parse(raw);
    const titles = report.findings.map((f) => f.issueTitle);

    assert.ok(titles.some((t) => t.includes("Hardcoded password") && t.includes("line 1")));
    assert.ok(titles.some((t) => t.includes("Security value uses Math.random") && t.includes("line 2")));
    assert.ok(titles.some((t) => t.includes("browser storage") && t.includes("line 3")));
    assert.ok(titles.some((t) => t.includes("Request body is written to the database") && t.includes("POST /api/fetch") && t.includes("line 4")));
    assert.ok(titles.some((t) => t.includes("system command") && t.includes("line 5")));
    assert.ok(titles.some((t) => t.includes("server fetch URL") && t.includes("line 6")));
    assert.ok(titles.some((t) => t.includes("raw error details") && t.includes("line 8")));
    assert.ok(titles.some((t) => t.includes("do not cover every operation") && t.includes("notes")));
    assert.ok(titles.some((t) => t.includes("ALL privileges") && t.includes("authenticated")));
    assert.ok(titles.some((t) => t.includes("open_files") && t.includes("storage.objects")));
    assert.ok(titles.some((t) => t.includes("Security headers may be missing")));
    assert.ok(titles.some((t) => t.includes("Raw HTML") === false));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

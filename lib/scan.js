import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

export const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".next-export",
  ".open-next",
  ".output",
  ".turbo",
  ".vercel",
  ".wrangler",
  "dist",
  "build",
  "out",
  "coverage",
  "vendor",
  "tmp",
  "site-out",
  "freebuff-sites-build",
]);

export const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte"]);
export const SQL_EXTS = new Set([".sql"]);
const SCAN_EXTS = new Set([...CODE_EXTS, ...SQL_EXTS]);
const MAX_FILE_BYTES = 400 * 1024;

function toPosix(value) {
  return value.split(path.sep).join("/");
}

export async function collectFiles(root) {
  const files = [];

  async function walk(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        await walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!SCAN_EXTS.has(ext)) continue;
      let info;
      try {
        info = await stat(abs);
      } catch {
        continue;
      }
      if (info.size > MAX_FILE_BYTES) continue;
      let content;
      try {
        content = await readFile(abs, "utf8");
      } catch {
        continue;
      }
      if (content.includes("\u0000")) continue;
      files.push({
        abs,
        rel: toPosix(path.relative(root, abs)),
        ext,
        content,
      });
    }
  }

  await walk(root);
  return files;
}

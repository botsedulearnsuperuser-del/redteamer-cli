import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

const PACKAGE_RULES = [
  { names: ["next"], label: "Next.js" },
  { names: ["@remix-run/react", "@remix-run/node"], label: "Remix" },
  { names: ["nuxt", "nuxt3"], label: "Nuxt" },
  { names: ["@sveltejs/kit"], label: "SvelteKit" },
  { names: ["astro"], label: "Astro" },
  { names: ["react"], label: "React" },
  { names: ["vue"], label: "Vue" },
  { names: ["svelte"], label: "Svelte" },
  { names: ["express"], label: "Express" },
  { names: ["fastify"], label: "Fastify" },
  { names: ["hono"], label: "Hono" },
  { names: ["@supabase/supabase-js", "@supabase/ssr"], label: "Supabase" },
  { names: ["firebase", "firebase-admin"], label: "Firebase" },
  { names: ["@prisma/client", "prisma"], label: "Prisma" },
  { names: ["drizzle-orm"], label: "Drizzle" },
  { names: ["stripe", "@stripe/stripe-js"], label: "Stripe" },
  { names: ["@clerk/nextjs", "@clerk/clerk-react"], label: "Clerk" },
  { names: ["@auth0/nextjs-auth0"], label: "Auth0" },
  { names: ["mongoose", "mongodb"], label: "MongoDB" },
  { names: ["pg", "postgres"], label: "PostgreSQL" },
  { names: ["resend"], label: "Resend" },
  { names: ["tailwindcss"], label: "Tailwind CSS" },
  { names: ["lovable-tagger"], label: "Lovable" },
];

function oneLine(value, max) {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s{2,}/g, " ")
    .trim()
    .slice(0, max);
}

export function sanitizeStack(value) {
  return oneLine(value, 120);
}

export function detectStack(root) {
  const labels = [];
  const add = (label) => {
    if (label && !labels.includes(label)) labels.push(label);
  };

  const pkgPath = path.join(root, "package.json");
  let deps = {};
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
      deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    } catch {
      // A broken package.json must not stop the scan.
    }
  }

  for (const rule of PACKAGE_RULES) {
    if (rule.names.some((name) => Object.prototype.hasOwnProperty.call(deps, name))) {
      add(rule.label);
    }
  }

  if (existsSync(path.join(root, "supabase")) && !labels.includes("Supabase")) add("Supabase");
  if (existsSync(path.join(root, "vercel.json")) || existsSync(path.join(root, ".vercel"))) add("Vercel");
  if (existsSync(path.join(root, "netlify.toml"))) add("Netlify");
  if (existsSync(path.join(root, "wrangler.toml")) || existsSync(path.join(root, "wrangler.jsonc"))) add("Cloudflare");

  let stack = "";
  for (const label of labels) {
    const next = stack ? `${stack} · ${label}` : label;
    if (next.length > 120) break;
    stack = next;
  }
  return stack || "Unknown stack";
}

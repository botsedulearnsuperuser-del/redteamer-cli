# RedTeamer CLI

Open-source local security audit for Vibe Coded apps.

Run one command in your project folder. The CLI scans your code on your computer and writes a small metadata-only file named `redteamer-report.json`. It never uploads your code, secrets or env values.

Use the report with the RedTeamer web app to get copy-ready fix prompts for Cursor, Lovable, Bolt or v0, and an AI fix plan when the server has a Gemini API key.

## Quick start

~~~bash
cd your-project
npx --yes github:botsedulearnsuperuser-del/redteamer-cli audit
~~~

If the npm package is published, `npx redteamer audit` also works.

The CLI writes `redteamer-report.json` in your project folder and prints a summary.

Then open [redteamer.vercel.app/local-audit](https://redteamer.vercel.app/local-audit), choose the file or paste the JSON, and press **Validate and Analyze**.

## What the CLI checks

| Category | Examples |
| --- | --- |
| RLS | Tables in SQL files without `enable row level security`; tables with RLS on but no policy; policies that use `using (true)`; RLS turned off again |
| Secrets | Hardcoded API keys or tokens with line numbers; secret-like `NEXT_PUBLIC_`, `VITE_` or `REACT_APP_` names; server key names in browser components |
| Auth | API routes that touch data but have no server-side sign-in check; dynamic routes with no owner check; webhooks with no signature check; cookies with `secure` or `httpOnly` turned off |
| API | Login or signup routes with no rate limit; write routes that read JSON with no schema check; SQL built with text joins; `eval`; raw HTML injection; redirects that take request input |
| Config | CORS wildcards; plain `http://` links; missing security headers |
| Deep threats | Hardcoded passwords and more key types; tokens in browser storage; weak hashes and weak random; JWT none or decode without verify; server actions with no auth; missing CSRF checks; command injection; path traversal; SSRF; unsafe deserialization; mass assignment; raw SQL; NoSQL injection; prototype pollution; upload limits; raw error leaks; unsanitized HTML; open new-tab links without `noopener`; broad SQL grants; open storage policies; public buckets; security definer without search_path; RLS policy gaps |

Every rule is listed in [docs/RULES.md](docs/RULES.md).

Each finding names the exact file, line number, table, policy, route, environment variable or cookie flag where possible, and the scanner prints the full problem note in the terminal. The report stays metadata only: it never holds source code, secret values or full URLs. These are fast pattern checks, not a full security audit. Always read each fix before you ship it.

## Report format

`redteamer-report.json` holds metadata only:

~~~json
{
  "projectStack": "Next.js · Supabase",
  "generatedAt": "2026-12-24T05:31:08.401Z",
  "findings": [
    {
      "id": "rls-10cab47a",
      "category": "RLS",
      "severity": "Critical",
      "filePath": "supabase/migrations/001.sql",
      "issueTitle": "Row Level Security is off on invoices",
      "summary": "The invoices table has no enable row level security statement in the SQL files. Turn it on and add a policy that checks auth.uid() against the owner column."
    }
  ]
}
~~~

The report has no source code lines, no secret values and no env values. See [docs/REPORT-FORMAT.md](docs/REPORT-FORMAT.md) for the full schema and limits.

## Options

| Option | What it does |
| --- | --- |
| `audit [dir]` | Scan this folder. Default: current folder |
| `--out <file>` | Write the report to another file. Default: `redteamer-report.json` in the scanned folder |
| `--stack "<text>"` | Set the `projectStack` text yourself. Default: detected from `package.json` and config files |
| `--fail-on <level>` | Exit with code 2 when a finding has this severity or worse: `critical`, `high`, `medium`, `low`. Default: never fail |
| `--help`, `-h` | Show help |
| `--version`, `-v` | Show the version |

Exit codes: `0` = scan done (and no severity gate hit), `1` = bad input or error, `2` = a finding hit `--fail-on`.

Example for CI:

~~~bash
npx redteamer audit . --fail-on high
~~~

## What folders are skipped

The scanner skips `node_modules`, `.git`, `.next`, `.next-export`, `.open-next`, `.output`, `.turbo`, `.vercel`, `.wrangler`, `dist`, `build`, `out`, `coverage`, `vendor`, `tmp`, `site-out` and `freebuff-sites-build`.

It scans code files with these endings: `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.vue`, `.svelte`, `.sql`. Files larger than 400 KB are skipped.

## Use with the RedTeamer web app

1. Run `npx --yes github:botsedulearnsuperuser-del/redteamer-cli audit` in your project folder.
2. Open [redteamer.vercel.app/local-audit](https://redteamer.vercel.app/local-audit).
3. Drop `redteamer-report.json` on the page or paste the JSON.
4. Press **Validate and Analyze**. The app validates the file again on the server and saves it to your workspace when you are signed in.
5. The app shows one combined fix prompt for all findings. You can copy it, download it as a `.md` file or save it as a PDF. The prompt lists every problem found and gives exact fix steps for your AI builder. If the server has `GEMINI_API_KEY`, the app also shows an AI analysis with a risk level, top priorities and a note per finding.

Details for the web app setup are in [docs/WEB-APP.md](docs/WEB-APP.md).

## Privacy

- The CLI runs on your computer only. It makes no network calls.
- The report never holds a matched secret value, a code line, a live URL with a password or a full URL.
- The report checks for and rejects common secret shapes in the web app before it is saved. Do not paste secrets into the web app by hand.
- The CLI does not scan `.env` files, and it does not save env values into the report.

## Limitations

- Pattern checks can miss problems and can flag safe code.
- The CLI does not run your app, test auth flows, audit dependencies or check your live database.
- RLS checks only read `.sql` files in the scanned folder. Policies created in a dashboard will not be seen.
- The AI analysis reads metadata only. It cannot see your code.

## Development

Requires Node.js 18 or newer. The CLI has no runtime dependencies.

~~~bash
git clone https://github.com/botsedulearnsuperuser-del/redteamer-cli.git
cd redteamer-cli
npm test
node bin/redteamer.js audit /path/to/your-app
~~~

### Publish to npm (maintainers)

The package name is `redteamer`, so `npx redteamer audit` works after it is on npm.

~~~bash
npm login
npm publish --access public
~~~

Check the package contents first with `npm pack --dry-run`.

## License

MIT. See [LICENSE](LICENSE).

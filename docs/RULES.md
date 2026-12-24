# CLI rules

The CLI runs simple text and pattern checks on code files. It does not run your app. Every finding has a category (`RLS`, `Secrets`, `Auth`, `API`, `Config`) and a severity (`Critical`, `High`, `Medium`, `Low`).

The scanner writes one finding per file and rule. For SQL RLS checks it writes one finding per table.

## RLS

Scans `.sql` files only.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `rls-missing` | Critical | A `create table` statement for a table, and no `alter table ... enable row level security` for that table in any scanned `.sql` file | Turn on Row Level Security for the table. Add a policy that checks `auth.uid()` against the owner column. Do not use `true` in a policy |
| `rls-policy-true` | High | A policy with `using (true)` or `with check (true)` | Replace the open policy with a check that the row belongs to the signed-in user |

Limits: the scanner cannot see tables or policies that exist only in the Supabase dashboard. Tables created without a `create table` statement in your SQL files are not checked.

## Secrets

Scans code files: `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.vue`, `.svelte`.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `secret-value` | Critical | Text in source that looks like an API key, Stripe key, AWS access key, GitHub token, Google API key, private key, login token or database URL with a password | Move the value to a server-only environment variable. Rotate the old key. Never use a public prefix on a secret |
| `public-secret-env` | High | An env name with `NEXT_PUBLIC_`, `VITE_` or `REACT_APP_` and a word like `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, `API_KEY` or `TOKEN` | Use a server-only name, for example without `NEXT_PUBLIC_`, and read it only in server code |
| `client-server-key` | High | A file that starts with `"use client"` and mentions `SERVICE_ROLE` | Move the server call to a route handler or server action |
| `log-private-data` | Medium | `console.log`, `console.debug` or `console.info` with a token, key, secret, password or authorization word on the same call | Remove the log or print only a safe id |

The CLI never writes the matched value into the report.

## Auth

Scans API route files under `app/api/**/route.*` and `pages/api/*`.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `route-no-auth` | High | The route touches data (`supabase`, `.from(`, `prisma`, `mongoose`, `drizzle`, `db.`, `query(`, `stripe`) and has no common server-side auth check (`requireUser`, `getUser`, `getSession`, `getServerSession`, `currentUser`, `verifyToken`, `withAuth`, `auth(`, `clerk`, `getAuth`, `jwt.verify`, `session.user`, `user_id`) | Check the signed-in user on the server for every request. Confirm the user owns each record before you return or change it |

Limits: this is a heuristic. A route with a helper that has an unusual name can be flagged. A route with a public health check that touches a client can also be flagged. Read the finding and confirm.

## API

Scans code files.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `route-no-rate-limit` | Medium | An auth-like route path (`login`, `signin`, `signup`, `register`, `auth`) with password handling, and no marker like `rateLimit`, `ratelimit`, `upstash`, `slowDown` or `throttle` | Add a rate limit for each IP address and account |
| `sql-concat` | High | A line with a SQL keyword (`select`, `insert`, `update`, `delete`) plus `+` or `${` | Use placeholders like `$1` and pass the values in a list |
| `eval` | High | `eval(` or `new Function(` | Remove it. Use `JSON.parse` or a normal function |
| `xss` | High | `dangerouslySetInnerHTML`, `.innerHTML =` or `document.write(` | Render plain text or clean HTML with a trusted sanitizer first |

## Config

Scans code files.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `cors-wildcard` | Medium | `Access-Control-Allow-Origin` set to `*`, `origin: "*"` or an empty `cors()` call | Allow only your own domains |
| `plain-http` | Low | An `http://` link that is not `localhost` or `127.0.0.1` | Use `https://` for every link and API call |

## Not checked

- Live database state, RLS enabled in a dashboard, or grants
- Auth flows at runtime, session cookies, CSRF or open redirects
- Dependency vulnerabilities
- Security headers, TLS or hosting settings
- Code that runs outside the scanned folder
- Minified files, lock files and `.env` files

## Severity and score in the web app

The web app computes a score when you import a report:

`score = 100 - 25 * Critical - 15 * High - 8 * Medium - 3 * Low` (lowest score is 0).

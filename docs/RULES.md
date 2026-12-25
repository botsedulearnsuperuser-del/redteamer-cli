# CLI rules

The CLI runs text and pattern checks on code files. It does not run your app. Every finding has a category (`RLS`, `Secrets`, `Auth`, `API`, `Config`) and a severity (`Critical`, `High`, `Medium`, `Low`).

Findings point to the exact file and, where possible, the line number plus the table, policy, route method, environment variable or cookie flag. The scanner never copies a code line, secret value or URL into the report. It writes fixed, plain-English notes.

## RLS

Scans `.sql` files only.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `rls-missing` | Critical | A `create table` statement for a table, and no `alter table ... enable row level security` for that table in any scanned `.sql` file | Turn on Row Level Security for the table. Add a policy that checks `auth.uid()` against the owner column. Do not use `true` in a policy |
| `rls-disabled` | Critical | An `alter table ... disable row level security` statement | Remove that statement and turn RLS back on with owner-based policies |
| `rls-policy-missing` | Medium | A table with RLS enabled, and no `create policy ... on <table>` in the scanned `.sql` files | Add policies for select, insert, update and delete with the right owner check |
| `rls-policy-true` | High | A named policy with `using (true)` or `with check (true)` | Replace the open policy with a check that the row belongs to the signed-in user. The finding names the policy and table |

Limits: the scanner cannot see tables or policies that exist only in the Supabase dashboard. Tables created without a `create table` statement in your SQL files are not checked.

## Secrets

Scans code files: `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.vue`, `.svelte`.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `secret-value` | Critical | Text in source that looks like an API key, Stripe key, AWS access key, GitHub token, Google API key, private key, login token or database URL with a password. The finding names the key type and line | Move the value to a server-only environment variable. Rotate the old key. Check git history. Never use a public prefix on a secret |
| `public-secret-env` | High | An env name with `NEXT_PUBLIC_`, `VITE_` or `REACT_APP_` and a word like `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, `API_KEY` or `TOKEN`. The finding names the variable and line | Use a server-only name, for example without `NEXT_PUBLIC_`, and read it only in server code |
| `client-server-key` | High | A file that starts with `"use client"` and mentions `SERVICE_ROLE`. The finding names the line | Move the server call to a route handler or server action |
| `log-private-data` | Medium | `console.log`, `console.debug` or `console.info` with a token, key, secret, password or authorization word on the same call. The finding names the line | Remove the log or print only a safe id |

The CLI never writes the matched value into the report.

## Auth

Scans API route files under `app/api/**/route.*` and `pages/api/*`, plus code files for cookie flags.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `route-no-auth` | High | The route touches data (`supabase`, `.from(`, `prisma`, `mongoose`, `drizzle`, `db.`, `query(`, `stripe`) and has no common server-side auth check (`requireUser`, `getUser`, `getSession`, `getServerSession`, `currentUser`, `verifyToken`, `withAuth`, `auth(`, `clerk`, `getAuth`, `jwt.verify`, `session.user`, `user_id`). The finding names the route methods, route path and line | Check the signed-in user on the server for every request. Confirm the user owns each record before you return or change it |
| `route-no-owner-check` | High | A dynamic API route or a route that uses request filters touches data, has a sign-in check, but no owner marker such as `user_id`, `owner`, `created_by`, `tenant_id`, `auth.uid` or an owner filter. The finding names the route, method and line | Filter every query by the signed-in user id, or check the row owner and return 404 when it does not match |
| `webhook-no-signature` | High | A route path or file mentions a webhook or Stripe and has a POST handler, but no signature verification marker such as `constructEvent`, `stripe-signature`, `svix`, `x-signature` or `timingSafeEqual`. The finding names the route and line | Read the raw body, verify the provider signature with the signing secret, reject bad requests with 400, then process the event |
| `cookie-flag-false` | High for `httpOnly`, Medium for `secure` | A code file sets `httpOnly: false` or `secure: false`. The finding names the flag and line | Remove that setting so the cookie keeps the safe flag, use `SameSite=Lax` or `Strict`, and keep the session cookie small and encrypted |

Limits: the route checks are heuristics. A route with a helper that has an unusual name can be flagged. A route with a public health check that touches a client can also be flagged. Read the finding and confirm.

## API

Scans code files and API route files.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `route-no-rate-limit` | Medium | An auth-like route path (`login`, `signin`, `signup`, `register`, `auth`) with password handling, and no marker like `rateLimit`, `ratelimit`, `upstash`, `slowDown` or `throttle`. The finding names the route, method and line | Add a rate limit for each IP address and account, and return 429 with a short wait message |
| `route-no-input-validation` | Medium | A `POST`, `PUT` or `PATCH` API route reads `await req.json()` (or `request.json()`) and no schema or validation marker was found. The finding names the route and line | Check every field with a schema before use, reject bad input with 400 and limit the body size |
| `sql-concat` | High | A line with a SQL keyword (`select`, `insert`, `update`, `delete`) plus `+` or `${`. The finding names the line | Use placeholders like `$1` and pass the values in a list |
| `eval` | High | `eval(` or `new Function(`. The finding names the line | Remove it. Use `JSON.parse` or a normal function |
| `xss` | High | `dangerouslySetInnerHTML`, `.innerHTML =` or `document.write(`. The finding names the line | Render plain text or clean HTML with a trusted sanitizer first |
| `open-redirect` | Medium | A redirect call that takes request input such as `searchParams`, `req.query` or `params`. The finding names the line | Only redirect to a fixed relative path or an allow-list of your own domains. Reject values that start with `http`, `//` or a backslash |

## Config

Scans code files.

| Rule | Severity | What triggers it | How to fix it |
| --- | --- | --- | --- |
| `cors-wildcard` | Medium | `Access-Control-Allow-Origin` set to `*`, `origin: "*"` or an empty `cors()` call. The finding names the line | Allow only your own domains |
| `plain-http` | Low | An `http://` link that is not `localhost` or `127.0.0.1`. The finding names the line | Use `https://` for every link and API call |

## Not checked

- Live database state, RLS enabled in a dashboard, or grants
- Auth flows at runtime, CSRF tokens or session storage at runtime
- Dependency vulnerabilities
- Security headers, TLS or hosting settings
- Code that runs outside the scanned folder
- Minified files, lock files and `.env` files

## Severity and score in the web app

The web app computes a score when you import a report:

`score = 100 - 25 * Critical - 15 * High - 8 * Medium - 3 * Low` (lowest score is 0).

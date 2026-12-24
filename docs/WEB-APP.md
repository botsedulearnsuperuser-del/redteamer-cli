# Use a report in the RedTeamer web app

The web app has a Local Audit page at `/local-audit`. It takes `redteamer-report.json`, checks the format, saves the report to your workspace and shows fix prompts. When the server has a Gemini API key, it also runs an AI analysis on the report metadata.

## Steps for a user

1. Run `npx redteamer audit` in your project folder.
2. Sign in to RedTeamer.
3. Open `/local-audit`.
4. Drop `redteamer-report.json` on the page, choose the file, or paste the JSON.
5. Press **Validate and Analyze**.
6. The page shows the report, the finding cards and an AI analysis panel.

If the browser check fails, the page explains the problem and does not save the report. If the server check fails, the report is not saved either.

## What the web app does with the file

1. Checks the JSON in the browser against the metadata-only rules.
2. Sends the report to `POST /api/reports` with `source` (`paste`, `sample` or `cli`). The server checks it again, computes the score and saves it.
3. Renders the saved report and starts `POST /api/reports/<id>/analyze` when the report has an id.
4. The analyze route loads the report and findings from the database for the signed-in user, calls Gemini and returns a structured analysis.

## Server settings

Set these in the hosting dashboard (for example Vercel > Project > Settings > Environment Variables):

| Name | Required | What it does |
| --- | --- | --- |
| `GEMINI_API_KEY` | For AI analysis | Google AI Studio API key. Without it, the analyze route returns `503` with a setup message and the page shows a hint |
| `GEMINI_MODEL` | No | Model name. Default: `gemini-3.5-flash-lite`. Current models: `gemini-3.5-flash-lite`, `gemini-3.6-flash`, `gemini-3.8-flash`, `gemini-3.1-flash-lite` |

`GOOGLE_API_KEY` is used as a fallback when `GEMINI_API_KEY` is not set.

Get a key at [aistudio.google.com/apikey](https://aistudio.google.com/apikey). After you add the key, redeploy or restart the server.

Do not put the key in a `NEXT_PUBLIC_` variable or in a file that is committed to git.

If `GEMINI_MODEL` is not set or the model is not found, the app tries these models in order: `gemini-3.5-flash-lite`, `gemini-3.6-flash`, `gemini-3.8-flash`, `gemini-3.1-flash-lite`, `gemini-flash-lite-latest`.

## Analyze route

`POST /api/reports/<id>/analyze`

- Needs a signed-in session. Without a session it returns `401`.
- Returns `404` when the report is not found for this user.
- Returns `503` when no Gemini key is set.
- Returns `200` with `{ analysis: { riskLevel, summary, topPriorities, findingNotes } }` when Gemini answers.
- Returns `502` when Gemini fails or returns text that cannot be read as the expected JSON.

The route sends Gemini only metadata that is already stored for the report: stack, generated time, counts and finding fields. It does not send source code.

## Privacy rules for the web app

- Supabase access stays in server code. Browser code calls RedTeamer API routes only.
- The browser rejects reports that look like they hold secrets or code fences.
- The server validates the report again before it writes to the database.
- Do not log report text, prompts or the Gemini key.

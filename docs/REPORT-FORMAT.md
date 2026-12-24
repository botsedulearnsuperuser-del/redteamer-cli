# Report format: redteamer-report.json

The CLI writes one JSON file with metadata only. The RedTeamer web app checks the same limits in the browser and again on the server before it saves the report.

## Shape

```json
{
  "projectStack": "Next.js · Supabase · Stripe",
  "generatedAt": "2026-12-24T05:31:08.401Z",
  "findings": [
    {
      "id": "auth-1a2b3c4d",
      "category": "Auth",
      "severity": "High",
      "filePath": "app/api/invoices/[id]/route.ts",
      "issueTitle": "API route may not check the signed-in user",
      "summary": "This API route reads or writes data but no server-side sign-in check was found. Check the user on the server and confirm the user owns each record before you return or change it."
    }
  ]
}
```

## Fields

### Top level

Only these three keys are allowed. Extra keys are rejected.

| Field | Type | Limit | Notes |
| --- | --- | --- | --- |
| `projectStack` | string | 1 line, 120 chars | Short stack text. The CLI builds it from `package.json` and config files, or from `--stack` |
| `generatedAt` | string | ISO timestamp | Example: `2026-12-24T05:31:08.401Z` |
| `findings` | array | 500 items | May be empty |

### Each finding

Only these six keys are allowed. Extra keys are rejected.

| Field | Type | Limit | Notes |
| --- | --- | --- | --- |
| `id` | string | 100 chars | Stable hash per rule, file and table. Must be unique in the report |
| `category` | string | one of `RLS`, `Secrets`, `Auth`, `API`, `Config` | Rule group |
| `severity` | string | one of `Critical`, `High`, `Medium`, `Low` | Sorted first by this order |
| `filePath` | string | 300 chars | Relative path inside the project. No drive letter, no leading `/` or `\`, no `..`, no `://` |
| `issueTitle` | string | 1 line, 160 chars | Short title |
| `summary` | string | 1 line, 500 chars | Plain-English note. No code, no secret values |

All text fields must be one line. Line breaks (`\r`, `\n`) are rejected in fields.

## Metadata only

The web app rejects the report if the text holds any of these shapes:

- API keys like `sk-...`, Stripe keys, AWS access keys, GitHub tokens, Google API keys
- Private key headers
- JWT-style login tokens
- Database URLs with a user and password
- Code fences (three backticks or three tildes)

The CLI never puts those values in a finding. It only writes fixed plain-English text.

## Limits and exit codes

- Report file size must be 1 MB or less.
- The CLI exits with code `2` when `--fail-on` is set and a finding has that severity or worse.
- The CLI exits with code `1` for bad options, unknown commands or a missing folder.

## Score in the web app

When a report is saved, the web app computes:

- Critical = -25 points
- High = -15 points
- Medium = -8 points
- Low = -3 points
- Score floor is 0, start is 100

## AI analysis request

The web app sends the saved report metadata (stack, counts and finding fields) to the server AI route. No code or secret value can be in that data.

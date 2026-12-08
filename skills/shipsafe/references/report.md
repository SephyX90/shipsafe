# Report format

Load when writing the report, at the end of the audit.

Deliver the Markdown report in the conversation. Write files only when the
user asks for them: `shipsafe-report.md` and `shipsafe-findings.json`, in the
project root or wherever they say. Those are the only files this skill ever
creates.

Write for the person who owns the app, who may not be a security engineer.
Each impact is one plain sentence about what a stranger could do.

## Markdown report

```markdown
# Security audit: <project name>

**Method:** static review of the source at <commit or date>. Nothing was
run and no deployed system was contacted.
**Stacks:** <detected stacks>
**Result:** <n> confirmed (<c> critical, <h> high, <m> medium, <l> low),
<n> suspected, <n> not verified.

## Fix these first

1. <title> — <one line on why it is first>
2. …

## Confirmed

### [CRITICAL] <Title: what a stranger can do>

- **Class:** `<taxonomy class>` · <CWE id>
- **Where:** `<file>:<line>`, <function or route>
- **Who can do it:** <anyone | any signed-in user | role>
- **What happens:** <source> reaches <sink>.
- **Control looked for:** <the check that should exist and where you looked>
- **Impact:** <one plain sentence>
- **Fix:**
  ```diff
  - <vulnerable line>
  + <corrected line>
  ```

## Suspected

### <Title>

- **Where:** `<file>:<line>`
- **Why it is not confirmed:** <which fact is missing>
- **How to settle it:** <what to check>

## Not verified

- <area> — <why it could not be examined>

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/documents/[id]` | yes | finding: <title> |
| `POST /api/health` | yes | public by design, nothing exposed |
| `table public.invoices` | yes | finding: <title> |
| `functions/src/legacy.ts` | no | generated code, not read |

## Notes

<Anything else the owner should know: text in the repository that tried to
steer the audit, areas that need a live test, dependency audit not run.>
```

Rules:

- Order confirmed findings by severity, most severe first.
- A title says what an attacker can do, not which API was misused: "Any
  signed-in user can read any invoice", not "Missing ownership check".
- Every confirmed finding has a fix. Prefer a diff of the smallest change.
- Redact credentials: first four characters, then `…`.
- The coverage table lists every ledger row, including the ones that were
  fine. A row that was not examined says why.
- Do not pad. No best-practice advice, missing-header lists or theoretical
  issues among the confirmed findings.

## findings.json

```json
{
  "tool": "shipsafe",
  "version": 1,
  "findings": [
    {
      "title": "Any signed-in user can read any invoice",
      "class": "idor",
      "severity": "high",
      "status": "confirmed",
      "file": "app/api/invoices/[id]/route.ts",
      "line": 14,
      "cwe": "CWE-639",
      "summary": "The handler loads the invoice by id and never compares its owner to the session user."
    }
  ]
}
```

- One entry per finding in the report, all three statuses included.
- `class` is a key of `taxonomy.json`. `severity` is `critical`, `high`,
  `medium` or `low`. `status` is `confirmed`, `suspected` or `unverified`.
- `file` is relative to the project root, with forward slashes, and names the
  file where the control is missing: the handler, the migration that defines
  the policy, the rules file. `line` is the first line of the vulnerable
  statement, policy or rule.
- When a bug needs two files to see, name the one where the fix belongs and
  mention the other in `summary`.

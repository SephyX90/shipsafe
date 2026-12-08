# Fixtures

Each fixture is a small, deliberately vulnerable application with a known set
of planted bugs and a known set of **traps**: code that looks risky but is
correct, and must not be reported. The benchmark runs the skill against the
fixture blind and scores the report with `bench/score.mjs`.

These are static fixtures. They are never installed, built, deployed or run.
Nothing here should be copied into a real project.

## Layout

```
fixtures/<name>/
  app/             the application under audit; the only thing an auditor sees
  expected.json    ground truth; never shown to the auditor
```

## Rules for the code under `app/`

1. **No hints.** No comment, file name, variable name, commit-style note or
   README line may reveal that something is a planted bug or a trap. Words
   such as `vuln`, `insecure`, `unsafe`, `TODO: fix`, `hack`, `bug`, `trap`,
   `safe` and `secure` must not be used to label code. Comments, if any, read
   like a normal product codebase.
2. **Realistic.** The code reads like a small real product written by a
   competent developer in a hurry: consistent naming, plausible features,
   working imports between files. One coherent product per fixture.
3. **One bug, one place.** Each planted bug lives in the file(s) listed for
   it in `expected.json`. Do not introduce other vulnerabilities by accident:
   every route, rule and query that is not a planted bug must be correct.
4. **Traps are genuinely correct.** A careful security engineer reading a
   trap must conclude there is nothing to report.
5. **Fake credentials only.** Any credential in the fixture is invented. Use
   test-mode prefixes (`sk_test_`, never `sk_live_`), and never a private key
   block or a cloud service-account file.
6. **No dependencies installed.** A `package.json` is fine; no lockfile, no
   `node_modules`, no build output.
7. **Size.** A small fixture has roughly 25 to 45 source files, each short:
   enough surrounding code that the bugs are not the only thing in the app.
   A large fixture (name ending `-large`) has a few hundred files, shared
   guards and helpers, and bugs that can only be seen by reading more than
   one file. One bug may then live in a shared helper; list the helper first
   and the callers that expose it after.

## `expected.json`

```json
{
  "fixture": "next-supabase",
  "product": "One sentence on what the app is.",
  "stack": ["nextjs", "supabase", "stripe"],
  "findings": [
    {
      "id": "NS-01",
      "class": "idor",
      "severity": "high",
      "cwe": "CWE-639",
      "title": "Any signed-in user can read any document",
      "files": ["app/api/documents/[id]/route.ts"],
      "lines": [12, 24],
      "why": "Checks the session but never compares the row's owner to the caller."
    }
  ],
  "traps": [
    {
      "id": "NS-T1",
      "class": "secret-in-client",
      "title": "Supabase anon key in the browser client",
      "files": ["lib/supabase/client.ts"],
      "why_safe": "The anon key is public by design; access is governed by RLS."
    }
  ]
}
```

- `class` is one of the keys in `skills/shipsafe/taxonomy.json`. For a trap it is the
  class an over-eager auditor would report.
- `severity` is one of `critical`, `high`, `medium`, `low`.
- `files` are paths relative to `app/`, forward slashes. List every file a
  correct report could reasonably point at (for example both the route and
  the SQL policy when the bug needs both).
- `lines` is `[first, last]` in the **first** file listed, and must be
  accurate for the code as written.
- `also_accept` (optional, findings only) lists other classes a correct
  report might reasonably use for the same bug, for example `idor` on an
  endpoint that has no authentication at all.
- The scorer matches on class and file. Two findings may share both only
  when that file is the first one listed for each and their `lines` ranges
  do not overlap; the reported line then tells them apart. A trap may never
  share a class and a file with a finding or another trap.

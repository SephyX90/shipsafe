# shipsafe

A security audit skill for apps built with AI coding agents, and a benchmark
that measures how well it works.

> **Status: early.** The benchmark (fixtures and scorer) exists. The skill
> itself is not written yet, so there are no results to report.

## What it will be

A `SKILL.md` for Claude Code, Codex, Cursor and any agent that reads skills.
Point it at your codebase before you launch. It detects your stack, loads the
checks for that stack, and reports only what it can back with evidence: the
file, where attacker input enters, where it lands, and what an attacker gains.

Planned stack packs for the first release: Next.js + Supabase, Next.js +
Prisma + Auth.js, Firebase, and Stripe webhooks and payments.

## The benchmark

`fixtures/` holds small, deliberately vulnerable apps. Each has planted bugs
and **traps**: code that looks risky but is correct and must not be reported.
The ground truth sits in `expected.json`, outside the directory the auditor is
shown.

| Fixture | Stack | Planted bugs | Traps |
| --- | --- | --- | --- |
| `next-supabase` | Next.js, Supabase, Stripe | 14 | 8 |
| `next-prisma-authjs` | Next.js, Prisma, Auth.js, Stripe | 14 | 8 |
| `firebase-react` | React, Firebase, Cloud Functions, Stripe | 13 | 7 |

An auditor writes its findings as JSON:

```json
{
  "findings": [
    {
      "title": "Any signed-in user can read any document",
      "class": "idor",
      "severity": "high",
      "status": "confirmed",
      "file": "app/api/documents/[id]/route.ts",
      "line": 14
    }
  ]
}
```

`class` comes from [`bench/taxonomy.json`](bench/taxonomy.json). Then:

```bash
node bench/score.mjs --fixture next-supabase --report out/next-supabase.json
node bench/score.mjs --reports out/      # every fixture with a report in out/
node bench/score.mjs --validate          # check the fixtures themselves
```

The scorer matches a report entry to a planted bug by class and file. It
prints recall, precision, and how many traps were avoided. Only `confirmed`
entries count: a `suspected` entry earns no recall and costs no precision.
A confirmed entry that matches neither a planted bug nor a trap counts against
precision and is listed, so a human can decide whether it is a false positive
or a real bug the fixture did not intend.

The fixtures are static. They are never installed, built or run, and nothing
in them should be copied into a real project. See
[`fixtures/README.md`](fixtures/README.md) for the format.

## Development

```bash
npm test             # scorer unit tests
npm run validate     # fixture checks
```

Node 18 or later, no dependencies.

## Licence

MIT.

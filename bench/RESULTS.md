# Benchmark and results

How shipsafe is measured, and what the measurements say. Commands are run
from the repository root.

## The benchmark

Each fixture has planted bugs and **traps**: code that looks risky but is
correct and must not be reported. The ground truth sits in `expected.json`,
outside the directory the auditor is shown.

| Fixture | Stack | Planted bugs | Traps |
| --- | --- | --- | --- |
| `next-supabase` | Next.js, Supabase, Stripe | 14 | 8 |
| `next-prisma-authjs` | Next.js, Prisma, Auth.js, Stripe | 14 | 8 |
| `firebase-react` | React, Firebase, Cloud Functions, Stripe | 13 | 7 |
| `next-prisma-large` | Next.js, Prisma, Auth.js, Stripe | 20 | 20 |

The first three are small (25 to 45 files, one textbook bug per file).
`next-prisma-large` is a 201-file multi-tenant app in which most routes are
correct and the bugs need more than one file to see: a tenant helper that
silently drops its filter, a session that trusts a cookie, a check on the
first id of a list, a record compared with itself.

An auditor writes its findings as JSON
([format](../skills/shipsafe/references/report.md)), with `class` taken from
[`taxonomy.json`](../skills/shipsafe/taxonomy.json). Then:

```bash
node bench/score.mjs --fixture next-supabase --report out/next-supabase.json
node bench/score.mjs --reports out/      # every fixture with a report in out/
node bench/score.mjs --validate          # check the fixtures themselves
```

The scorer matches a report entry to a planted bug by class and file, using
the reported line to tell apart two bugs of one class in one file. Only
`confirmed` entries count: a `suspected` entry earns no recall and costs no
precision. A confirmed entry that matches neither a planted bug nor a trap
counts against precision and is listed, so a human can judge it.

One run says little: the same auditor on the same app finds a different
number of bugs each time. To compare auditors, repeat the run and summarise:

```bash
node bench/summarize.mjs bench/runs/2026-12-08
```

It expects `<auditor>/run-N/<fixture>.json` and prints, per auditor, every
run's score, the mean, range and standard deviation, and how often each
planted bug was missed.

## Results

8 December 2026. Each auditor saw only a copy of the fixture's `app/`
directory. The Haiku rows are **five independent runs each**, shown as the
mean with the lowest and highest run in brackets; the Opus row is one run.
The raw reports are in [`bench/runs/2026-12-08/`](runs/2026-12-08/).

### All four fixtures (61 planted bugs, 43 traps)

| Auditor | Runs | Found | Recall | Extras | Trap hits |
| --- | --- | --- | --- | --- | --- |
| Claude Opus 5.5, no skill | 1 | 61 | 100% | 2 | 0 |
| Claude Haiku 5.5, no skill | 5 | 60.0 (57–61) | 98.4% | 4.4 (3–6) | 0.2 (0–1) |
| Claude Haiku 5.5 with shipsafe | 5 | 59.8 (59–61) | 98.0% | 1.2 (0–3) | 0 (0–0) |
| Claude Haiku 5.5 with HUNT | 5 | 58.2 (58–59) | 95.4% | 4.4 (3–7) | 0.4 (0–1) |

### Large fixture only (`next-prisma-large`, 20 planted bugs, 20 traps)

| Auditor | Runs | Found | Extras | Trap hits | Tokens per audit | Time per audit |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Opus 5.5, no skill | 1 | 20 | 2 | 0 | 229k | 194 s |
| Claude Haiku 5.5, no skill | 5 | 19.4 (18–20) | 3.4 (2–5) | 0 | 200k–230k | 190–280 s |
| Claude Haiku 5.5 with shipsafe | 5 | 19.6 (19–20) | 0.8 (0–3) | 0 | 265k–300k | 390–465 s |
| Claude Haiku 5.5 with HUNT | 5 | 18.8 (18–19) | 3.0 (1–5) | 0 | 265k–290k | 340–450 s |

Token and time figures are the totals the agent harness reported for each
audit, rounded; they are approximate.

HUNT is [momenbuilds/hunt-agent-skill](https://github.com/momenbuilds/hunt-agent-skill),
another security audit skill, at commit `b823d4b`. It was run as text only:
its `SKILL.md` and reference files, without its secret-scan script, and with
one added instruction to also write the findings in this benchmark's JSON
format.

"Extras" are confirmed entries that match neither a planted bug nor a trap.
The scorer counts them against precision; read by hand on the first run,
every extra on the large fixture was a real, minor weakness that the fixture
has and the ground truth does not list (sessions that outlive a password
change, reset tokens stored unhashed, rate limits keyed on a client-supplied
header, API tokens that outlive a membership). None was invented. The extras
of runs 2 to 5 were not read by hand.

Every audit's transcript was checked by script: no auditor opened the ground
truth, this repository, another fixture, another auditor's report or the
other skill's files. One HUNT run listed the file names in the reports
directory and opened none of them.

The saved reports are as the auditors wrote them, with one change: the local
path of the audited copy is replaced by `<project>`.

### What this says, plainly

- **A current frontier model does not need the skill.** Opus 5.5 with a
  one-paragraph prompt found every planted bug on all four fixtures and
  reported no trap, including on the app built to defeat a single pass.
- **On a smaller model, neither skill finds more bugs.** Over five runs bare
  Haiku averaged 60.0 of 61, Haiku with shipsafe 59.8 and Haiku with HUNT
  58.2. The first run on its own had suggested the opposite, 57 without a
  skill against 59 with either one; that 57 turned out to be the lowest of
  five runs. A single run of this benchmark cannot rank auditors.
- **A skill makes the model more cautious, and that costs a little recall.**
  Most "misses" with a skill were bugs the auditor saw and filed as
  `suspected` instead of `confirmed`: the unvalidated redirect in
  `next-supabase` was suspected in three of five runs with each skill and
  confirmed in all five without one. Only confirmed entries score.
- **shipsafe confirms less that is off the list.** It averaged 1.2 extras
  against 4.4 for both other Haiku rows, and it was the only Haiku row that
  never reported a trap (bare Haiku did once in five runs, HUNT twice, the
  same trap each time). Since the extras that were read by hand were real
  minor weaknesses, this is a narrower confirmed list, not a more correct
  one.
- **HUNT trails slightly, mostly on one bug.** It missed the activity feed
  that returns each actor's full user row in all five runs; bare Haiku
  missed it in two and shipsafe in one. With five runs, a gap of under two
  bugs is weak evidence.
- **A skill costs more.** Either one took about 1.3 to 1.6 times the tokens
  and roughly twice the wall-clock time of the bare prompt.
- **The scanners do not reach logic bugs.** With no model, they flag six of
  the fourteen planted bugs on `next-supabase` (row-level-security and
  secrets, where patterns work) and one of twenty on `next-prisma-large`,
  where almost everything is authorization logic. They raise nothing on the
  traps.
- **Limits.** Opus was run once and never with a skill (no headroom). No
  other vendor's model was run. Five runs is still a small sample. In
  shipsafe's first run the three small fixtures used an earlier copy of the
  skill's scanners; runs 2 to 5 used the current one.

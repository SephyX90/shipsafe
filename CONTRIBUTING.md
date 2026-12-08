# Contributing

Everything in this repo is checked by the benchmark. A change to the skill is
only an improvement if the score says so: recall up, false positives not up.

```bash
npm test             # unit tests for the scorer and the skill's scripts
npm run validate     # fixture checks
```

## Layout

```
skills/shipsafe/
  SKILL.md              the workflow the agent follows
  taxonomy.json         the finding classes; the only values `class` may take
  references/           stack-agnostic checks, loaded per phase
  references/stacks/    one pack per stack, loaded only when that stack is detected
  scripts/              deterministic helpers; they produce leads, never findings
bench/                  scorer
fixtures/               vulnerable apps with ground truth
tests/                  tests for the scripts
```

## Writing a reference pack

A reference is read by an agent in the middle of an audit, with limited
context to spare. It is a checklist with conditions, not an essay.

- One file per topic, plain Markdown, **9 KB at most**.
- Line 1 is `# <Title>`. Line 3 is one sentence starting `Load when`.
- Then `## Checks`. Each check is a `###` heading naming the mistake, followed
  by these fields, in this order:
  - `**Class:**` a key from `taxonomy.json`. `**Usual severity:**` one of
    critical, high, medium, low.
  - `**Where to look:**` file locations and search patterns specific enough
    to grep for.
  - `**Finding when:**` the exact condition, phrased so it can be checked
    against the code in front of the agent.
  - `**Not a finding when:**` the controls that make the same-looking code
    correct. This field matters as much as the previous one: most bad audit
    reports come from flagging a pattern without looking for the control.
  - `**Fix:**` the smallest correct change, with a short snippet if it helps.
- End with `## Sources`: the official documentation actually consulted, as
  `- <URL> — what it supports`. Vendor docs, OWASP and CWE only. If a claim
  could not be checked against a primary source, leave it out.
- Write from primary documentation. Do not copy text from other skills,
  blog posts or audit tools.
- Describe conditions, not attacks. No working exploit payloads; the minimal
  input needed to state the condition is enough.
- Do not write a check to fit one fixture. A check must describe a mistake
  that real projects on that stack make.

## Writing a script

- Node 18 or later, ES modules, **no dependencies**.
- `node <script> <projectRoot> [--json]`. Read-only: never write inside the
  project, never use the network, never execute project code.
- Skip `node_modules`, `.git`, build output, and files over 1 MB.
- Output is a list of **leads** with `file` and `line`. A lead is something
  for the agent to read and judge; the script never decides it is a bug.
- Redact any credential value it prints: first four characters, then `…`.
- Tests live in `tests/`, use `node:test`, and build their inputs in a
  temporary directory.

## Adding a fixture

See [`fixtures/README.md`](fixtures/README.md).

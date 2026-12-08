# shipsafe

**Find the security bugs in your AI-built app before someone else does.**

shipsafe is a security audit skill for Claude Code, Codex, Cursor and any
agent that reads `SKILL.md`. Ask for an audit before you launch and you get
a report of the exploitable bugs in your code, each with the lines that
prove it and a fix you can apply.

On four test apps with 61 planted bugs, a small model running shipsafe found
59.8 of them on average and fell for none of the 43 traps, code that looks
risky but is correct ([how it was measured](#measured)).

## What it catches

- **Broken access control.** Routes, server actions and cloud functions with
  no login check, and records loaded by an id that is never tied to the
  caller (IDOR), including across tenants.
- **Database rules that leak.** Supabase tables with row-level security off
  or a policy that lets anyone in, Firebase rules that are too wide, and
  handlers that skip the rules with a service-role or admin client.
- **Privilege escalation.** A request body that can set its own role, plan
  or owner; invites and membership changes that hand out more than the
  caller has.
- **Injection and request forgery.** SQL and command injection, SSRF, stored
  XSS, path traversal, open redirects.
- **Secrets.** Keys committed to the repo, fallback secrets in code, and
  server keys that reach the browser bundle.
- **Payments and webhooks.** Webhooks processed without checking the
  signature, and prices or plans taken from the client.
- **Account flows.** Password reset and session handling that can be
  bypassed.

Stack packs for Next.js, Supabase, Prisma, Auth.js, Firebase and Stripe,
each written from the vendor's own documentation.

## Install

In Claude Code, as a plugin:

```bash
claude plugin marketplace add SephyX90/shipsafe
claude plugin install shipsafe@shipsafe
```

In any other agent that reads `SKILL.md`, or without the plugin system, copy
the skill into the agent's skills directory:

```bash
git clone https://github.com/SephyX90/shipsafe
cp -r shipsafe/skills/shipsafe ~/.claude/skills/shipsafe
```

Then, in your project: *use shipsafe to audit this app before I launch.*

The audit is read-only. It does not install, build or run your project and
does not contact anything you have deployed.

## What you get

A report that starts with what to fix first, then one entry per bug. This
one, abridged, is from a real run on one of the test apps in this repo:

> ### [CRITICAL] Anyone can delete any member's note through the delete action
>
> - **Class:** `missing-auth` · CWE-306
> - **Where:** `app/notes/actions.ts:46`, `deleteNote`
> - **Who can do it:** anyone who can POST to the server action, which is
>   every visitor.
> - **What happens:** the `id` argument goes to
>   `admin.from("notes").delete().eq("id", id)`, a service-role delete with
>   no owner filter.
> - **Control looked for:** a `getUser()` call or an ownership filter in the
>   action, and RLS. The admin client skips RLS, so the notes delete policy
>   does not apply.
> - **Impact:** a stranger can permanently delete any note in the workspace.
> - **Fix:** a diff that switches to the user's client and filters on
>   `user_id`.

The [full report](bench/runs/2026-12-08/haiku-5.5-shipsafe/run-3/next-supabase.md)
has 14 of these.

## How it works

1. **Map.** It lists every entry point of your project in a ledger: routes,
   server actions, cloud functions, webhooks, tables and rules.
2. **Sweep.** It runs the bundled scanners for secrets and database
   policies.
3. **Walk.** It opens every row of the ledger and asks who can reach it,
   whose data it touches, where request data goes and what it trusts from
   the client.
4. **Disprove.** Before confirming a bug it looks for the control that
   would make the code correct. What it cannot prove is listed as
   `suspected`, apart from the confirmed bugs.
5. **Report.** Evidence, impact and a fix for every confirmed bug, and a
   plain list of what was examined and what could not be checked.

It never concludes that an app is secure, and it changes code only when you
approve specific fixes.

## Scanners, usable on their own

Three scripts that need no model. Node 18 or later, no dependencies.

```bash
node skills/shipsafe/scripts/inventory.mjs   <project>   # stacks and entry points
node skills/shipsafe/scripts/rls-check.mjs   <project>   # SQL migrations
node skills/shipsafe/scripts/secret-scan.mjs <project>   # credential-shaped strings
```

Add `--json` for machine-readable output. They print **leads**, places worth
reading, and never decide that something is a bug. Credential values are
redacted.

## Measured

shipsafe is tested against four deliberately vulnerable apps with 61 planted
bugs and 43 traps: code that looks risky but is correct and must not be
reported. Over five runs with Claude Haiku 5.5 it found 59.8 of the 61 on
average (59 to 61) and reported none of the traps.

The same model with a bare one-paragraph prompt found about as many bugs
(60.0), so the skill is not what raises detection. What it adds is the
report above and a more conservative list of confirmed bugs, for about 1.3
to 1.6 times the tokens. The tables, the method, a second skill measured the
same way and the limits of all this are in
[bench/RESULTS.md](bench/RESULTS.md); the benchmark can score any auditing
agent or skill.

## Development

```bash
npm test             # scorer and script tests
npm run validate     # fixture checks
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how references, scripts and
fixtures are written.

## Licence

MIT. The fixtures are static: never installed, built or run, and nothing in
them should be copied into a real project.

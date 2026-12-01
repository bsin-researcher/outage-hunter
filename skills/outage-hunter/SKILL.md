---
name: outage-hunter
description: Audit a codebase for the exact bugs that caused real, public outages (GitHub, Cloudflare, AWS, Azure, Heroku, Sentry, Stack Exchange and more). Use when the user asks to find outage risks, production-readiness issues, reliability bugs, "what could take us down", or to review code, schemas, migrations or infra before launch. Every finding is tied to a file and line and to the public postmortem where the same root cause took a real service down.
---

# OutageHunter

You check a repository against an atlas of failure patterns. Each pattern is the root cause of at least one public postmortem. Your report is only as credible as its evidence, so follow the rules exactly.

## Rules

1. **No match, no finding.** Report a problem only when you can point to a file and line whose code has the failure mechanism the pattern describes. A topic match ("this code also uses retries") is not a finding.
2. **Cite incidents from `patterns.json` only, and keep their wording honest.** Never invent incidents, dates or numbers. Say "same root cause as" only for incidents whose `relation` is `same`; for `related` incidents say "related outage". When `date` is null, give the organization without a date.
3. **Read the code before you report a scanner hit.** The scanner matches code shapes, not behaviour. Open the file, check the context, and drop the hit if it does not hold: a key on a table that can never reach 2 billion rows, a regex that only ever sees short, trusted input, date code whose input can never be Feb 29, vendored or generated code the team does not own. Say which hits you dropped and why.
4. **Severity is about this codebase.** A 32-bit key on a lookup table of 50 rows is not urgent. A 32-bit key on an events table is.
5. **Never change code unless the user asks.** Offer fixes as diffs.

## Steps

1. **Run the scanner** from the repository root (Python 3.8+, no dependencies):

   ```bash
   python3 <this skill's folder>/scripts/outagehunt.py . --json
   ```

   Add `--min-severity low` to include the low-severity checks (wall-clock durations, unrotated log files), `--include-tests` to scan test and fixture folders, and `--list` to see every pattern. Passing a single file scans it even if it looks like a test.

2. **Verify each scanner hit** by reading the surrounding code (rule 3).

3. **Run the review checklist.** Some patterns cannot be found by pattern matching. For each pattern in `patterns.json` with `"detector": "review"`, read its `look_for` field and inspect the relevant code (deploy scripts, config loaders, cleanup jobs, queue consumers, health checks, connection pools, cache settings, batch jobs). Report only concrete matches, with file and line (rule 1).

4. **Write the report** in this format, most severe first:

   ```
   ## OutageHunter report

   ### ✖ <pattern title> — <file>:<line>
   **What we found:** <one or two sentences about this code>
   **Same root cause as:** <Org> (<date, if not null>): <one-sentence summary from patterns.json> <url>
   (or **Related outage:** for incidents whose relation is "related")
   **Why it matters here:** <one sentence on blast radius in this codebase>
   **Fix:** <concrete change, as a diff if short>

   ...

   ### Checked and clear
   <patterns checked with no match, one line each>

   ### Dropped scanner hits
   <hit, and why it does not apply>
   ```

5. End with one line: how many patterns were checked (scanner + review) and how many findings remain after verification.

## Suppressing a finding

If the user decides a finding is intended, add `outagehunt: ignore` in a comment on the line (or the line above).

## Files

- `patterns.json`: the atlas. Each pattern has `mechanism`, `look_for`, `fix`, and `incidents` (org, date, url, summary).
- `scripts/outagehunt.py`: the scanner.

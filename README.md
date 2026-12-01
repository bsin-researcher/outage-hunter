# OutageHunter

**Your code has already caused someone else's outage.**

OutageHunter checks your repo for the exact bugs behind real, public postmortems: the 32-bit ID that broke GitHub and Heroku, the regex that took Cloudflare down for 27 minutes, the Feb 29 date math that knocked Azure offline for most of a day, and 18 more. Every finding names the file and line, the outage behind it, and the fix.

![OutageHunter finding six outage patterns in a demo repo](demo/demo.gif)

- **21 failure patterns from 34 public postmortems** (plus one public bug report) from 23 organizations ([browse the atlas](ATLAS.md))
- **10 automatic detectors** in a zero-dependency Python scanner, plus **11 review checklists** your coding agent applies by reading the code
- A standard `SKILL.md` skill, built for **Claude Code** (plugin manifest validated) and written to work in **Codex, Cursor, Gemini CLI / Antigravity, Copilot** and other agents that read skills; or use the scanner on its own from the command line
- **No match, no finding.** Every hit points at a line with the code shape of a failure in a cited incident; the skill makes your agent check the context before it reports anything

## Install

As an agent skill (Claude Code, Codex, Cursor, Copilot, Gemini and others):

```bash
npx skills add bsin-researcher/outage-hunter
```

Then ask your agent: *"Run outage-hunter on this repo."*

As a Claude Code plugin:

```
/plugin marketplace add bsin-researcher/outage-hunter
/plugin install outage-hunter@outage-hunter
```

As a plain command-line scanner (Python 3.8+, nothing else):

```bash
git clone --depth 1 https://github.com/bsin-researcher/outage-hunter
python3 outage-hunter/skills/outage-hunter/scripts/outagehunt.py path/to/your/repo
```

It exits with status 1 when it finds something. Add `--json` for machine-readable output, `--min-severity low` to include the low-severity checks, and `--fail-on high` to fail only on high-severity findings.

## Use it in CI (GitHub Action)

```yaml
# .github/workflows/outage-hunter.yml
name: OutageHunter
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bsin-researcher/outage-hunter@v0   # or @main
        with:
          fail-on: high   # low, medium, high or never
```

Findings show up as annotations on the pull request's changed lines and as a table on the run's summary page. Each annotation names the outage with the same root cause and the fix. It needs no token and no setup; inputs: `path`, `min-severity`, `fail-on`, `include-tests`.

## What it catches

| Pattern | Real outages | Scanner looks for |
|---|---|---|
| 32-bit IDs run out | GitHub 2021, Heroku 2023, Basecamp 2018, Strava 2014 | `SERIAL`/`INT` keys, narrow foreign keys, Prisma `Int @id`, Django `AutoField`, Rails `id: :integer` |
| Postgres transaction ID wraparound | Sentry, Mandrill, Joyent 2015 *(related)* | autovacuum turned off |
| Catastrophic regex backtracking | Cloudflare 2019 (Stack Exchange 2016 *related*) | nested quantifiers, overlapping alternation and adjacent wildcards in Python, JS/TS, Ruby, PHP, Java, C# |
| "One year from now" = year + 1 | Azure, Feb 29 2012 | `replace(year=y + 1)`, `setFullYear(getFullYear() + 1)` |
| `rm -rf "$DIR/"*` with an empty variable | Steam for Linux bug report *(related)* | unguarded variables at the root of a recursive delete |
| Schema change that freezes a table | GoCardless | Postgres migrations (SQL files, Django, Alembic) that alter existing tables with no `lock_timeout`, or build indexes without `CONCURRENTLY` |
| Retries with no backoff | AWS (2 incidents), Discord *(related)* | tenacity `@retry`/`Retrying` without `wait=`, urllib3 `Retry` without backoff, `axiosRetry` without `retryDelay` |
| Expired certificate | Mozilla add-ons, 2019 | committed certificates past or near expiry |
| Wall-clock durations *(low)* | Cloudflare leap second, 2016 *(related; that bug was in Go)* | `time.time() - start` in Python |
| Log file with no rotation *(low)* | Tarsnap | `logging.FileHandler` with no rotation |

Review checklists (applied by your agent): config pushed everywhere at once (Cloudflare 2025, CrowdStrike, Google Cloud), blank config fields that crash or fall back to unsafe defaults, cleanup jobs that delete live resources (Cloudflare 2026, Travis CI, AWS DynamoDB), self-evicting timeouts, connection-pool exhaustion, cache TTL changes, poison-pill messages, stale planner statistics, leaks on error paths, non-atomic batch jobs, thundering herds. Full details and links in [ATLAS.md](ATLAS.md). *Related* means the incident is in the same failure class but its write-up does not show the exact code shape the detector looks for.

## Does it work on real code?

We ran it on nineteen real open-source repositories, from 5 MB to 1.3 GB, nine of them picked by independent reviewers. Early versions produced about 1,500 hits, mostly noise. Now they produce 75, each checked by hand against its line of code (we know of one false positive among them): 32-bit keys on tables like `messages` and `conversations`, 32-bit foreign keys pointing at 64-bit keys (the exact GitHub and Heroku failure), migrations without `lock_timeout`, and regexes that blow up exponentially when timed (in two projects, withheld until their maintainers have been told, inputs under 60 characters take seconds). The method, every repo, every false positive we fixed and its regression test are in [VERIFY.md](VERIFY.md), so you can rerun it.

## How it compares

| Tool | What it does better | What OutageHunter adds |
|---|---|---|
| [squawk](https://github.com/sbdchd/squawk), [strong_migrations](https://github.com/ankane/strong_migrations) | Much deeper Postgres migration linting | One pass across many failure classes, each tied to an incident |
| [ShellCheck](https://github.com/koalaman/shellcheck) (SC2115) | Full shell linting | The same `rm -rf` check alongside database, regex and date bugs |
| [recheck](https://github.com/makenowjust-labs/recheck), [safe-regex](https://github.com/davisjam/safe-regex) | Deeper ReDoS analysis (recheck can prove an attack string) | A quick multi-language check that ignores safe shapes like `[a-z]+(?:-[a-z]+)*` |
| [wondelai `release-it` skill](https://github.com/wondelai/skills/blob/main/release-it/SKILL.md) | Broader stability anti-patterns from *Release It!* | Findings cite real public postmortems, not a book |

If you already run squawk or ShellCheck, keep them. OutageHunter is the one-command pass that asks "has this exact bug taken a real company down?", and its review checklists cover failure modes no linter sees.

## Limits

- The scanner matches code shapes. It cannot know your traffic: a 32-bit key on a 50-row table is fine. The skill tells your agent to check context before reporting.
- Regex analysis is a heuristic. It flags nested and overlapping quantifiers that can match the same text in many ways and skips shapes that cannot (separators, possessive and atomic groups, RE2). It does not prove a pattern is exploitable; time it with a long non-matching input.
- Migration checks are Postgres-specific and cover SQL files, Django and Alembic (Rails users: [strong_migrations](https://github.com/ankane/strong_migrations) does this well). Old migrations that have already run are summarized into one finding about your migration setup, and the check stays quiet if your project already sets `lock_timeout`.
- Incident facts were checked against the summaries in [danluu/post-mortems](https://github.com/danluu/post-mortems); each entry records whether it has also been re-read in the original postmortem (`verified` in `patterns.json`).
- Test, fixture, example and demo directories, minified bundles and `vendor/` folders are skipped unless you name the file directly (tests: `--include-tests`).
- Agent support beyond Claude Code (Codex, Cursor, Gemini, Copilot) follows the shared `SKILL.md` format but has not been tested in each agent yet. Reports welcome.

## Contributing

Know a public postmortem with a code-level root cause? Add it to `skills/outage-hunter/patterns.json` with a link, run `python3 scripts/build_atlas.py`, and open a pull request. New detectors need a test with a real-world example of the bug and of the safe version.

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. Incident summaries are adapted from Dan Luu's [list of postmortems](https://github.com/danluu/post-mortems); follow the links for the original write-ups, which belong to their authors.

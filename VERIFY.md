# How OutageHunter was verified

Everything below can be rerun. Numbers come from runs on 2026-11-30 with OutageHunter 0.1.0.

## 1. Unit tests

```bash
python3 -m unittest discover -s tests -v
```

The suite has one or more passing and failing examples per detector, plus regression tests for every false positive found on real code (section 2). It passes on Python 3.8, 3.11, 3.12 and 3.13.

## 2. Real repositories

```bash
verify/real_repos.sh
```

Nineteen open-source repositories at pinned commits, covering Python/Django, Python/Alembic, TypeScript/Prisma, Ruby/Rails, Go with SQL migrations, and shell. The first eight were used while tuning the scanner. Nine were picked by independent reviewers who did not build the tool, to test it on code it had not been tuned against. Zulip and Superset were added to test the Django and Alembic migration checks. Two repositories are withheld until their maintainers have been told about exploitable regexes; the script covers the seventeen listed ones.

| Repository | Commit | First version | Now | What the remaining findings are |
|---|---|---|---|---|
| saleor/saleor | d2f08adcb5a3 | 140 | 2 | `DEFAULT_AUTO_FIELD` set to the 32-bit `AutoField`, so every model without an explicit id gets a 32-bit key; the newest Django migration adds a column to `order` with no `lock_timeout` (850 migration files have the same issue) |
| documenso/documenso | b5d70eefb197 | 422 | 12 | 11 Prisma models with `Int @id @default(autoincrement())`; the newest migration runs with no `lock_timeout` |
| mastodon/mastodon | 56258cf6d278 | 3 | 0 | |
| nvm-sh/nvm | 74544c12f4ba | 1 | 0 | |
| psf/requests | 3c7baaa05ab4 | 1 | 0 | |
| getredash/redash | a49a68111e90 | 36 | 1 | The newest Alembic migration alters the `queries` table with no `lock_timeout` (17 migration files have the same issue) |
| *(withheld until disclosure, A)* | | 878 | 21 | 12 32-bit keys (identity keys, per-app `default_auto_field`, explicit `AutoField`s); 4 regex findings from 3 distinct patterns, all exponential when timed (below); one migration finding per migrations folder (4 SQL folders plus 1 for its Django migrations) with no `lock_timeout`. Repository withheld until its maintainers have been told about the regexes. |
| supabase/auth | 0725a1d90cd9 | 15 | 1 | The newest migration alters an existing table with no `lock_timeout` |
| chatwoot/chatwoot *(reviewer's pick)* | b0d70aa34548 | 14 | 20 | Up because the foreign-key check is new. 13 tables with a 32-bit `id` in `db/schema.rb` (including `messages`, `conversations`, `contacts`); 6 32-bit foreign keys pointing at 64-bit keys (the GitHub/Heroku mechanism); 1 expired CA certificate that nothing references |
| pretix/pretix *(reviewer's pick)* | 79a81e5f45ac | 4 | 1 | The 4 earlier hits were in bundled third-party libraries (`morris.js`, `raphael-min.js`, `vue.js`); all 4 were false positives. The new Django check adds 1: the newest risky migration drops a column from `ticketlayoutitem` with no `lock_timeout` (327 migration files have the same issue) |
| maybe-finance/maybe *(second reviewer)* | 77b546983275 | 1 | 1 | A 32-bit `oauth_application_id` pointing at a 64-bit key: the right shape, harmless here because that table holds a handful of rows (the skill's verification step should drop it) |
| netbox-community/netbox *(second reviewer)* | 6f13d6c92694 | 0 | 1 | The newest Django migration adds columns to `device`, `rack` and others with no `lock_timeout` (228 migration files have the same issue) |
| *(withheld until disclosure, B; second reviewer)* | | 4 | 2 | 1 regex that is exponential when timed; 1 migration with a non-concurrent index. The 2 earlier migration hits were false positives (not Postgres) and are fixed |
| zulip/zulip *(added for Django)* | 7bfd26e3659e | n/a | 7 | 5 explicit 32-bit `AutoField` ids (`messages`, `users`, `realms`, `recipients`, `clients`) overriding the project's 64-bit default; 1 Django migration finding (627 migration files); 1 regex that is a **false positive** (a lazy `(?:\*\*|[\S\s])+?` that always finishes; fuzzed with 200,000 inputs by a reviewer) |
| apache/superset *(added for Alembic)* | 2954eeb9fe4c | n/a | 1 | The newest Alembic revision with a detected schema change (found by following the revision chain, including revisions that never import `op`; a later revision adds a column through the project's own helper function, which the scanner does not recognise) adds a check constraint to `slices` with no `lock_timeout` (157 migration files have the same issue); indexes on a table created in the same revision are correctly skipped |
| mozilla/addons-server *(third reviewer)* | 825172d4c0bc | n/a | 1 | `DEFAULT_AUTO_FIELD` set to the 32-bit `AutoField`. Its migrations are correctly skipped: the project runs MySQL |
| fastapi/full-stack-fastapi-template *(third reviewer)* | f8c6c147b12b | 1 | 1 | The newest Alembic revision adds columns to `item` and `user` with no `lock_timeout` |
| healthchecks/healthchecks *(third reviewer)* | 9fc1695a25d2 | 1 | 2 | `DEFAULT_AUTO_FIELD` set to the 32-bit `AutoField`; the newest Django migration that changes the schema adds columns to `check`. The first version cited a choices-only `AlterField`, which runs no SQL; fixed |
| polarsource/polar *(third reviewer)* | 62f1f31f8b70 | 1 | 1 | Most of this project's revisions start with `SET LOCAL lock_timeout`; the first version flagged one that does (fixed), and an over-broad fix then hid everything. Now it reports only the newest revision that breaks the convention: a `SET NOT NULL` on `subscriptions` with no `lock_timeout` (one older revision also breaks it) |

"First version" for the reviewers' picks is the count from the version each reviewer tested.

**Totals: about 1,500 findings from earlier versions, 75 now.** Each of the 75 was checked by hand against its line of code. 74 have the mechanism the pattern describes; 1 (the Zulip regex) is a known false positive. Whether each one is urgent depends on data volume and input sources, which a scanner cannot see; that is the job of the skill's verification step.

### What the first version got wrong, and the fix

| False positive | Fix | Regression test |
|---|---|---|
| 140 Django `AutoField` hits in historical migration files | Skip `migrations/` for Django; settings and models are the current state | `test_django_migrations_are_history` |
| Rails migration that was later fixed in `db/schema.rb` | Read `schema.rb` when it exists | `test_rails_schema_wins_over_old_migrations` |
| Prisma migration SQL when `schema.prisma` exists | `schema.prisma` is the current state | (covered by real-repo run) |
| 384 migration warnings, one per historical migration | One finding for the newest migration plus a count; the fix belongs in the migration runner | `test_aggregated_to_newest_file` |
| Templated SQL (`{{ .Namespace }}.table`) parsed as a table named `only` | Template-aware table names | `test_templated_and_validate` |
| `ALTER TABLE ... VALIDATE CONSTRAINT` (does not block reads or writes) | Ignored | `test_templated_and_validate` |
| `@retry_with_deadline` matched as tenacity's `@retry` | Exact decorator name, real tenacity import | `test_lookalike_decorator_and_zero_retries` |
| Multi-line `@retry(...)` with nested arguments read as "no wait" | Balanced-parenthesis argument parsing | `test_multiline_decorator_with_nested_args` |
| `Retry(0, read=False)` (means "no retries") | Ignored | `test_lookalike_decorator_and_zero_retries` |
| `backoff_factor=SOME_CONSTANT` | Any non-zero value counts | `test_backoff_from_constant` |
| `rm -rf "$HOME/..."`, `rm -rf "$X/sub"`, and a variable from a later command on the same line | Only flag a variable that is the whole directory being emptied; split at `;`, `&&`, `\|\|` | `test_home_and_chained_commands` |
| CA bundles that contain some retired root certificates | Flag a bundle only when every certificate in it has expired | `test_bundle_only_when_all_expired` |
| Safe regexes such as `^[a-z0-9]+(?:[-_][a-z0-9]+)*$`, quoted-string matchers, `^(?:[ \t]*\r?\n)+` | Parser that treats a fixed separator, a quote-delimited piece, possessive and atomic groups, and a trailing repeat as safe | `test_real_world_corpus` |
| Regexes compiled with Google RE2 (linear time) | Skipped | `test_re2_wrapper_is_skipped` |
| Python verbose-mode (`re.X`) patterns | Skipped | `test_verbose_python_regex_skipped` |
| Files named `*.test.ts`, `test_*.py` outside test folders | Skipped like test folders | `test_test_named_files_skipped` |
| Single-row tables (`CHECK (id = 1)`) | Ignored | `test_single_row_table_is_fine` |

### Regex findings, timed

The scanner's regex check is a heuristic, so regex findings were timed on crafted non-matching inputs:

- One Python pattern: under 40 characters, a few milliseconds; under 60 characters, over two seconds.
- One JavaScript pattern (Node): roughly 4 times slower for every 4 extra characters.

- A third pattern, in a build script (Node): roughly 8 times slower for every 4 extra characters.

All three grow exponentially. The repository and file paths are withheld until the maintainers have been told privately. Two other patterns that an earlier version flagged were timed the same way, did not blow up, and are now regression tests for patterns that must *not* be flagged.

## 3. The demo's bugs are real

```bash
python3 verify/demo_bugs_are_real.py
```

```
EMAIL regex on 17 characters:        3 ms
EMAIL regex on 21 characters:       55 ms
EMAIL regex on 23 characters:      211 ms
EMAIL regex on 25 characters:      886 ms
renewal_date(2028-02-29): ValueError: day is out of range for month
```

## 4. Incident facts

Each incident in `patterns.json` was checked against its summary in [danluu/post-mortems](https://github.com/danluu/post-mortems) and links to the organization's own write-up or an archived copy. The `verified` field says which: `index` (checked against that summary) or `primary` (re-read in the original postmortem). The environment these checks ran in could not open most company blogs, so every entry is `index` today; re-reading the originals is the first item in the launch checklist.

# The Outage Atlas

21 failure patterns from 34 public postmortems and 1 public bug report, from 23 organizations. 10 patterns have an automatic detector in `outagehunt`; the rest are review checklists the skill applies by reading code.

Every incident links to the organization's own write-up (or an archived copy). Summaries are adapted from Dan Luu's [list of public postmortems](https://github.com/danluu/post-mortems). *Related* marks an incident in the same failure class whose source does not show the exact code shape the detector looks for. This file is generated from `skills/outage-hunter/patterns.json` by `scripts/build_atlas.py`.

| Pattern | Detector | Real outages |
|---|---|---|
| [32-bit IDs run out](#int32-id-exhaustion) | scanner | [GitHub 2021-05](https://github.blog/news-insights/company-news/github-availability-report-may-2021/), [Heroku 2023-06-08](https://status.heroku.com/incidents/2558), [Basecamp 2018-11](https://web.archive.org/web/20220529044310/https://m.signalvnoise.com/postmortem-on-the-read-only-outage-of-basecamp-on-november-9th-2018/), [Strava 2014-07-29](https://engineering.strava.com/the-upload-outage-of-july-29-2014/) |
| [Postgres transaction ID wraparound](#xid-wraparound) | scanner | [Sentry](https://blog.sentry.io/2015/07/23/transaction-id-wraparound-in-postgres) *(related)*, [Mandrill](https://mailchimp.com/what-we-learned-from-the-recent-mandrill-outage/) *(related)*, [Joyent 2015-07-27](https://web.archive.org/web/20220528044329/https://www.joyent.com/blog/manta-postmortem-7-27-2015) *(related)* |
| [Catastrophic regex backtracking](#regex-backtracking) | scanner | [Cloudflare 2019-07-02](https://web.archive.org/web/20211006055154/https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/), [Stack Exchange 2016-07-20](http://web.archive.org/web/20160720200842/https://stackstatus.net/post/147710624694/outage-postmortem-july-20-2016) *(related)* |
| ["One year from now" computed by adding 1 to the year](#calendar-year-arithmetic) | scanner | [Microsoft Azure 2012-02-29](https://azure.microsoft.com/en-us/blog/summary-of-windows-azure-service-disruption-on-feb-29th-2012/) |
| [Measuring durations with the wall clock](#wall-clock-durations) | scanner | [Cloudflare 2016-12-31](https://web.archive.org/web/20211104160742/https://blog.cloudflare.com/how-and-why-the-leap-second-affected-cloudflare-dns/) *(related)* |
| [`rm -rf` on a path built from a variable that can be empty](#rm-rf-unguarded-var) | scanner | [Valve (Steam for Linux)](https://github.com/valvesoftware/steam-for-linux/issues/3671) *(related)* |
| [Schema change that queues behind a long query and blocks everything](#migration-lock-queue) | scanner | [GoCardless](https://gocardless.com/blog/zero-downtime-postgres-migrations-the-hard-parts/) |
| [Retries with no backoff (retry storm)](#retry-without-backoff) | scanner | [Amazon Web Services](https://aws.amazon.com/message/5467D2/), [Amazon Web Services](https://aws.amazon.com/message/12721/), [Discord](https://status.discordapp.com/incidents/dj3l6lw926kl) *(related)* |
| [Certificate in the repo that has expired or is about to](#expired-certificate) | scanner | [Mozilla 2019-05-04](https://web.archive.org/web/20250303152906/https://hacks.mozilla.org/2019/07/add-ons-outage-post-mortem-result/) |
| [Log file that grows without bound](#unbounded-local-log) | scanner | [Tarsnap](https://mail.tarsnap.com/tarsnap-announce/msg00035.html) |
| [Config or content pushed everywhere at once](#global-push-no-staged-rollout) | review | [Cloudflare 2025-12-05](https://blog.cloudflare.com/5-december-2025-outage/), [CrowdStrike](https://www.crowdstrike.com/falcon-content-update-remediation-and-guidance-hub/), [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW) |
| [Missing or blank config field crashes or falls back to a dangerous default](#missing-config-field-crash) | review | [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW), [Amazon Web Services](https://aws.amazon.com/message/74876-2/) |
| [Automated cleanup deletes things still in use](#cleanup-job-deletes-live) | review | [Cloudflare 2026-02-20](https://blog.cloudflare.com/cloudflare-outage-february-20-2026/), [Travis CI](https://web.archive.org/web/20221220114914/https://blog.travis-ci.com/2016-09-30-the-day-we-deleted-our-vm-images/), [Amazon Web Services](https://aws.amazon.com/message/101925/) |
| [Timeouts or health checks so tight that healthy nodes evict themselves](#aggressive-timeouts-self-eviction) | review | [Amazon Web Services](https://aws.amazon.com/message/65649/), [Chef](https://www.chef.io/blog/2014/07/10/supermarket-intermittent-unresponsiveness-postmortem/) |
| [Connection pool exhausted by many small holders](#connection-pool-exhaustion) | review | [incident.io](https://incident.io/blog/database-performance), [GitHub](https://github.blog/2022-03-23-an-update-on-recent-service-disruptions/) |
| [Cache TTL change that multiplies load on the database](#cache-ttl-write-amplification) | review | [GitHub](https://github.blog/news-insights/company-news/addressing-githubs-recent-availability-issues-2/) |
| [One bad message crashes every worker](#poison-pill-message) | review | [incident.io](https://incident.io/blog/intermittent-downtime) |
| [Database upgrade leaves the query planner without statistics](#stale-planner-statistics) | review | [CircleCI 2025-04-04](https://discuss.circleci.com/t/post-incident-report-april-4-2025-delays-in-starting-workflows/53113) |
| [Memory leak that only appears when a dependency is unreachable](#leak-when-dependency-down) | review | [Amazon Web Services](https://aws.amazon.com/message/680342/), [Skyliner 2017-01-19](https://web.archive.org/web/20251230063242/https://blog.skyliner.io/post-mortem-outages-on-1-19-17-and-1-23-17-3f65cc6f693e) |
| [Batch job that marks work done only at the end](#non-atomic-batch-job) | review | [Google](https://gist.github.com/jomo/2bae3821acb433d0446d) |
| [Thundering herd when a service restarts](#thundering-herd-on-restart) | review | [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW), [Discord](https://status.discordapp.com/incidents/dj3l6lw926kl) |

## Batch jobs

### Batch job that marks work done only at the end
<a id="non-atomic-batch-job"></a>

**ID** `non-atomic-batch-job` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** If a batch job processes items first and records completion only when the whole batch finishes, every crash or overlap repeats the work.

**What to look for.** Cron jobs that send email, charge cards or call external APIs in a loop and update a done flag after the loop.

**Fix.** Mark each item as claimed before acting (or use an idempotency key), and prevent overlapping runs.

**Where it happened**

- [Google](https://gist.github.com/jomo/2bae3821acb433d0446d): A cron job sent mail to everyone marked as waiting and cleared the flag only at the end; people received the same email more than 20 times.

## CPU

### Catastrophic regex backtracking
<a id="regex-backtracking"></a>

**ID** `regex-backtracking` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** A regex with nested or overlapping unbounded quantifiers can take exponential time on some inputs. One bad input pins every CPU that runs the pattern.

**What to look for.** Nested quantifiers such as `(a+)+`, `(\w+\s?)*`, `(.*)*`, and several overlapping `.*` in one pattern such as `.*(?:.*=.*)`, in engines that backtrack (Python, JavaScript, Ruby, PHP, Java, .NET). Go and Rust regex engines run in linear time and are skipped.

**Fix.** Remove the nesting or overlap, use a linear-time engine (RE2, Rust regex) for untrusted input, and cap input length.

**Where it happened**

- [Cloudflare, 2019-07-02](https://web.archive.org/web/20211006055154/https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/): One WAF rule with a backtracking regex exhausted CPU worldwide; about 27 minutes of global downtime.
- [Stack Exchange, 2016-07-20](http://web.archive.org/web/20160720200842/https://stackstatus.net/post/147710624694/outage-postmortem-july-20-2016) *(related)*: Regex backtracking on one post made health checks fail and took the site down.

## Databases and data

### 32-bit IDs run out
<a id="int32-id-exhaustion"></a>

**ID** `int32-id-exhaustion` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** A primary or foreign key stored as a signed 32-bit integer stops accepting new rows at 2,147,483,647. Inserts fail all at once, usually years after the table was created, and the fix is a long migration on the busiest table.

**What to look for.** INT / INTEGER / SERIAL primary keys, foreign keys narrower than the key they reference, Prisma `Int @id @default(autoincrement())`, Django `AutoField`, Rails `id: :integer`.

**Fix.** Use BIGINT / BIGSERIAL (Prisma `BigInt`, Django `BigAutoField`) for keys, and make every foreign key the same width as the key it references.

**Where it happened**

- [GitHub, 2021-05](https://github.blog/news-insights/company-news/github-availability-report-may-2021/): A foreign key on the scoped-tokens table hit the INT32 maximum. Actions, Pages and scoped-token Git operations failed for 9h48m until a migration to INT64.
- [Heroku, 2023-06-08](https://status.heroku.com/incidents/2558): A foreign key used a smaller type than the primary key it referenced and overflowed, blocking new authorizations and deployments.
- [Basecamp, 2018-11](https://web.archive.org/web/20220529044310/https://m.signalvnoise.com/postmortem-on-the-read-only-outage-of-basecamp-on-november-9th-2018/): A database hit the integer limit and Basecamp 3 went read-only.
- [Strava, 2014-07-29](https://engineering.strava.com/the-upload-outage-of-july-29-2014/): A primary key hit the signed integer limit and uploads failed.

### Postgres transaction ID wraparound
<a id="xid-wraparound"></a>

**ID** `xid-wraparound` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** Postgres must freeze old transaction IDs (vacuum) before about 2 billion transactions pass, or it stops accepting writes to protect data. The cited outages hit that limit; turning autovacuum off is the most direct way to let it creep up silently.

**What to look for.** `autovacuum = off` in postgresql.conf or `-c autovacuum=off`; `autovacuum_enabled = false` on a table.

**Fix.** Leave autovacuum on. If a table needs different behaviour, tune its autovacuum thresholds instead, and alert on `age(datfrozenxid)`.

**Where it happened**

- [Sentry](https://blog.sentry.io/2015/07/23/transaction-id-wraparound-in-postgres) *(related)*: Transaction ID wraparound took Sentry down for most of a working day.
- [Mandrill](https://mailchimp.com/what-we-learned-from-the-recent-mandrill-outage/) *(related)*: Transaction ID wraparound caused a partial outage lasting a day and a half.
- [Joyent, 2015-07-27](https://web.archive.org/web/20220528044329/https://www.joyent.com/blog/manta-postmortem-7-27-2015) *(related)*: Wraparound maintenance took a lock that, combined with a query wanting a global lock, blocked Manta operations.

### Schema change that queues behind a long query and blocks everything
<a id="migration-lock-queue"></a>

**ID** `migration-lock-queue` · **Severity** medium · **Detector** Automatic (`outagehunt`)

**What goes wrong.** `ALTER TABLE` needs a strong lock. If a long-running query holds a weaker lock, the ALTER waits, and every new query on that table queues behind the ALTER. A migration that takes milliseconds can freeze the table.

**What to look for.** Postgres migration SQL that runs `ALTER TABLE` on an existing table without `SET lock_timeout`, or `CREATE INDEX` on an existing table without `CONCURRENTLY`.

**Fix.** Set `lock_timeout` (e.g. '2s') and retry, build indexes `CONCURRENTLY`, add constraints `NOT VALID` then `VALIDATE`. For deeper linting see squawk and strong_migrations.

**Where it happened**

- [GoCardless](https://gocardless.com/blog/zero-downtime-postgres-migrations-the-hard-parts/): A very fast migration plus one long-running read query blocked all queries on a critical table for 15 seconds.

### Database upgrade leaves the query planner without statistics
<a id="stale-planner-statistics"></a>

**ID** `stale-planner-statistics` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** After a major-version upgrade or restore, table statistics can be missing or stale, so the planner picks full scans and every query goes to disk.

**What to look for.** Upgrade and failover runbooks that do not run ANALYZE after the final step.

**Fix.** Run ANALYZE as the last step of every upgrade, and check query plans on the new primary before cutover.

**Where it happened**

- [CircleCI, 2025-04-04](https://discuss.circleci.com/t/post-incident-report-april-4-2025-delays-in-starting-workflows/53113): A second major-version upgrade in the same deployment made fresh statistics stale; after cutover every query hit disk and the team re-promoted the old database.

## Deploys and config

### Config or content pushed everywhere at once
<a id="global-push-no-staged-rollout"></a>

**ID** `global-push-no-staged-rollout` · **Severity** high · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Code goes through canaries, but configuration, rules and content files often go to every machine at once. A bad one fails everywhere at the same time.

**What to look for.** Deploy scripts, CI jobs or admin tools that push config, rules, feature files or content to all regions or hosts in one step, with no canary stage and no automatic rollback.

**Fix.** Stage config like code: canary, then a percentage, then everyone, with health checks between stages and a fast kill switch.

**Where it happened**

- [Cloudflare, 2025-12-05](https://blog.cloudflare.com/5-december-2025-outage/): A config change to disable an internal WAF testing tool went global without a gradual rollout and triggered a Lua exception that returned HTTP 500s.
- [CrowdStrike](https://www.crowdstrike.com/falcon-content-update-remediation-and-guidance-hub/): A content update with undetected errors passed a buggy validator, shipped, and crashed 8.5 million Windows machines; it was reverted within 78 minutes.
- [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW): A policy change replicated globally and crash-looped Service Control in every region; the failing code path had no feature flag.

### Missing or blank config field crashes or falls back to a dangerous default
<a id="missing-config-field-crash"></a>

**ID** `missing-config-field-crash` · **Severity** high · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Code that trusts config to be complete either crashes on a blank field or quietly uses a default that was never meant for production.

**What to look for.** Config and policy loaders that dereference fields without validation, unwrap/assert on parse results in the request path, or fall back to tiny defaults for capacity or safety limits.

**Fix.** Validate config semantically before it ships, fail the push (not the server), and make unsafe defaults impossible.

**Where it happened**

- [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW): Blank fields in a policy triggered a null pointer exception in Service Control; the path lacked error handling.
- [Amazon Web Services](https://aws.amazon.com/message/74876-2/): A config change removed the minimum-healthy-hosts setting for the Seoul EC2 DNS resolver fleet; it fell back to a very low default and in-VPC DNS failed for about 84 minutes.

## Destructive operations

### `rm -rf` on a path built from a variable that can be empty
<a id="rm-rf-unguarded-var"></a>

**ID** `rm-rf-unguarded-var` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** If the variable is empty or unset, `rm -rf "$DIR/"*` becomes `rm -rf /*`.

**What to look for.** `rm -rf "$VAR/..."` or `rm -rf $VAR/*` in shell scripts and Dockerfiles without a `${VAR:?}` guard.

**Fix.** Write `rm -rf "${VAR:?}/"*` so the shell aborts when VAR is empty, and check that `cd` succeeded before deleting relative paths.

**Where it happened**

- [Valve (Steam for Linux)](https://github.com/valvesoftware/steam-for-linux/issues/3671) *(related)*: Public bug report, not a postmortem: the Steam client for Linux deleted all of a user's local files and directories.

### Automated cleanup deletes things still in use
<a id="cleanup-job-deletes-live"></a>

**ID** `cleanup-job-deletes-live` · **Severity** high · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Garbage-collection and age-based cleanup jobs act on whatever their query returns. A wrong query or a stale view of state turns cleanup into mass deletion.

**What to look for.** Scheduled jobs that delete resources selected by age, tag or API query, with no dry run, no cap on how much one run may delete, and no check that the resource is unused.

**Fix.** Cap deletions per run, soft-delete first, require the selection to look sane (for example refuse if it matches more than N% of resources), and alert on unusual deletion volume.

**Where it happened**

- [Cloudflare, 2026-02-20](https://blog.cloudflare.com/cloudflare-outage-february-20-2026/): A cleanup task queried an API incorrectly, treated every BYOIP prefix as pending deletion, and removed them.
- [Travis CI](https://web.archive.org/web/20221220114914/https://blog.travis-ci.com/2016-09-30-the-day-we-deleted-our-vm-images/): An age-based image cleanup job deleted the stable base VM images.
- [Amazon Web Services](https://aws.amazon.com/message/101925/): Two DynamoDB DNS processes raced; a cleanup step deleted the plan that one had just applied, leaving dynamodb.us-east-1 with an empty DNS record and cascading into EC2, NLB and Lambda for about 15 hours.

## Load, retries and timeouts

### Retries with no backoff (retry storm)
<a id="retry-without-backoff"></a>

**ID** `retry-without-backoff` · **Severity** medium · **Detector** Automatic (`outagehunt`)

**What goes wrong.** When a dependency slows down, clients that retry immediately multiply its load exactly when it can least handle it, so it never recovers.

**What to look for.** Python tenacity `@retry` without `wait=`, urllib3 `Retry(...)` without a non-zero `backoff_factor`, JavaScript `axiosRetry(...)` without `retryDelay`.

**Fix.** Exponential backoff with jitter, a retry budget, and a cap on total attempts.

**Where it happened**

- [Amazon Web Services](https://aws.amazon.com/message/5467D2/): Metadata services slowed past timeout values; storage nodes took themselves down and kept retrying, so load on the metadata services could not fall.
- [Amazon Web Services](https://aws.amazon.com/message/12721/): A surge of connection activity overwhelmed devices between AWS's internal and main networks; the resulting latency caused more connection attempts and retries, which kept the congestion going.
- [Discord](https://status.discordapp.com/incidents/dj3l6lw926kl) *(related)*: A flapping service drew a thundering herd of reconnects each time it came back; frontend queues filled and services ran out of memory.

### Timeouts or health checks so tight that healthy nodes evict themselves
<a id="aggressive-timeouts-self-eviction"></a>

**ID** `aggressive-timeouts-self-eviction` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Under load, latency rises past a tight timeout; healthy nodes are marked dead or remove themselves, which pushes more load onto the rest.

**What to look for.** Health check and handshake timeouts close to normal latency, liveness probes that restart pods under load, and nodes that leave a cluster on a single slow response.

**Fix.** Set timeouts from measured high-percentile latency with headroom, keep liveness checks cheap and separate from readiness, and limit how many nodes can be evicted at once.

**Where it happened**

- [Amazon Web Services](https://aws.amazon.com/message/65649/): SimpleDB handshake latency rose above a too-aggressive timeout; healthy nodes failed handshakes and removed themselves until the timeout was raised by hand.
- [Chef](https://www.chef.io/blog/2014/07/10/supermarket-intermittent-unresponsiveness-postmortem/): The Supermarket site crashed two hours after launch; very low health check timeouts were a main cause.

### Cache TTL change that multiplies load on the database
<a id="cache-ttl-write-amplification"></a>

**ID** `cache-ttl-write-amplification` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Shortening a cache TTL increases cache refills and writes. Combined with traffic that has grown quietly, the backing store tips over at the next peak.

**What to look for.** TTL constants and cache config changes in a diff, especially on hot keys, without a load estimate.

**Fix.** Treat TTL changes as capacity changes: estimate the refill rate, roll out gradually, and watch the backing store.

**Where it happened**

- [GitHub](https://github.blog/news-insights/company-news/addressing-githubs-recent-availability-issues-2/): A user-settings cache TTL was cut from 12h to 2h while two client apps had quietly grown read traffic 10x; at Monday's peak the auth database cluster was overwhelmed and most GitHub services were affected.

### Thundering herd when a service restarts
<a id="thundering-herd-on-restart"></a>

**ID** `thundering-herd-on-restart` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** When a service comes back, every client and every restarted task reconnects or reloads at the same moment and knocks it, or its backing store, over again.

**What to look for.** Reconnect logic without jittered backoff, caches that all warm on startup, and tasks that all load from the same store when they restart.

**Fix.** Jittered reconnect backoff, staggered restarts, admission control while warming up, and load shedding.

**Where it happened**

- [Google Cloud](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW): When Service Control tasks restarted, a thundering herd overloaded Spanner and stretched recovery in large regions to up to 2h40m.
- [Discord](https://status.discordapp.com/incidents/dj3l6lw926kl): Clients reconnecting to a flapping service as a thundering herd filled frontend queues until services ran out of memory.

## Memory, disk and connections

### Log file that grows without bound
<a id="unbounded-local-log"></a>

**ID** `unbounded-local-log` · **Severity** low · **Detector** Automatic (`outagehunt`)

**What goes wrong.** A log written to local disk with no rotation eventually fills the filesystem, and every other write on that disk starts failing.

**What to look for.** Python `logging.FileHandler(...)` or `logging.basicConfig(filename=...)` with no rotating handler in the same file.

**Fix.** Use `RotatingFileHandler` / `TimedRotatingFileHandler`, logrotate, or log to stdout and let the platform rotate.

**Where it happened**

- [Tarsnap](https://mail.tarsnap.com/tarsnap-announce/msg00035.html): A batch job's local log grew without bound while its retries kept failing; the full filesystem made other writes fail and the service stopped.

### Connection pool exhausted by many small holders
<a id="connection-pool-exhaustion"></a>

**ID** `connection-pool-exhaustion` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Each request holds a database connection a little longer than needed (an extra transaction, a slow call inside it). No single query is slow, but the pool runs dry and everything waits.

**What to look for.** Transactions opened around code that does not need them, network calls made while a transaction is open, and pool sizes that do not match the database's connection limit.

**Fix.** Keep transactions short and free of network calls, measure pool wait time per endpoint, and size pools against the database limit across all instances.

**Where it happened**

- [incident.io](https://incident.io/blog/database-performance): Requests waited up to 20 seconds for a pooled connection; the cause was an unnecessary transaction wrapping every Slack modal submission.
- [GitHub](https://github.blog/2022-03-23-an-update-on-recent-service-disruptions/): Peak load repeatedly exhausted ProxySQL connections on a shared MySQL cluster, forcing four primary failovers in a week.

### Memory leak that only appears when a dependency is unreachable
<a id="leak-when-dependency-down"></a>

**ID** `leak-when-dependency-down` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** Error paths are rarely exercised. When a dependency goes away, a retry loop or buffer on the error path slowly consumes memory until the host fails.

**What to look for.** Retry loops and buffers on error paths that allocate per attempt, unbounded in-memory queues, and background agents with no graceful degradation.

**Fix.** Bound every buffer and queue, test with the dependency down for hours, and alert on memory growth per process.

**Where it happened**

- [Amazon Web Services](https://aws.amazon.com/message/680342/): A reporting agent on EBS storage servers leaked memory while it could not reach its collection server; with no graceful degradation, servers ran out of memory.
- [Skyliner, 2017-01-19](https://web.archive.org/web/20251230063242/https://blog.skyliner.io/post-mortem-outages-on-1-19-17-and-1-23-17-3f65cc6f693e): A memory leak in a third-party library made Skyliner unavailable twice.

## Queues and workers

### One bad message crashes every worker
<a id="poison-pill-message"></a>

**ID** `poison-pill-message` · **Severity** medium · **Detector** Review checklist (the skill reads the code)

**What goes wrong.** A message that makes the handler panic is retried forever and crashes each worker that picks it up.

**What to look for.** Queue consumers without per-message error isolation, without a retry limit, or without a dead-letter queue.

**Fix.** Catch and isolate per-message failures, cap retries, move failing messages to a dead-letter queue, and split work by type.

**Where it happened**

- [incident.io](https://incident.io/blog/intermittent-downtime): A bad event in the async worker queue triggered unhandled panics that repeatedly crashed the app.

## Time and dates

### "One year from now" computed by adding 1 to the year
<a id="calendar-year-arithmetic"></a>

**ID** `calendar-year-arithmetic` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** Adding 1 to the year of today's date fails on February 29: Python raises ValueError, other libraries produce an invalid date or silently roll to March 1.

**What to look for.** `date.replace(year=date.year + 1)`, `datetime(d.year + 1, d.month, d.day)`, `setFullYear(d.getFullYear() + 1)`, `new Date(d.getFullYear() + 1, d.getMonth(), d.getDate())`.

**Fix.** Use a calendar-aware helper (`dateutil.relativedelta(years=1)`, `date-fns addYears`) and decide explicitly what Feb 29 maps to.

**Where it happened**

- [Microsoft Azure, 2012-02-29](https://azure.microsoft.com/en-us/blog/summary-of-windows-azure-service-disruption-on-feb-29th-2012/): Code computed a one-year certificate expiry as current date plus one year. On Feb 29 2012 it produced Feb 29 2013, an invalid date; the certificates were rejected and Azure was down globally for most of a day.

### Measuring durations with the wall clock
<a id="wall-clock-durations"></a>

**ID** `wall-clock-durations` · **Severity** low · **Detector** Automatic (`outagehunt`)

**What goes wrong.** The wall clock can jump backwards (leap seconds, NTP corrections). A duration computed from it can be negative, which crashes code that assumes it is not.

**What to look for.** Python `time.time() - start` where `start = time.time()`.

**Fix.** Use a monotonic clock for elapsed time: `time.monotonic()` / `time.perf_counter()` in Python.

**Where it happened**

- [Cloudflare, 2016-12-31](https://web.archive.org/web/20211104160742/https://blog.cloudflare.com/how-and-why-the-leap-second-affected-cloudflare-dns/) *(related)*: During the leap second, Go's time.Now() was wrongly assumed to be monotonic; a negative duration reached rand.Int63n(), which panicked and broke some DNS lookups.

### Certificate in the repo that has expired or is about to
<a id="expired-certificate"></a>

**ID** `expired-certificate` · **Severity** high · **Detector** Automatic (`outagehunt`)

**What goes wrong.** Certificates fail closed: on the expiry date everything that depends on the chain stops working at once.

**What to look for.** PEM/CRT certificate files committed to the repo whose notAfter date is in the past or within 30 days.

**Fix.** Rotate it, automate renewal, and alert well before notAfter. If it is a deliberate test fixture, ignore it with `outagehunt: ignore`.

**Where it happened**

- [Mozilla, 2019-05-04](https://web.archive.org/web/20250303152906/https://hacks.mozilla.org/2019/07/add-ons-outage-post-mortem-result/): A certificate expired and disabled about 15,000 Firefox add-ons; the fix took roughly 15 to 21 hours for most users and some user data was lost.

---

Thanks to Dan Luu's [list of postmortems](https://github.com/danluu/post-mortems), where every incident here was found. Know a public postmortem with a code-level root cause? Open a pull request that adds it to `patterns.json` with a link.

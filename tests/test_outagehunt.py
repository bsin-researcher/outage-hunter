"""Tests for outagehunt.py. Run: python3 -m unittest discover -s tests -v"""
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_DIR = ROOT / "skills" / "outage-hunter" / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
import outagehunt as oh  # noqa: E402

PATTERNS = oh.load_patterns()


def run_on(files: dict, **kw):
    """Write files into a temp repo and scan it. Returns list of (pattern, relpath, line)."""
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        found = oh.scan(Path(d), PATTERNS, **kw)
    return [(f.pattern, f.file, f.line) for f in found]


def ids(files, **kw):
    return [x[0] for x in run_on(files, **kw)]


class Int32Ids(unittest.TestCase):
    def test_serial_primary_key(self):
        self.assertEqual(ids({"schema.sql": "CREATE TABLE users (\n  id SERIAL PRIMARY KEY,\n  name text\n);\n"}),
                         ["int32-id-exhaustion"])

    def test_bigserial_is_fine(self):
        self.assertEqual(ids({"schema.sql": "CREATE TABLE users (\n  id BIGSERIAL PRIMARY KEY,\n  name text\n);\n"}), [])

    def test_integer_foreign_key(self):
        sql = ("CREATE TABLE orgs (\n  id bigserial PRIMARY KEY\n);\n"
               "CREATE TABLE tokens (\n  id bigint PRIMARY KEY,\n  org_id integer REFERENCES orgs(id)\n);\n")
        self.assertEqual(run_on({"s.sql": sql}), [("int32-id-exhaustion", "s.sql", 6)])
        # same width as (or unknown) referenced key: not the GitHub/Heroku mechanism
        self.assertEqual(ids({"s.sql": "CREATE TABLE tokens (\n  id bigint PRIMARY KEY,\n  org_id integer REFERENCES orgs(id)\n);\n"}), [])

    def test_composite_key_and_comments(self):
        sql = "CREATE TABLE flags (\n  team_id integer NOT NULL,\n  key text NOT NULL,\n  PRIMARY KEY (team_id, key)\n);\n"
        self.assertEqual(ids({"s.sql": sql}), [])
        self.assertEqual(ids({"apps.py": "# Legacy tables used AutoField (INT4)\nfrom django.apps import AppConfig\n"}), [])

    def test_mysql_table_level_primary_key(self):
        sql = "CREATE TABLE `posts` (\n  `id` int(11) NOT NULL AUTO_INCREMENT,\n  `body` text,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\n"
        self.assertEqual(run_on({"s.sql": sql}), [("int32-id-exhaustion", "s.sql", 2)])

    def test_mysql_bigint_is_fine(self):
        sql = "CREATE TABLE `posts` (\n  `id` bigint NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\n"
        self.assertEqual(ids({"s.sql": sql}), [])

    def test_single_row_table_is_fine(self):
        self.assertEqual(ids({"s.sql": "CREATE TABLE settings (\n  id integer PRIMARY KEY NOT NULL CHECK (id = 1)\n);\n"}), [])

    def test_non_key_int_column_is_fine(self):
        sql = "CREATE TABLE t (\n  id bigint PRIMARY KEY,\n  view_count integer NOT NULL\n);\n"
        self.assertEqual(ids({"s.sql": sql}), [])

    def test_prisma(self):
        self.assertEqual(ids({"schema.prisma": "model User {\n  id    Int    @id @default(autoincrement())\n}\n"}),
                         ["int32-id-exhaustion"])
        self.assertEqual(ids({"schema.prisma": "model User {\n  id    BigInt @id @default(autoincrement())\n}\n"}), [])

    def test_django(self):
        self.assertEqual(ids({"settings.py": "DEFAULT_AUTO_FIELD = 'django.db.models.AutoField'\n"}), ["int32-id-exhaustion"])
        self.assertEqual(ids({"settings.py": "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n"}), [])
        self.assertEqual(ids({"models.py": "from django.db import models\nclass A(models.Model):\n    id = models.AutoField(primary_key=True)\n"}),
                         ["int32-id-exhaustion"])

    def test_django_migrations_are_history(self):
        self.assertEqual(ids({"app/migrations/0001_initial.py": "from django.db import models\nx = models.AutoField(primary_key=True)\n"}), [])

    def test_rails_schema_wins_over_old_migrations(self):
        files = {"db/migrate/1_x.rb": "create_table :events, id: :integer do |t|\nend\n",
                 "db/schema.rb": 'create_table "events", force: :cascade do |t|\nend\n'}
        self.assertEqual(ids(files), [])
        files["db/schema.rb"] = 'create_table "events", id: :serial, force: :cascade do |t|\nend\n'
        self.assertEqual(ids(files), ["int32-id-exhaustion"])

    def test_rails(self):
        self.assertEqual(ids({"db/migrate/1_x.rb": "create_table :events, id: :integer do |t|\nend\n"}), ["int32-id-exhaustion"])
        self.assertEqual(ids({"db/migrate/1_x.rb": "create_table :events do |t|\n  t.references :user\nend\n"}), [])

    def test_commented_out_sql_is_ignored(self):
        self.assertEqual(ids({"s.sql": "-- CREATE TABLE users (id SERIAL PRIMARY KEY);\n"}), [])


class Xid(unittest.TestCase):
    def test_conf(self):
        self.assertEqual(ids({"postgresql.conf": "autovacuum = off\n"}), ["xid-wraparound"])
        self.assertEqual(ids({"postgresql.conf": "autovacuum = on\n#autovacuum = off\n"}), [])

    def test_flag(self):
        self.assertEqual(ids({"docker-compose.yml": "services:\n  db:\n    command: postgres -c autovacuum=off\n"}),
                         ["xid-wraparound"])

    def test_table(self):
        self.assertEqual(ids({"m.sql": "ALTER TABLE events SET (autovacuum_enabled = false);\n"}),
                         ["xid-wraparound"])


class Regex(unittest.TestCase):
    def test_reason(self):
        bad = [r"(a+)+$", r"^(\w+\s?)*$", r"(.*)*x", r".*(?:.*=.*)", r"^([a-z0-9]+)*@", r"(x+x+)+y", r"(?:\d+)*\."]
        good = [r"^\w+$", r"[a+]+", r"\(a+\)+", r"^(abc)+$", r"(a|b)*c", r"^\d{1,3}(\.\d{1,3}){3}$", r".*foo.*", r"(\w+)?x"]
        for rx in bad:
            self.assertIsNotNone(oh.backtracking_problem(rx), rx)
        for rx in good:
            self.assertIsNone(oh.backtracking_problem(rx), rx)

    def test_real_world_corpus(self):
        """Synthetic patterns with the same structure as cases met while tuning the detector."""
        bad = [r"^(\w+\s?)+x",            # synthetic
               r"^(\d+-?)+x"]              # synthetic
        safe = [r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", r".+@.+\..+",
                r"<[^>\"']*(?:(?:\"[^\"]*\"|'[^']*')[^>\"']*)*>", r"\[(?:[^\[\]\"`]|\"(?:\\.|[^\"\\])*\"|`[^`]*`)*\]",
                r"(?:[^\s\"]+|\"[^\"]*\")+", r"^(?:\s+|--[^\n]*\n?|/\*.*?\*/)+",
                r"\s*\[\s*p\s*(\d+(?:\s*(?:[,\u2013-]|or)\s*p?\s*\d+)*)\s*\]",
                r"- \*\*Note:\*\*.*(?:\n(?!- \*\*|## ).*)*", r"^(?:[ \t]*\r?\n)+", r"(?>a+)+$", r"(a++)+$",
                r"[a-z0-9_]+([.-]+[a-z0-9_]+)*x"]
        for rx in bad:
            self.assertIsNotNone(oh.backtracking_problem(rx), rx)
        for rx in safe:
            self.assertIsNone(oh.backtracking_problem(rx), rx)

    def test_trailing_wildcards_cannot_fail(self):
        self.assertIsNone(oh.backtracking_problem(r"\A---[^\n]*\n(.*?)\n---[^\n]*\n?(.*)\Z"))
        self.assertIsNotNone(oh.backtracking_problem(r".*.*=x"))

    def test_verbose_python_regex_skipped(self):
        src = 'import re\nR = re.compile(r"""\n  (a+)+   # comment\n""", re.X)\n'
        self.assertEqual(ids({"a.py": src}), [])

    def test_re2_wrapper_is_skipped(self):
        self.assertEqual(ids({"a.ts": "const r = createTrackedRE2(/(a+)+$/);\n"}), [])

    def test_python(self):
        self.assertEqual(ids({"a.py": 'import re\nEMAIL = re.compile(r"^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@)")\n'}),
                         ["regex-backtracking"])
        self.assertEqual(ids({"a.py": 'import re\nre.match(r"^\\w+$", s)\n'}), [])

    def test_javascript_literal_and_constructor(self):
        self.assertEqual(ids({"a.js": "const ok = /^(\\w+\\s?)*$/.test(input);\n"}), ["regex-backtracking"])
        self.assertEqual(ids({"a.ts": 'const r = new RegExp("(a+)+$");\n'}), ["regex-backtracking"])
        self.assertEqual(ids({"a.js": "const ok = /^[a-z]+$/.test(s); const half = a / b / c;\n"}), [])

    def test_go_and_rust_are_linear_time(self):
        self.assertEqual(ids({"a.go": 'var r = regexp.MustCompile(`(a+)+$`)\n'}), [])
        self.assertEqual(ids({"a.rs": 'let r = Regex::new(r"(a+)+$");\n'}), [])


class Calendar(unittest.TestCase):
    def test_python(self):
        self.assertEqual(ids({"a.py": "exp = now.replace(year=now.year + 1)\n"}), ["calendar-year-arithmetic"])
        self.assertEqual(ids({"a.py": "exp = datetime(now.year + 1, now.month, now.day)\n"}), ["calendar-year-arithmetic"])
        self.assertEqual(ids({"a.py": "exp = now + relativedelta(years=1)\n"}), [])

    def test_python_mechanism_is_real(self):
        import datetime
        with self.assertRaises(ValueError):
            datetime.date(2024, 2, 29).replace(year=2025)

    def test_js(self):
        self.assertEqual(ids({"a.js": "d.setFullYear(d.getFullYear() + 1);\n"}), ["calendar-year-arithmetic"])
        self.assertEqual(ids({"a.ts": "const e = new Date(n.getFullYear() + 1, n.getMonth(), n.getDate());\n"}),
                         ["calendar-year-arithmetic"])


class WallClock(unittest.TestCase):
    def test_hit_and_miss(self):
        src = "import time\nstart = time.time()\nwork()\nelapsed = time.time() - start\n"
        self.assertEqual(run_on({"a.py": src}), [("wall-clock-durations", "a.py", 4)])
        self.assertEqual(ids({"a.py": "import time\nstart = time.monotonic()\nelapsed = time.monotonic() - start\n"}), [])
        self.assertEqual(ids({"a.py": "import time\nts = time.time() - 3600\n"}), [])
        self.assertEqual(ids({"a.py": "import time\nstart = time.time()\nwork()\nelapsed = time.time() - start\n"},
                             min_severity="medium"), [])


class RmRf(unittest.TestCase):
    def test_valve_shape(self):
        self.assertEqual(ids({"steam.sh": '#!/bin/bash\nrm -rf "$STEAMROOT/"*\n'}), ["rm-rf-unguarded-var"])

    def test_guarded(self):
        self.assertEqual(ids({"steam.sh": '#!/bin/bash\nrm -rf "${STEAMROOT:?}/"*\n'}), [])

    def test_var_not_at_start_is_fine(self):
        self.assertEqual(ids({"a.sh": "rm -rf /tmp/build-$ID/\nrm -rf ./out/$NAME/\n"}), [])

    def test_unquoted_and_dockerfile(self):
        self.assertEqual(ids({"clean.sh": "rm -rf $BUILD_DIR/*\n"}), ["rm-rf-unguarded-var"])
        self.assertEqual(ids({"Dockerfile": "FROM alpine\nRUN rm -rf $APP_HOME/*\n"}), ["rm-rf-unguarded-var"])
        self.assertEqual(ids({"Dockerfile": "FROM alpine\nRUN rm -rf $APP_HOME/cache\n"}), [])

    def test_shebang_detects_extensionless_script(self):
        self.assertEqual(ids({"bin/clean": '#!/usr/bin/env bash\nrm -fr "$TARGET/"\n'}), ["rm-rf-unguarded-var"])

    def test_home_and_chained_commands(self):
        self.assertEqual(ids({"a.sh": 'rm -rf "$HOME/"*\n'}), [])
        self.assertEqual(ids({"a.sh": 'rm -rf "${TMP}" || mv "$STAGING/" "$TMP"\n'}), [])

    def test_comment_and_non_shell(self):
        self.assertEqual(ids({"a.sh": '# rm -rf "$X/"*\n'}), [])
        self.assertEqual(ids({"README.md": 'rm -rf "$X/"*\n'}), [])


class Migration(unittest.TestCase):
    def test_templated_and_validate(self):
        sql = 'alter table only {{ index .Options "Namespace" }}.identities add column email text;\n'
        found = run_on({"migrations/1.up.sql": sql})
        self.assertEqual([f[0] for f in found], ["migration-lock-queue"])
        self.assertEqual(ids({"migrations/2.sql": "ALTER TABLE t VALIDATE CONSTRAINT c;\n"}), [])

    def test_aggregated_to_newest_file(self):
        files = {f"migrations/{n:04d}.sql": "ALTER TABLE users ADD COLUMN c%d text;\n" % n for n in range(1, 6)}
        with tempfile.TemporaryDirectory() as d:
            for rel, c in files.items():
                (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
                (Path(d) / rel).write_text(c)
            found = oh.scan(Path(d), PATTERNS)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file, "migrations/0005.sql")
        self.assertIn("4 earlier migration file(s)", found[0].detail)

    def test_alter_existing(self):
        self.assertEqual(run_on({"migrations/0042_add.sql": "ALTER TABLE users ADD COLUMN plan text;\n"}),
                         [("migration-lock-queue", "migrations/0042_add.sql", 1)])

    def test_lock_timeout_set(self):
        self.assertEqual(ids({"migrations/0042_add.sql": "SET lock_timeout = '2s';\nALTER TABLE users ADD COLUMN plan text;\n"}), [])

    def test_new_table_is_fine(self):
        sql = "CREATE TABLE plans (id bigint PRIMARY KEY);\nALTER TABLE plans ADD COLUMN name text;\nCREATE INDEX plans_name ON plans (name);\n"
        self.assertEqual(ids({"migrations/0043.sql": sql}), [])

    def test_index(self):
        self.assertEqual(ids({"migrations/0044.sql": "CREATE INDEX idx_users_email ON users (email);\n"}), ["migration-lock-queue"])
        self.assertEqual(ids({"migrations/0044.sql": "CREATE INDEX CONCURRENTLY idx_users_email ON users (email);\n"}), [])

    def test_not_a_migration_path(self):
        self.assertEqual(ids({"queries/report.sql": "ALTER TABLE users ADD COLUMN plan text;\n"}), [])


class Retry(unittest.TestCase):
    def test_tenacity(self):
        src = "from tenacity import retry, stop_after_attempt\n@retry(stop=stop_after_attempt(5))\ndef f(): pass\n"
        self.assertEqual(ids({"a.py": src}), ["retry-without-backoff"])
        src2 = "from tenacity import retry, wait_exponential\n@retry(wait=wait_exponential())\ndef f(): pass\n"
        self.assertEqual(ids({"a.py": src2}), [])

    def test_multiline_decorator_with_nested_args(self):
        src = ("from tenacity import retry, wait_exponential, retry_if_exception_type, stop_after_attempt\n"
               "@retry(\n    retry=retry_if_exception_type((IOError, ValueError)),\n"
               "    wait=wait_exponential(multiplier=1, max=10),\n    stop=stop_after_attempt(5),\n)\ndef f(): pass\n")
        self.assertEqual(ids({"a.py": src}), [])
        self.assertEqual(ids({"a.py": "from tenacity import retry\n# the @retry above backs off\n\"\"\"a @retry decorator\"\"\"\n"}), [])

    def test_backoff_from_constant(self):
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(\n    total=T,\n    backoff_factor=B,\n)\n"}), [])

    def test_lookalike_decorator_and_zero_retries(self):
        self.assertEqual(ids({"a.py": "import tenacity\n@retry_with_deadline(stop=1)\ndef f(): pass\n"}), [])
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(0, read=False)\n"}), [])

    def test_urllib3(self):
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(total=5)\n"}), ["retry-without-backoff"])
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(total=5, backoff_factor=0.5)\n"}), [])

    def test_axios(self):
        self.assertEqual(ids({"a.js": "import axiosRetry from 'axios-retry';\naxiosRetry(axios, { retries: 3 });\n"}),
                         ["retry-without-backoff"])
        self.assertEqual(ids({"a.js": "import axiosRetry from 'axios-retry';\naxiosRetry(axios, { retries: 3, retryDelay: axiosRetry.exponentialDelay });\n"}), [])


class Cert(unittest.TestCase):
    FIXTURE = ROOT / "tests" / "fixtures" / "example-cert.pem"

    def test_expiry_windows(self):
        text = self.FIXTURE.read_text()
        not_after, _ = oh._cert_not_after(text)
        self.assertIsNotNone(not_after)
        lines = text.split("\n")
        det = lambda now: list(oh.detect_cert(self.FIXTURE, text, lines, now=now))
        self.assertEqual(det(not_after - 90 * 86400), [])
        self.assertIn("expires on", det(not_after - 5 * 86400)[0][1])
        self.assertIn("expired on", det(not_after + 86400)[0][1])

    def test_bundle_only_when_all_expired(self):
        one = self.FIXTURE.read_text()
        bundle = one + one
        not_after, _ = oh._cert_not_after(one)
        lines = bundle.split("\n")
        self.assertEqual(list(oh.detect_cert(self.FIXTURE, bundle, lines, now=not_after - 86400)), [])
        self.assertIn("Every certificate", list(oh.detect_cert(self.FIXTURE, bundle, lines, now=not_after + 86400))[0][1])

    def test_fixture_dirs_skipped_by_default(self):
        self.assertTrue(oh.TEST_PATH_HINT.search("tests/fixtures/example-cert.pem"))


class Log(unittest.TestCase):
    def test_filehandler(self):
        self.assertEqual(ids({"a.py": "import logging\nh = logging.FileHandler('app.log')\n"}), ["unbounded-local-log"])
        self.assertEqual(ids({"a.py": "import logging\nfrom logging.handlers import RotatingFileHandler\nh = RotatingFileHandler('a.log')\n"}), [])


class ReviewFindings(unittest.TestCase):
    """Regression tests for the issues found by the independent pre-launch review."""

    def test_autovacuum_flag_in_docs_is_ignored(self):
        self.assertEqual(ids({"README.md": "Run `postgres -c autovacuum=off` to see the problem.\n",
                              "notes.json": '{"cmd": "-c autovacuum=off"}\n'}), [])
        self.assertEqual(ids({"docker-compose.yml": "command: postgres -c autovacuum=off\n"}), ["xid-wraparound"])

    def test_nested_trailing_repeat_cannot_fail(self):
        self.assertIsNone(oh.backtracking_problem(r"^((\w+\s?)+)"))

    def test_textbook_redos_patterns(self):
        for rx in [r"^(a|a)*b$", r"^(a|aa)+$", r"^(.*?,){11}P", r"^(([a-z])+.)+[A-Z]([a-z])+$",
                   r"\n\s*\.label\(\n\s*(['\"`])((?:\\.|(?!\1)[\s\S])*?)\1"]:
            self.assertIsNotNone(oh.backtracking_problem(rx), rx)
        for rx in [r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$", r"^(\d+\.){3}\d+$",
                   r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$",
                   r'((.*?)=\'((?:\\\'|[^\'])*)\')', r"('(?:\\.|[^'\\]|\\$)*(?:'|$))"]:  # timed in Node: no blow-up
            self.assertIsNone(oh.backtracking_problem(rx), rx)

    def test_minified_and_vendored_skipped(self):
        self.assertEqual(ids({"static/charts/raphael.min.js": "x = /^(\\w+\\s?)*$/.test(s);\n",
                              "vendor/lib.js": "x = /^(\\w+\\s?)*$/.test(s);\n"}), [])

    def test_sqlite_integer_primary_key_is_64_bit(self):
        self.assertEqual(ids({"db/sqlite/schema.sql": "CREATE TABLE t (\n  id INTEGER PRIMARY KEY AUTOINCREMENT\n);\n"}), [])

    def test_unsigned_limit_and_narrow_types(self):
        found = oh.scan_detail = None
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "s.sql").write_text("CREATE TABLE a (\n  id int unsigned NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (id)\n) ENGINE=InnoDB;\n"
                                          "CREATE TABLE b (\n  id SMALLSERIAL PRIMARY KEY\n);\n"
                                          "CREATE TABLE c (\n  id INT IDENTITY(1,1) PRIMARY KEY\n);\n")
            found = oh.scan(Path(d), PATTERNS)
        details = sorted(f.detail for f in found)
        self.assertEqual(len(found), 3)
        self.assertTrue(any("4,294,967,295" in x for x in details))
        self.assertTrue(any("32,767" in x for x in details))
        self.assertTrue(any("`c.id`" in x for x in details))

    def test_rails_schema_integer_foreign_key(self):
        schema = ('create_table "users", force: :cascade do |t|\nend\n'
                  'create_table "tokens", force: :cascade do |t|\n  t.integer "user_id"\nend\n')
        self.assertEqual(ids({"db/schema.rb": schema}), ["int32-id-exhaustion"])
        same_width = ('create_table "accounts", id: :serial, force: :cascade do |t|\nend\n'
                      'create_table "inboxes", force: :cascade do |t|\n  t.integer "account_id"\nend\n')
        self.assertEqual(run_on({"db/schema.rb": same_width}), [("int32-id-exhaustion", "db/schema.rb", 1)])

    def test_bundled_library_with_license_banner_skipped(self):
        lib = "/*! morris.js v0.5.0 | Copyright 2013 Olly Smith | MIT License */\n" + "x = 1;\n" * 1600 + "d.setFullYear(d.getFullYear() + 1);\n"
        self.assertEqual(ids({"static/charts/morris.js": lib}), [])

    def test_django_bare_autofield_and_apps_setting(self):
        self.assertEqual(ids({"m.py": "from django.db.models import AutoField, Model\nclass A(Model):\n    id = AutoField(primary_key=True)\n"}),
                         ["int32-id-exhaustion"])
        self.assertEqual(ids({"apps.py": "class C(AppConfig):\n    default_auto_field = 'django.db.models.AutoField'\n"}),
                         ["int32-id-exhaustion"])

    def test_migration_check_ignores_directories_above_the_repo(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "changes" / "myapp"
            (repo / "sql").mkdir(parents=True)
            (repo / "sql" / "report_queries.sql").write_text("ALTER TABLE users ADD COLUMN x text;\n")
            self.assertEqual(oh.scan(repo, PATTERNS), [])

    def test_rm_rf_strings_guards_and_positional(self):
        self.assertEqual(ids({"a.sh": 'echo "rm -rf $NOT/*"\n'}), [])
        self.assertEqual(ids({"a.sh": '[ -n "$G" ] && rm -rf "$G/"*\n'}), [])
        self.assertEqual(ids({"a.sh": 'rm -rf "$1/"*\n'}), ["rm-rf-unguarded-var"])
        self.assertEqual(ids({"a.sh": 'rm -rf "${ARR[0]}/"*\n'}), ["rm-rf-unguarded-var"])

    def test_explicit_single_file_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "test_x.py"
            f.write_text("import re\nre.compile(r'(a+)+$')\n")
            self.assertEqual([x.pattern for x in oh.scan(f, PATTERNS)], ["regex-backtracking"])

    def test_more_retry_forms(self):
        self.assertEqual(ids({"a.py": "from tenacity import Retrying, stop_after_attempt\nfor a in Retrying(stop=stop_after_attempt(3)):\n    pass\n"}),
                         ["retry-without-backoff"])
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(5)\n"}), ["retry-without-backoff"])

    def test_logging_imported_with_others(self):
        self.assertEqual(ids({"a.py": "import time, logging\nh = logging.FileHandler('a.log')\n"}, min_severity="low"),
                         ["unbounded-local-log"])

    def test_migrations_grouped_per_folder(self):
        files = {f"svc_a/migrations/{n}_x.sql": "ALTER TABLE a ADD COLUMN c text;\n" for n in (9, 10)}
        files.update({"svc_b/migrations/1_x.sql": "ALTER TABLE b ADD COLUMN c text;\n"})
        found = run_on(files)
        self.assertEqual(sorted(f[1] for f in found), ["svc_a/migrations/10_x.sql", "svc_b/migrations/1_x.sql"])

    def test_prisma_style_migration_folders_group_together(self):
        files = {f"prisma/migrations/2023010{n}_add_migration_x/migration.sql": "ALTER TABLE a ADD COLUMN c%d text;\n" % n for n in range(1, 5)}
        found = run_on(files)
        self.assertEqual([f[1] for f in found], ["prisma/migrations/20230104_add_migration_x/migration.sql"])

    def test_group_that_can_match_empty_cannot_fail(self):
        self.assertIsNone(oh.backtracking_problem(r"((?:\{\{.*?\}\}|[^\s(;])+)([^;]*)"))
        self.assertIsNotNone(oh.backtracking_problem(r"(a+)+$"))

    def test_this_repository_scans_clean(self):
        """The tool must not flag its own code (README, ATLAS, patterns.json, scanner source)."""
        self.assertEqual(oh.scan(ROOT, PATTERNS, min_severity="medium"), [])

    def test_related_incidents_are_labelled(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "c.sh").write_text('rm -rf "$X/"*\n')
            buf = io.StringIO()
            with redirect_stdout(buf):
                oh.main([d, "--no-color"])
        self.assertIn("Related outage: Valve", buf.getvalue())
        self.assertNotIn("Same root cause as: Valve", buf.getvalue())


class SecondReview(unittest.TestCase):
    """Regression tests for the issues found by the second independent review."""

    def test_end_of_string_anchors(self):
        for rx in [r"^(\w+\s?)*\Z", r"\A(\w+\s?)*\z"]:
            self.assertIsNotNone(oh.backtracking_problem(rx), rx)

    def test_bounded_variable_repeat_inside_repeat(self):
        self.assertIsNotNone(oh.backtracking_problem(r"(\d{2,4})+$"))
        self.assertIsNotNone(oh.backtracking_problem(r"^([a-zA-Z0-9_\.\-])+\@(([a-zA-Z0-9\-])+\.)+([a-zA-Z0-9]{2,4})+$"))
        self.assertIsNone(oh.backtracking_problem(r"^\d{1,3}(\.\d{1,3}){3}$"))

    def test_ruby_and_js_literal_forms(self):
        self.assertEqual(ids({"a.rb": "validates :name, format: { with: /^(\\w+\\s?)*$/ }\n"}), ["regex-backtracking"])
        self.assertEqual(ids({"a.rb": "R = %r{^(\\w+\\s?)*$}\n"}), ["regex-backtracking"])
        self.assertEqual(ids({"a.rb": "R = Regexp.new('^(\\w+\\s?)*$')\n"}), ["regex-backtracking"])
        self.assertEqual(ids({"a.js": "const ok = s => /^(\\w+\\s?)*$/.test(s);\n"}), ["regex-backtracking"])

    def test_non_utf8_stdout_does_not_crash(self):
        import subprocess
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        r = subprocess.run([sys.executable, str(SCRIPT_DIR / "outagehunt.py"), str(ROOT / "demo" / "acme-api"), "--no-color"],
                           capture_output=True, env=env)
        self.assertEqual(r.returncode, 1, r.stderr)

    def test_clickhouse_and_down_migrations_skipped(self):
        self.assertEqual(ids({"clickhouse/001.sql": "ALTER TABLE t ADD PROJECTION p (SELECT *);\n",
                              "migrations/5_x.down.sql": "ALTER TABLE users DROP COLUMN x;\n"}), [])

    def test_pg_dump_and_sql_server_keys(self):
        dump = ("CREATE TABLE public.accounts (\n    id bigint NOT NULL\n);\n"
                "CREATE TABLE public.events (\n    id integer NOT NULL,\n    account_id integer NOT NULL\n);\n"
                "ALTER TABLE ONLY public.accounts ADD CONSTRAINT accounts_pkey PRIMARY KEY (id);\n"
                "ALTER TABLE ONLY public.events ADD CONSTRAINT events_pkey PRIMARY KEY (id);\n"
                "ALTER TABLE ONLY public.events ADD CONSTRAINT fk FOREIGN KEY (account_id) REFERENCES public.accounts(id);\n")
        found = run_on({"db/structure.sql": dump})
        self.assertEqual(sorted(f[2] for f in found), [5, 6])
        mssql = "CREATE TABLE [dbo].[Orders] (\n  [Id] [int] IDENTITY(1,1) NOT NULL,\n  CONSTRAINT [PK_Orders] PRIMARY KEY CLUSTERED ([Id] ASC)\n);\n"
        self.assertEqual(ids({"s.sql": mssql}), ["int32-id-exhaustion"])

    def test_rm_rf_or_guard_and_empty_default(self):
        self.assertEqual(ids({"a.sh": '[ -z "$G" ] || rm -rf "$G/"*\n'}), [])
        self.assertEqual(ids({"a.sh": 'rm -rf "${S:-}/"*\n'}), ["rm-rf-unguarded-var"])
        self.assertEqual(ids({"a.sh": 'rm -rf "${S:-/tmp/build}/"*\n'}), [])

    def test_calendar_with_fixed_day(self):
        self.assertEqual(ids({"a.py": "d = today.replace(year=today.year + 1, day=1)\n"}), [])
        self.assertEqual(ids({"a.py": "d = today.replace(year=today.year + 1, month=1, day=1)\n"}), [])

    def test_requests_retry_and_exec_array_autovacuum(self):
        self.assertEqual(ids({"a.py": "from requests.adapters import HTTPAdapter, Retry\nr = Retry(total=5)\n"}), ["retry-without-backoff"])
        self.assertEqual(ids({"Dockerfile": 'FROM postgres\nCMD ["postgres","-c","autovacuum=off"]\n'}), ["xid-wraparound"])

    def test_unterminated_php_string_is_fast(self):
        t = time.time()
        ids({"a.php": "<?php preg_match('" + "x" * 100000 + "\n"})
        self.assertLess(time.time() - t, 5)

    def test_primary_vs_foreign_key_citations(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "s.sql").write_text("CREATE TABLE a (\n  id bigserial PRIMARY KEY\n);\nCREATE TABLE b (\n  id SERIAL PRIMARY KEY,\n  a_id integer REFERENCES a(id)\n);\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                oh.main([d, "--json"])
        by_line = {f["line"]: f for f in json.loads(buf.getvalue())["findings"]}
        rel = lambda f, org: next(i["relation"] for i in f["incidents"] if i["org"] == org)
        self.assertEqual(rel(by_line[5], "GitHub"), "related")   # primary key
        self.assertEqual(rel(by_line[6], "GitHub"), "same")      # foreign key narrower than its target

    def test_fingerprinted_assets_skipped(self):
        self.assertEqual(ids({"public/assets/app-3f9a1c2b7d.js": "x=/^(\\w+\\s?)*$/.test(s)\n"}), [])


class FinalReview(unittest.TestCase):
    """Regression tests for the issues found by the final independent review."""

    def test_blank_lines_are_fast(self):
        t = time.time()
        ids({"a.py": "\n" * 100000, "b.prisma": "\n" * 100000, "postgresql.conf": "\n" * 100000})
        self.assertLess(time.time() - t, 5)

    def test_one_huge_line_is_skipped_quickly(self):
        t = time.time()
        found = ids({"a.py": 're.compile("' * 70000, "m/migrations/1.sql": "ALTER TABLE {{" * 60000})
        self.assertEqual(found, [])
        self.assertLess(time.time() - t, 5)

    def test_branch_spelled_by_other_branches(self):
        self.assertIsNotNone(oh.backtracking_problem(r"^(?:a|b|ab)*c$"))
        self.assertIsNone(oh.backtracking_problem(r"^(?:a|b|cd)*e$"))

    def test_small_autofield(self):
        self.assertEqual(ids({"m.py": "from django.db import models\nclass A(models.Model):\n    id = models.SmallAutoField(primary_key=True)\n"}),
                         ["int32-id-exhaustion"])

    def test_fixed_holiday_date_is_fine(self):
        self.assertEqual(ids({"h.py": "d = datetime(end_date.year + 1, self.month, self.day)\n"}), [])
        self.assertEqual(ids({"h.py": "d = datetime(today.year + 1, today.month, today.day)\n"}), ["calendar-year-arithmetic"])

    def test_guard_earlier_in_script(self):
        src = '#!/bin/bash\nif [ -z "$DIR" ]; then\n  exit 1\nfi\nrm -rf "$DIR/"*\n'
        self.assertEqual(ids({"a.sh": src}), [])


DJ_SETTINGS = "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql'}}\n"
DJ_HEAD = "from django.db import migrations, models\n\nclass Migration(migrations.Migration):\n    operations = [\n"


class PythonMigrations(unittest.TestCase):
    def test_django_alter_existing_model(self):
        mig = DJ_HEAD + "        migrations.AddField(\n            model_name='order',\n            name='note',\n            field=models.TextField(default=''),\n        ),\n    ]\n"
        found = run_on({"settings.py": DJ_SETTINGS, "shop/migrations/0042_order_note.py": mig})
        self.assertEqual(found, [("migration-lock-queue", "shop/migrations/0042_order_note.py", 5)])

    def test_django_new_model_and_concurrent_index_are_fine(self):
        mig = (DJ_HEAD + "        migrations.CreateModel(name='Coupon', fields=[]),\n"
               "        migrations.AddField(model_name='coupon', name='code', field=models.TextField()),\n"
               "        AddIndexConcurrently(model_name='order', index=models.Index(fields=['note'], name='n')),\n    ]\n")
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "shop/migrations/0043_coupon.py": mig}), [])

    def test_django_add_index(self):
        mig = DJ_HEAD + "        migrations.AddIndex(model_name='order', index=models.Index(fields=['note'], name='n')),\n    ]\n"
        found = oh_scan_details({"settings.py": DJ_SETTINGS, "shop/migrations/0044_idx.py": mig})
        self.assertIn("AddIndexConcurrently", found[0])

    def test_django_skipped_without_postgres_or_with_lock_timeout(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        self.assertEqual(ids({"shop/migrations/0042_x.py": mig}), [])  # no sign of Postgres
        conf = DJ_SETTINGS.replace("}}", ", 'OPTIONS': {'options': '-c lock_timeout=5000'}}}")
        self.assertEqual(ids({"settings.py": conf, "shop/migrations/0042_x.py": mig}), [])

    def test_lock_timeout_lookalikes_do_not_suppress(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        for extra in ({"settings.py": DJ_SETTINGS + "DEADLOCK = {'deadlock_timeout': 1}\n"},
                      {"settings.py": DJ_SETTINGS, "postgresql.conf": "#lock_timeout = 0\n"},
                      {"settings.py": DJ_SETTINGS, "app/prune.py": "cursor.execute(\"SET lock_timeout = '5s'\")\n"}):
            self.assertEqual(ids({**extra, "shop/migrations/0042_x.py": mig}), ["migration-lock-queue"], extra)

    def test_django_one_finding_per_project(self):
        files = {"settings.py": DJ_SETTINGS}
        for app in ("shop", "users", "billing"):
            for n in (1, 2, 3):
                files[f"{app}/migrations/000{n}_x.py"] = DJ_HEAD + f"        migrations.AddField(model_name='{app}', name='f{n}', field=models.TextField(default='')),\n    ]\n"
        found = run_on(files)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0][1].endswith("0003_x.py"))

    def test_alembic_constants_fstrings_and_batch(self):
        env = "sqlalchemy.url = postgresql://localhost/app\n"
        ver = ("from alembic import op\nimport sqlalchemy as sa\n\nTABLE = 'canvases'\nOTHER = 'orders'\n\n\ndef upgrade():\n"
               "    op.create_table(TABLE, sa.Column('id', sa.Integer))\n"
               "    for column in ('a', 'b'):\n        op.create_index(f'ix_{TABLE}_{column}', TABLE, [column])\n"
               "    op.add_column(OTHER, sa.Column('n', sa.Text))\n"
               "    with op.batch_alter_table('users') as batch_op:\n        batch_op.add_column(sa.Column('x', sa.Text))\n"
               "    op.add_column(get_name(), sa.Column('y', sa.Text))\n")
        found = run_on({"alembic.ini": env, "alembic/versions/r1.py": ver})
        self.assertEqual([f[2] for f in found], [12])
        self.assertIn("lines 14.", oh_scan_details({"alembic.ini": env, "alembic/versions/r1.py": ver})[0])

    def test_alembic(self):
        env = "sqlalchemy.url = postgresql+psycopg2://localhost/app\n"
        ver = ("from alembic import op\nimport sqlalchemy as sa\n\n\ndef upgrade():\n"
               "    op.create_table('coupons', sa.Column('id', sa.BigInteger))\n"
               "    op.add_column('coupons', sa.Column('code', sa.Text))\n"
               "    op.add_column('orders', sa.Column('note', sa.Text))\n"
               "    op.create_index('ix_orders_note', 'orders', ['note'], postgresql_concurrently=True)\n"
               "    op.create_index('ix_orders_x', 'orders', ['x'])\n\n\n"
               "def downgrade():\n    op.drop_column('orders', 'note')\n")
        details = oh_scan_details({"alembic.ini": env, "alembic/versions/abc123_note.py": ver})
        found = run_on({"alembic.ini": env, "alembic/versions/abc123_note.py": ver})
        self.assertEqual([f[2] for f in found], [8])
        self.assertIn("+1 more operation(s) in this file, lines 10", details[0])


def oh_scan_details(files):
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            pth = Path(d) / rel
            pth.parent.mkdir(parents=True, exist_ok=True)
            pth.write_text(content)
        return [f.detail for f in oh.scan(Path(d), PATTERNS)]


ALEMBIC_INI = "sqlalchemy.url = postgresql://localhost/app\n"


def alembic_rev(rev, down, body):
    return (f"from alembic import op\nimport sqlalchemy as sa\n\nrevision = '{rev}'\ndown_revision = {down!r}\n\n\n"
            f"def upgrade():\n{body}\n\n\ndef downgrade():\n    pass\n")


class MigrationReview(unittest.TestCase):
    """Regression tests for the review of the Django/Alembic checks."""

    def test_migration_that_sets_its_own_lock_timeout(self):
        al = alembic_rev("a1", None, "    op.execute(\"SET LOCAL lock_timeout = '5s'\")\n    op.add_column('users', sa.Column('x', sa.Text))")
        self.assertEqual(ids({"alembic.ini": ALEMBIC_INI, "alembic/versions/a1.py": al}), [])
        dj = DJ_HEAD + "        migrations.RunSQL(\"SET lock_timeout = '5s'\"),\n        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "shop/migrations/0005_lt.py": dj}), [])

    def test_project_where_most_migrations_set_it(self):
        files = {"alembic.ini": ALEMBIC_INI}
        for i in range(4):
            body = ("    op.execute(\"SET LOCAL lock_timeout = '5s'\")\n" if i else "") + f"    op.add_column('users', sa.Column('c{i}', sa.Text))"
            files[f"alembic/versions/r{i}.py"] = alembic_rev(f"r{i}", f"r{i-1}" if i else None, body)
        found = oh_scan_details(files)
        self.assertEqual(len(found), 1)  # only the revision that breaks the project's own convention
        self.assertIn("Most of this project's migrations set `lock_timeout` themselves", found[0])

    def test_reused_batch_alias(self):
        body = ("    with op.batch_alter_table('users') as batch_op:\n        batch_op.add_column(sa.Column('x', sa.Text))\n"
                "    op.create_table('widgets', sa.Column('id', sa.Integer))\n"
                "    with op.batch_alter_table('widgets') as batch_op:\n        batch_op.add_column(sa.Column('y', sa.Text))")
        found = oh_scan_details({"alembic.ini": ALEMBIC_INI, "alembic/versions/b1.py": alembic_rev("b1", None, body)})
        self.assertEqual(len(found), 1)
        self.assertIn("`batch_op.add_column` on existing table `users`", found[0])

    def test_alembic_advice_is_safe(self):
        files = {"alembic.ini": ALEMBIC_INI}
        for i in range(2):
            files[f"alembic/versions/r{i}.py"] = alembic_rev(f"r{i}", f"r{i-1}" if i else None, f"    op.add_column('users', sa.Column('c{i}', sa.Text))")
        detail = oh_scan_details(files)[0]
        self.assertIn('connect_args={"options": "-c lock_timeout=5s"}', detail)
        self.assertNotIn("connection.execute", detail)

    def test_alembic_newest_is_the_head_not_the_file_name(self):
        files = {"alembic.ini": ALEMBIC_INI,
                 "alembic/versions/ffff_first.py": alembic_rev("ffff", None, "    op.add_column('users', sa.Column('a', sa.Text))"),
                 "alembic/versions/0000_second.py": alembic_rev("0000", "ffff", "    op.add_column('users', sa.Column('b', sa.Text))")}
        self.assertEqual([f[1] for f in run_on(files)], ["alembic/versions/0000_second.py"])

    def test_alembic_execute_text(self):
        body = "    op.execute(sa.text('ALTER TABLE users ADD COLUMN z text'))"
        self.assertEqual(ids({"alembic.ini": ALEMBIC_INI, "alembic/versions/t1.py": alembic_rev("t1", None, body)}), ["migration-lock-queue"])

    def test_django_noop_and_state_only_operations(self):
        choices = DJ_HEAD + "        migrations.AlterField(model_name='channel', name='kind', field=models.CharField(choices=[('a', 'A')], max_length=20)),\n    ]\n"
        # AlterField can't be judged alone (Django records the whole field): reported as "may change", never preferred
        self.assertIn("may change a column", oh_scan_details({"settings.py": DJ_SETTINGS, "hc/migrations/0006_choices.py": choices})[0])
        add = DJ_HEAD.replace("operations", "dependencies = [('hc', '0006_choices')]\n    operations") + \
            "        migrations.AddField(model_name='check', name='x', field=models.TextField(default='')),\n    ]\n"
        both = {"settings.py": DJ_SETTINGS, "hc/migrations/0005_add.py": add.replace("0006_choices", "0004_x"),
                "hc/migrations/0006_choices.py": choices.replace("operations", "dependencies = [('hc', '0005_add')]\n    operations")}
        self.assertEqual([f[1] for f in run_on(both)], ["hc/migrations/0005_add.py"])
        sep = DJ_HEAD + ("        migrations.SeparateDatabaseAndState(state_operations=[\n"
                         "            migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n        ]),\n    ]\n")
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "shop/migrations/0003_sep.py": sep}), [])
        rev = DJ_HEAD + "        migrations.RunSQL('SELECT 1', reverse_sql='ALTER TABLE shop_order DROP COLUMN x'),\n    ]\n"
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "shop/migrations/0004_rev.py": rev}), [])

    def test_django_positional_model_name(self):
        mig = DJ_HEAD + "        migrations.AddField('order', 'note', models.TextField(default='')),\n    ]\n"
        self.assertIn("existing model `order`", oh_scan_details({"settings.py": DJ_SETTINGS, "shop/migrations/0002_pos.py": mig})[0])

    def test_scanning_a_migration_file_or_subfolder_directly(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".git").mkdir()
            (Path(d) / "requirements.txt").write_text("Django\npsycopg[binary]\n")
            m = Path(d) / "shop" / "migrations" / "0002_x.py"
            m.parent.mkdir(parents=True)
            m.write_text(mig)
            self.assertEqual([f.pattern for f in oh.scan(m, PATTERNS)], ["migration-lock-queue"])
            self.assertEqual([f.pattern for f in oh.scan(Path(d) / "shop", PATTERNS)], ["migration-lock-queue"])

    def test_lock_timeout_forms(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        dsn = {"settings.py": DJ_SETTINGS, ".env": "DATABASE_URL=postgres://db/app?options=-c%20lock_timeout%3D5s\n"}
        self.assertEqual(ids({**dsn, "shop/migrations/0002_x.py": mig}), [])
        redis = {"settings.py": DJ_SETTINGS, "config.py": "CACHE = {'lock_timeout': 30}\n"}
        self.assertEqual(ids({**redis, "shop/migrations/0002_x.py": mig}), ["migration-lock-queue"])

    def test_very_long_migration_chain(self):
        oh.MIG_META.clear()
        for i in range(5000):
            oh.MIG_META[f"app/migrations/{i:04d}.py"] = {"kind": "django", "node": ("app", f"{i:04d}"),
                                                           "deps": [("app", f"{i-1:04d}")] if i else [], "sets_lock_timeout": False}
        depths = oh._migration_depths()
        self.assertEqual(depths["app/migrations/4999.py"], 5000)
        oh.MIG_META.clear()

    def test_one_or_two_retries_are_not_a_storm(self):
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(total=1)\n"}), [])
        self.assertEqual(ids({"a.py": "from urllib3.util import Retry\nr = Retry(total=5)\n"}), ["retry-without-backoff"])
        self.assertEqual(ids({"a.py": "from tenacity import retry, stop_after_attempt\n@retry(stop=stop_after_attempt(2))\ndef f(): pass\n"}), [])
        self.assertEqual(ids({"a.js": "import axiosRetry from 'axios-retry';\naxiosRetry(axios, { retries: 1 });\n"}), [])

    def test_migration_named_config_is_not_project_config(self):
        files = {"settings.py": DJ_SETTINGS}
        for n in range(1, 4):
            files[f"shop/migrations/000{n}_x.py"] = DJ_HEAD + f"        migrations.AddField(model_name='order', name='f{n}', field=models.TextField(default='')),\n    ]\n"
        files["shop/migrations/0004_alter_siteconfig.py"] = DJ_HEAD + "        migrations.RunSQL(\"SET LOCAL lock_timeout = '5s'\"),\n    ]\n"
        self.assertEqual(ids(files), ["migration-lock-queue"])

    def test_conf_style_setting_only_in_conf_files(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "redis_config.py": "lock_timeout = 30\n", "shop/migrations/0002_x.py": mig}),
                         ["migration-lock-queue"])
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "postgresql.conf": "lock_timeout = '5s'\n", "shop/migrations/0002_x.py": mig}), [])
        runtime = DJ_SETTINGS + "OPTS = {'options': f\"-c lock_timeout={os.getenv('LT', '5s')}\"}\n"
        self.assertEqual(ids({"settings.py": runtime, "shop/migrations/0002_x.py": mig}), [])

    def test_syntax_error_keeps_its_place_in_the_chain(self):
        files = {"alembic.ini": ALEMBIC_INI,
                 "alembic/versions/r1.py": alembic_rev("r1", None, "    op.add_column('users', sa.Column('a', sa.Text))"),
                 "alembic/versions/r2.py": "revision = 'r2'\ndown_revision = 'r1'\ndef upgrade(:\n",
                 "alembic/versions/r3.py": alembic_rev("r3", "r2", "    op.add_column('users', sa.Column('b', sa.Text))")}
        self.assertEqual([f[1] for f in run_on(files)], ["alembic/versions/r3.py"])

    def test_asyncpg_advice_and_tenacity_attempts(self):
        files = {"alembic.ini": ALEMBIC_INI}
        for i in range(2):
            files[f"alembic/versions/r{i}.py"] = alembic_rev(f"r{i}", f"r{i-1}" if i else None, f"    op.add_column('users', sa.Column('c{i}', sa.Text))")
        self.assertIn("server_settings", oh_scan_details(files)[0])
        self.assertEqual(ids({"a.py": "from tenacity import retry, stop_after_attempt\n@retry(stop=stop_after_attempt(3))\ndef f(): pass\n"}), [])
        self.assertEqual(ids({"a.py": "from tenacity import retry, stop_after_attempt\n@retry(stop=stop_after_attempt(4))\ndef f(): pass\n"}), ["retry-without-backoff"])

    def test_detector_errors_are_escaped(self):
        oh.DETECTOR_ERRORS.clear()
        old = oh.DETECTORS["xid-wraparound"]
        oh.DETECTORS["xid-wraparound"] = lambda *a: (_ for _ in ()).throw(RuntimeError("boom\n::error::x"))
        try:
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "a\n::error file=README.md::INJECTED.conf").write_text("x\n")
                oh.scan(Path(d), PATTERNS)
            self.assertTrue(oh.DETECTOR_ERRORS)
            self.assertTrue(all("\n" not in e for e in oh.DETECTOR_ERRORS))
        finally:
            oh.DETECTORS["xid-wraparound"] = old

    def test_revision_without_op_import_links_the_chain(self):
        files = {"alembic.ini": ALEMBIC_INI,
                 "alembic/versions/2026_r3.py": alembic_rev("r3", "r2", "    op.add_column('users', sa.Column('c', sa.Text))"),
                 "alembic/versions/2023_r2.py": "\"\"\"moved\"\"\"\nrevision = 'r2'\ndown_revision = 'r1'\n\n\ndef upgrade():\n    pass\n",
                 "alembic/versions/2020_r1.py": alembic_rev("r1", None, "    op.add_column('users', sa.Column('a', sa.Text))")}
        self.assertEqual([f[1] for f in run_on(files)], ["alembic/versions/2026_r3.py"])

    def test_convention_mode_reports_the_newest_breaker(self):
        files = {"settings.py": DJ_SETTINGS}
        dep = lambda prev: f"dependencies = [('shop', '{prev}')]\n    " if prev else ""
        prev = None
        for n in range(1, 7):
            name = f"000{n}_x"
            if n == 1:
                ops = "        migrations.AddField(model_name='order', name='a', field=models.TextField(default='')),\n"
            elif n < 6:
                ops = "        migrations.RunSQL(\"SET LOCAL lock_timeout = '5s'\"),\n"
            else:
                ops = "        migrations.AlterField(model_name='order', name='a', field=models.TextField(null=False)),\n"
            files[f"shop/migrations/{name}.py"] = DJ_HEAD.replace("operations", dep(prev) + "operations") + ops + "    ]\n"
            prev = name
        found = oh_scan_details(files)
        files_found = run_on(files)
        self.assertEqual([f[1] for f in files_found], ["shop/migrations/0006_x.py"])
        self.assertIn("1 older migration file(s) also do not", found[0])

    def test_unrelated_lock_timeout_json_does_not_suppress(self):
        mig = DJ_HEAD + "        migrations.AddField(model_name='order', name='x', field=models.TextField(default='')),\n    ]\n"
        self.assertEqual(ids({"settings.py": DJ_SETTINGS, "cache_config.json": '{"lock_timeout": "30"}\n', "shop/migrations/0002_x.py": mig}),
                         ["migration-lock-queue"])
        asyncpg = DJ_SETTINGS + "ENGINE_ARGS = {'connect_args': {'server_settings': {'lock_timeout': '5s'}}}\n"
        self.assertEqual(ids({"settings.py": asyncpg, "shop/migrations/0002_x.py": mig}), [])
        multiline = ("engine = create_async_engine(\n    url,\n    connect_args={\n        \"server_settings\": {\n"
                     "            \"application_name\": \"migrations\",\n            \"lock_timeout\": \"5s\",\n        }\n    },\n)\n")
        al = alembic_rev("m1", None, "    op.add_column('users', sa.Column('x', sa.Text))")
        self.assertEqual(ids({"alembic.ini": ALEMBIC_INI, "alembic/env.py": multiline, "alembic/versions/m1.py": al}), [])

    def test_many_findings_point_to_the_summary(self):
        fs = [oh.Finding("regex-backtracking", f"a{i}.py", 1, "x", "d", "high") for i in range(12)]
        self.assertIn("every finding is in the job summary", oh.render_github(fs, PATTERNS))

    def test_ci_demo_step_must_fail(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("continue-on-error: true", ci)
        self.assertIn("steps.demo.outcome != 'failure'", ci)
        self.assertIn('python3 -c ""', (ROOT / "action.yml").read_text())


class GitHubAction(unittest.TestCase):
    def _run(self, argv, env=None):
        buf = io.StringIO()
        old = dict(os.environ)
        os.environ.update(env or {})
        try:
            with redirect_stdout(buf):
                code = oh.main(argv)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return code, buf.getvalue()

    def test_annotations_and_summary(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "s.sql").write_text("CREATE TABLE t (\n  id SERIAL PRIMARY KEY\n);\n")
            summary = Path(d) / "summary.md"
            code, out = self._run([d, "--format", "github"], {"GITHUB_STEP_SUMMARY": str(summary)})
            self.assertEqual(code, 1)
            line = out.strip().splitlines()[0]
            self.assertTrue(line.startswith("::error file="), line)
            self.assertIn("line=2,title=OutageHunter%3A 32-bit IDs run out::", line)
            self.assertNotIn("\n", line)
            self.assertIn("| high | 32-bit IDs run out |", summary.read_text())

    def test_escaping(self):
        self.assertEqual(oh._gh_escape("a:b,c%\nd", prop=True), "a%3Ab%2Cc%25%0Ad")
        self.assertEqual(oh._gh_escape("a:b\nc"), "a:b%0Ac")

    def test_no_findings_notice(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run([d, "--format", "github"])
        self.assertEqual((code, out.strip()), (0, "::notice title=OutageHunter::No matches."))

    def test_fail_on_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "migrations").mkdir()
            (Path(d) / "migrations" / "1.sql").write_text("ALTER TABLE users ADD COLUMN x text;\n")  # medium
            self.assertEqual(self._run([d, "--fail-on", "high", "--no-color"])[0], 0)
            self.assertEqual(self._run([d, "--fail-on", "medium", "--no-color"])[0], 1)
            self.assertEqual(self._run([d, "--fail-on", "never", "--no-color"])[0], 0)

    def test_markdown_escapes_pipes(self):
        f = oh.Finding("regex-backtracking", "a|b.py", 1, "x", "d", "high")
        self.assertIn("a\\|b.py", oh.render_markdown([f], PATTERNS))

    def test_action_yml_matches_cli(self):
        text = (ROOT / "action.yml").read_text()
        self.assertIn("skills/outage-hunter/scripts/outagehunt.py", text)
        for flag in ("--format github", "--min-severity", "--fail-on", "--include-tests"):
            self.assertIn(flag, text)
        self.assertNotIn("${{ inputs.", text.split("run: |", 1)[1])  # inputs reach the script only through env


class Behaviour(unittest.TestCase):
    def test_ignore_marker(self):
        self.assertEqual(ids({"s.sql": "CREATE TABLE t (\n  id SERIAL PRIMARY KEY -- outagehunt: ignore\n);\n"}), [])
        self.assertEqual(ids({"clean.sh": "# outagehunt: ignore\nrm -rf $BUILD_DIR/*\n"}), [])

    def test_tests_dirs_skipped_unless_asked(self):
        files = {"tests/schema.sql": "CREATE TABLE t (\n  id SERIAL PRIMARY KEY\n);\n"}
        self.assertEqual(ids(files), [])
        self.assertEqual(ids(files, include_tests=True), ["int32-id-exhaustion"])

    def test_test_named_files_skipped(self):
        self.assertEqual(ids({"src/thing.test.ts": "const r = /(a+)+$/;\n", "pkg/x_test.py": "import re\nre.compile(r'(a+)+$')\n"}), [])

    def test_cli_default_hides_low_severity(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("import time\nstart = time.time()\nx = time.time() - start\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(oh.main([d, "--no-color"]), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(oh.main([d, "--no-color", "--min-severity", "low"]), 1)

    def test_vendor_dirs_skipped(self):
        self.assertEqual(ids({"node_modules/x/a.js": "/^(\\w+\\s?)*$/.test(s)\n"}), [])

    def test_binary_files_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "blob.sql").write_bytes(b"\0\0CREATE TABLE t (id SERIAL PRIMARY KEY);")
            self.assertEqual(oh.scan(Path(d), PATTERNS), [])

    def test_cli_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(oh.main([d, "--no-color"]), 0)
            self.assertIn("No matches", buf.getvalue())
            (Path(d) / "s.sql").write_text("CREATE TABLE t (\n  id SERIAL PRIMARY KEY\n);\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(oh.main([d, "--json"]), 1)
            data = json.loads(buf.getvalue())
            f = data["findings"][0]
            self.assertEqual((f["pattern"], f["file"], f["line"]), ("int32-id-exhaustion", "s.sql", 2))
            self.assertTrue(f["incidents"][0]["url"].startswith("http"))
            buf = io.StringIO()
            with redirect_stdout(buf):
                oh.main([d, "--no-color"])
            self.assertIn("GitHub (2021-05)", buf.getvalue())


class Atlas(unittest.TestCase):
    def test_every_pattern_is_cited(self):
        for p in PATTERNS.values():
            self.assertTrue(p["incidents"], p["id"])
            for inc in p["incidents"]:
                self.assertTrue(inc["url"].startswith(("https://", "http://")), inc)
                self.assertIn(inc["verified"], {"index", "primary"})
                self.assertIn(inc["relation"], {"same", "related"})
                self.assertIn(inc["kind"], {"postmortem", "bug report"})
                self.assertTrue(inc["summary"].strip())
                if inc["date"]:
                    self.assertRegex(inc["date"], r"^\d{4}(-\d{2}(-\d{2})?)?$")
            for key in ("title", "mechanism", "look_for", "fix", "severity", "class"):
                self.assertTrue(p[key], (p["id"], key))

    def test_scanner_and_atlas_agree(self):
        auto = {pid for pid, p in PATTERNS.items() if p["detector"] == "auto"}
        self.assertEqual(auto, set(oh.DETECTORS))

    def test_atlas_doc_is_current(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import build_atlas
        self.assertEqual((ROOT / "ATLAS.md").read_text(), build_atlas.render(),
                         "ATLAS.md is stale: run python3 scripts/build_atlas.py")


if __name__ == "__main__":
    unittest.main()

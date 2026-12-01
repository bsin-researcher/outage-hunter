#!/usr/bin/env python3
"""OutageHunter: find code that matches the root cause of a real, public outage.

Zero dependencies (Python 3.8+ standard library). Every finding names the file
and line, the pattern, and the public postmortems where the same mechanism
caused an outage. No match means no finding.

Usage:
  outagehunt.py [PATH] [--json] [--min-severity low|medium|high]
                [--list] [--no-color] [--max-file-kb N]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path

__version__ = "0.1.0"

HERE = Path(__file__).resolve().parent
PATTERNS_FILE = HERE.parent / "patterns.json"

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
IGNORE_MARK = "outagehunt: ignore"

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".nuxt",
    "__pycache__", ".venv", "venv", "env", ".tox", "target", ".gradle",
    ".idea", ".vscode", "coverage", ".cache", "site-packages", "bower_components",
}


@dataclass
class Finding:
    pattern: str
    file: str
    line: int
    snippet: str
    detail: str
    severity: str


_SCAN_ROOT: Path | None = None


def _rel(path: Path) -> str:
    """Path relative to the scan root, so directories above the repo never affect a decision."""
    try:
        if _SCAN_ROOT is not None and _SCAN_ROOT.is_dir():
            return path.resolve().relative_to(_SCAN_ROOT).as_posix()
    except ValueError:
        pass
    return path.name


def load_patterns() -> dict:
    with open(PATTERNS_FILE, encoding="utf-8") as fh:
        data = json.load(fh)
    return {p["id"]: p for p in data["patterns"]}


# --------------------------------------------------------------------------
# helpers

def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def line_text(lines: list[str], n: int) -> str:
    return lines[n - 1].strip()[:160] if 0 < n <= len(lines) else ""


def ignored(lines: list[str], n: int) -> bool:
    """A finding is suppressed by `outagehunt: ignore` on its line or the line above."""
    for k in (n, n - 1):
        if 0 < k <= len(lines) and IGNORE_MARK in lines[k - 1]:
            return True
    return False


def strip_sql_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), sql, flags=re.S)
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), sql)


# --------------------------------------------------------------------------
# detector: int32-id-exhaustion

SQL_INT32 = r"(?:INT(?:EGER)?(?:\s*\(\s*\d+\s*\))?(?:\s+UNSIGNED)?|SERIAL|INT4)"
RE_CREATE_TABLE_HEAD = re.compile(r"CREATE\s+(?:UNLOGGED\s+|TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:[`\"\[]?\w+[`\"\]]?\.)*[`\"\[]?\w+[`\"\]]?)\s*\(", re.I)


class _TableMatch:
    def __init__(self, name, body, body_start):
        self._g = {1: name, 2: body}
        self._s = {2: body_start}

    def group(self, n):
        return self._g[n]

    def start(self, n):
        return self._s[n]


def iter_create_tables(sql: str):
    """Yield CREATE TABLE statements with a balanced-parenthesis body (handles `int(11)`, `numeric(10,2)`)."""
    for m in RE_CREATE_TABLE_HEAD.finditer(sql):
        i = m.end()
        depth = 1
        quote = None
        while i < len(sql) and depth:
            c = sql[i]
            if quote:
                if c == quote:
                    quote = None
            elif c in "'\"`":
                quote = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
        if depth == 0:
            yield _TableMatch(m.group(1), sql[m.end():i - 1], m.end())
RE_SQL_PK_INLINE = re.compile(r"^\s*([`\"\[]?\w+[`\"\]]?)\s+" + SQL_INT32 + r"\b[^,]*\bPRIMARY\s+KEY", re.I)
RE_SQL_SERIAL_ID = re.compile(r"^\s*([`\"\[]?id[`\"\]]?)\s+SERIAL\b", re.I)
RE_SQL_FK_INLINE = re.compile(r"^\s*([`\"\[]?\w+_id[`\"\]]?)\s+" + SQL_INT32 + r"\b[^,]*\bREFERENCES\b", re.I)
RE_SQL_COLDEF = re.compile(r"^\s*([`\"\[]?\w+[`\"\]]?)\s+" + SQL_INT32 + r"\b", re.I)
RE_SQL_TABLE_PK = re.compile(r"PRIMARY\s+KEY\s*(?:CLUSTERED\s+)?\(\s*([^)]*?)\s*\)", re.I)
RE_SQL_TABLE_FK = re.compile(r"FOREIGN\s+KEY\s*\(\s*([`\"\[]?\w+[`\"\]]?)\s*\)", re.I)

RE_PRISMA_INT_ID = re.compile(r"^[ \t]*(\w+)\s+Int\s+[^\n]*@id\b[^\n]*@default\(\s*autoincrement\(\)\s*\)", re.M)
RE_PRISMA_INT_ID2 = re.compile(r"^[ \t]*(\w+)\s+Int\s+[^\n]*@default\(\s*autoincrement\(\)\s*\)[^\n]*@id\b", re.M)
RE_DJANGO_AUTOFIELD = re.compile(r"^[^#\n]*?(?<![\w.])(?:models\.)?(?:Small)?AutoField\(", re.M)
RE_DJANGO_DEFAULT_AUTO = re.compile(r"^[^#\n]*?\bDEFAULT_AUTO_FIELD\s*(?::\s*\w+\s*)?=\s*['\"]django\.db\.models\.AutoField['\"]", re.I | re.M)
RE_RAILS_INT_ID = re.compile(r"create_table\s*\(?\s*:?\w+[^\n]*\bid:\s*:(?:integer|serial)\b")
RE_RAILS_SCHEMA_INT_ID = re.compile(r'create_table\s+"(\w+)",\s*id:\s*:(?:integer|serial)\b')
RE_RAILS_SCHEMA_INT_FK = re.compile(r'^[ \t]*t\.integer\s+"(\w+_id)"', re.M)
RE_RAILS_INT_REF = re.compile(r"\bt\.(?:references|belongs_to)\s+:\w+[^\n]*\btype:\s*:integer\b")


def _clean_ident(s: str) -> str:
    return re.sub(r"[`\"\[\]]", "", s).strip().lower()


def _has_current_schema_file(path: Path) -> bool:
    """Prisma keeps the current schema in schema.prisma next to its migrations folder."""
    for parent in list(path.parents)[:4]:
        if parent.name == "migrations" and any(parent.parent.glob("*.prisma")):
            return True
    return False


RE_SQL_NARROW = re.compile(r"^\s*([`\"\[]?\w+[`\"\]]?)\s+\[?(SMALLINT|INT2|SMALLSERIAL|SERIAL2|SERIAL4|SERIAL|INT4|INTEGER|INT|MEDIUMINT)\b\]?(\s*\(\s*\d+\s*\))?(\s+UNSIGNED)?", re.I)


def _split_top_level(body: str):
    """Split a CREATE TABLE body at top-level commas; yield (offset, part)."""
    depth, start, quote = 0, 0, None
    for i, c in enumerate(body):
        if quote:
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "," and depth == 0:
            yield start, body[start:i]
            start = i + 1
    yield start, body[start:]


def _an(word: str) -> str:
    return "an" if word[:1].upper() in "AEIOU" else "a"


def _int_limit(type_name: str, unsigned: bool) -> str:
    t = type_name.upper()
    if t in ("SMALLINT", "INT2", "SMALLSERIAL", "SERIAL2"):
        return "65,535" if unsigned else "32,767"
    if t == "MEDIUMINT":
        return "16,777,215" if unsigned else "8,388,607"
    return "4,294,967,295" if unsigned else "2,147,483,647"


def _looks_sqlite(path: Path, sql: str) -> bool:
    return "sqlite" in _rel(path).lower() or re.search(r"\bAUTOINCREMENT\b(?<!_)", sql, re.I) is not None and "AUTO_INCREMENT" not in sql.upper()


def detect_int32_ids(path: Path, text: str, lines: list[str]):
    ext = path.suffix.lower()
    out = []
    if ext == ".sql" and _has_current_schema_file(path):
        return
    if ext == ".sql":
        sql = strip_sql_comments(text)
        sqlite = _looks_sqlite(path, sql)
        wide_keys = set()
        coltypes: dict[str, dict[str, tuple]] = {}  # table -> col -> (index, type, unsigned)
        for m in iter_create_tables(sql):
            tname = _clean_ident(m.group(1)).split(".")[-1]
            for off, part in _split_top_level(m.group(2)):
                if re.search(r"\b(BIGINT|INT8|BIGSERIAL|SERIAL8)\b", part, re.I) and re.search(r"\bPRIMARY\s+KEY\b", part, re.I):
                    wide_keys.add(tname)
                big = re.match(r"\s*([`\"\[]?\w+[`\"\]]?)\s+\[?(BIGINT|INT8|BIGSERIAL|SERIAL8)\b", part, re.I)
                cm = RE_SQL_NARROW.match(part)
                if big:
                    coltypes.setdefault(tname, {})[_clean_ident(big.group(1))] = (None, "BIGINT", False)
                elif cm:
                    stripped = part.lstrip()
                    coltypes.setdefault(tname, {})[_clean_ident(cm.group(1))] = (m.start(2) + off + len(part) - len(stripped), cm.group(2), bool(cm.group(4)))
        RE_ALTER_KEY = re.compile(r"ALTER\s+TABLE\s+(?:ONLY\s+)?(\S+)\s+ADD\s+(?:CONSTRAINT\s+\S+\s+)?(PRIMARY|FOREIGN)\s+KEY\s*(?:(?:NON)?CLUSTERED\s*)?\(([^)]*)\)([^;]*)", re.I)
        alter_keys = list(RE_ALTER_KEY.finditer(sql))
        for am in alter_keys:  # pg_dump: PRIMARY KEY added after CREATE TABLE
            t = _table_name(am.group(1))
            cols = [_clean_ident(re.sub(r"\s+(ASC|DESC)\b", "", c, flags=re.I).strip()) for c in am.group(3).split(",")]
            if am.group(2).upper() == "PRIMARY" and len(cols) == 1 and coltypes.get(t, {}).get(cols[0], (0, ""))[1] == "BIGINT":
                wide_keys.add(t)
        for am in alter_keys:
            t = _table_name(am.group(1))
            cols = [_clean_ident(re.sub(r"\s+(ASC|DESC)\b", "", c, flags=re.I).strip()) for c in am.group(3).split(",")]
            info = coltypes.get(t, {}).get(cols[0]) if len(cols) == 1 else None
            if not info or info[1] == "BIGINT" or info[0] is None:
                continue
            idx, typ, unsigned = info
            if am.group(2).upper() == "PRIMARY":
                out.append((line_of(sql, idx), f"`{t}.{cols[0]}` is {_an(typ)} {typ.upper()} primary key (max {_int_limit(typ, unsigned)})."))
            else:
                ref = re.search(r"\bREFERENCES\s+(?:ONLY\s+)?(\S+?)\s*\(", am.group(4), re.I)
                if ref and _table_name(ref.group(1)) in wide_keys:
                    out.append((line_of(sql, idx), f"`{t}.{cols[0]}` is {_an(typ)} {typ.upper()} foreign key (max {_int_limit(typ, unsigned)}) pointing at a 64-bit key; it overflows before the key it references."))
        for m in iter_create_tables(sql):
            table = _clean_ident(m.group(1))
            body = m.group(2)
            body_start = m.start(2)
            narrow = {}  # col -> (index, type, unsigned)
            pks, fks = set(), set()
            composite_pk = False
            for off, part in _split_top_level(body):
                stripped = part.lstrip()
                idx = body_start + off + (len(part) - len(stripped))
                km = RE_SQL_TABLE_PK.search(part)
                if km and re.match(r"\s*(?:CONSTRAINT\s+\S+\s+)?PRIMARY\s+KEY", part, re.I):
                    cols = [re.sub(r"\s+(ASC|DESC)\b", "", c, flags=re.I).strip() for c in km.group(1).split(",") if c.strip()]
                    composite_pk = len(cols) > 1
                    if not composite_pk:
                        pks.update(_clean_ident(c) for c in cols)
                    continue
                fkm = RE_SQL_TABLE_FK.search(part)
                if fkm and re.match(r"\s*(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY", part, re.I):
                    ref = re.search(r"\bREFERENCES\s+([`\"\[]?[\w.]+[`\"\]]?)", part, re.I)
                    if ref and _clean_ident(ref.group(1)).split(".")[-1] in wide_keys:
                        fks.add(_clean_ident(fkm.group(1)))
                    continue
                cm = RE_SQL_NARROW.match(part)
                if not cm or re.search(r"\bCHECK\s*\(", part, re.I):
                    continue  # CHECK: e.g. single-row tables, CHECK (id = 1)
                col = _clean_ident(cm.group(1))
                typ, unsigned = cm.group(2), bool(cm.group(4))
                if sqlite and typ.upper() == "INTEGER" and re.search(r"\bPRIMARY\s+KEY\b", part, re.I):
                    continue  # SQLite: INTEGER PRIMARY KEY is the 64-bit rowid
                narrow[col] = (idx, typ, unsigned)
                if re.search(r"\bPRIMARY\s+KEY\b", part, re.I) or typ.upper().endswith("SERIAL") and col == "id" or typ.upper() in ("SERIAL4", "SERIAL2"):
                    pks.add(col)
                ref = re.search(r"\bREFERENCES\s+([`\"\[]?[\w.]+[`\"\]]?)", part, re.I)
                if ref and _clean_ident(ref.group(1)).split(".")[-1] in wide_keys:
                    fks.add(col)  # narrower than the 64-bit key it points to: the GitHub/Heroku mechanism
            for col in sorted(pks & set(narrow)):
                idx, typ, unsigned = narrow[col]
                out.append((line_of(sql, idx), f"`{table}.{col}` is {_an(typ)} {typ.upper()} primary key (max {_int_limit(typ, unsigned)})."))
            for col in sorted((fks - pks) & set(narrow)):
                idx, typ, unsigned = narrow[col]
                out.append((line_of(sql, idx), f"`{table}.{col}` is {_an(typ)} {typ.upper()} foreign key (max {_int_limit(typ, unsigned)}) pointing at a 64-bit key; it overflows before the key it references."))
    elif ext == ".prisma":
        for rx in (RE_PRISMA_INT_ID, RE_PRISMA_INT_ID2):
            for m in rx.finditer(text):
                out.append((line_of(text, m.start()), f"Prisma `{m.group(1)} Int @id @default(autoincrement())` is a 32-bit key; use `BigInt`."))
    elif ext == ".py":
        rel = _rel(path)
        in_migrations = "/migrations/" in "/" + rel
        if "django" in text:
            for m in ([] if in_migrations else RE_DJANGO_AUTOFIELD.finditer(text)):
                out.append((line_of(text, m.start()), "Django `AutoField` is a 32-bit key; use `BigAutoField`."))
        for m in RE_DJANGO_DEFAULT_AUTO.finditer(text):
            out.append((line_of(text, m.start()), "The default auto field is the 32-bit `AutoField`: every model without an explicit id gets a 32-bit key."))
    elif ext == ".rb":
        if path.parent.name == "migrate" and (path.parent.parent / "schema.rb").exists():
            return  # schema.rb is the current schema; old migrations may have been fixed since
        if path.name == "schema.rb":
            for m in RE_RAILS_SCHEMA_INT_ID.finditer(text):
                out.append((line_of(text, m.start()), f"Rails table `{m.group(1)}` has a 32-bit `id` in the current schema."))
            tables = {m.group(1): bool(re.match(r',\s*id:\s*:(?:integer|serial)\b', m.group(2)))
                      for m in re.finditer(r'create_table\s+"(\w+)"([^\n]*)', text)}
            for m in RE_RAILS_SCHEMA_INT_FK.finditer(text):
                base = m.group(1)[:-3]
                target = next((t for t in (base + "s", base + "es", base[:-1] + "ies" if base.endswith("y") else None, base) if t and t in tables), None)
                if target is not None and not tables[target]:  # referenced table has the 64-bit default id
                    out.append((line_of(text, m.start()), f"Rails column `{m.group(1)}` is a 32-bit integer, but `{target}.id` is 64-bit (the GitHub 2021 / Heroku 2023 mechanism)."))
        for m in RE_RAILS_INT_ID.finditer(text):
            out.append((line_of(text, m.start()), "Rails table created with a 32-bit `id`."))
        for m in RE_RAILS_INT_REF.finditer(text):
            out.append((line_of(text, m.start()), "Rails reference stored as a 32-bit integer."))
    seen = set()
    for ln, detail in out:
        if ln not in seen:
            seen.add(ln)
            yield ln, detail


# --------------------------------------------------------------------------
# detector: xid-wraparound

RE_AUTOVAC_OFF_CONF = re.compile(r"^[ \t]*autovacuum\s*=\s*'?(off|false|no|0)'?\b", re.I | re.M)
RE_AUTOVAC_OFF_FLAG = re.compile(r"-c[\"']?\s*,?\s*[\"']?\s*autovacuum\s*=\s*'?(off|false|no|0)\b", re.I)
RE_AUTOVAC_TABLE_OFF = re.compile(r"autovacuum_enabled\s*=\s*'?(false|off|no|0)\b", re.I)


CONFIG_EXT = {".yml", ".yaml", ".conf", ".ini", ".toml", ".env", ".service", ".tf", ".json5", ".properties"}


def _is_config_or_shell(path: Path, text: str) -> bool:
    return path.suffix.lower() in CONFIG_EXT or _is_shell(path, text) or path.name.lower().startswith(("docker-compose", "compose"))


def detect_xid(path: Path, text: str, lines: list[str]):
    name = path.name.lower()
    if name.endswith(".conf") or "postgresql" in name:
        for m in RE_AUTOVAC_OFF_CONF.finditer(text):
            yield line_of(text, m.start()), "autovacuum is turned off for the whole server."
    if _is_config_or_shell(path, text):
        for m in RE_AUTOVAC_OFF_FLAG.finditer(text):
            yield line_of(text, m.start()), "Postgres is started with autovacuum turned off."
    if path.suffix.lower() == ".sql" or _is_config_or_shell(path, text):
        for m in RE_AUTOVAC_TABLE_OFF.finditer(text):
            yield line_of(text, m.start()), "autovacuum is disabled on a table."


# --------------------------------------------------------------------------
# detector: regex-backtracking

BACKTRACKING_LANGS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".php", ".java", ".kt", ".cs", ".scala"}

RE_PY_REGEX = re.compile(r"\bre\.(?:compile|match|search|fullmatch|sub|subn|findall|finditer|split)\(\s*[rRbBuU]{0,2}(\"\"\"|'''|\"|')((?:(?!\1)[\s\S]){0,4000}?)(?<!\\)\1")
RE_JS_NEW_REGEXP = re.compile(r"\bnew\s+RegExp\(\s*(\"|'|`)(.*?)(?<!\\)\1", re.S)
RE_JS_LITERAL = re.compile(r"(?:^|[=(,:!&|?{};\[]|=>|return|\btest\b)\s*/((?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/[dgimsuyv]*", re.M)
RE_RUBY_LITERAL = re.compile(r"(?:=~|\bmatch\??\(|\bscan\(|\bsub!?\(|\bgsub!?\(|\bsplit\(|=|\bwith:|\bformat:|\(|,)\s*/((?:\\.|[^/\\\n])+)/[imxo]*")
RE_RUBY_PCT = re.compile(r"%r\{((?:\\.|[^}\\\n])+)\}[imxo]*|%r\(((?:\\.|[^)\\\n])+)\)[imxo]*|%r\|((?:\\.|[^|\\\n])+)\|[imxo]*")
RE_RUBY_NEW = re.compile(r"\bRegexp\.new\(\s*(['\"])((?:\\.|(?!\1)[^\\\n])+)\1")
RE_PHP_PREG = re.compile(r"\bpreg_\w+\(\s*(['\"])(.)([^\n]{0,2000}?)\2[a-zA-Z]*\1")
RE_JAVA_PATTERN = re.compile(r"\b(?:Pattern\.compile|\.matches|\.replaceAll|\.replaceFirst|\.split|new\s+Regex|Regex\.(?:Match|IsMatch|Replace))\(\s*@?\"((?:\\.|[^\"\\])*)\"")


# ---- small regex parser: sequences of atoms and groups, with approximate character sets

ASCII = frozenset(range(128))
OTHER = 128  # stands for "any non-ASCII character"
_CLASS_ESC = {
    "d": frozenset(range(48, 58)),
    "w": frozenset(list(range(48, 58)) + list(range(65, 91)) + list(range(97, 123)) + [95]),
    "s": frozenset([9, 10, 11, 12, 13, 32]),
}


def _esc_set(ch: str):
    if ch in _CLASS_ESC:
        return _CLASS_ESC[ch]
    if ch.lower() in _CLASS_ESC and ch.isupper():
        return (ASCII - _CLASS_ESC[ch.lower()]) | {OTHER}
    simple = {"n": 10, "t": 9, "r": 13, "f": 12, "v": 11}
    if ch in simple:
        return frozenset([simple[ch]])
    if ch in "pPcU":  # \p{...} etc.: unknown, treat as non-ASCII
        return frozenset([OTHER])
    return frozenset([ord(ch)]) if ord(ch) < 128 else frozenset([OTHER])


def _class_set(body: str):
    neg = body.startswith("^")
    if neg:
        body = body[1:]
    s = set()
    i = 0
    items = []
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            hx = _read_hex_escape(body, i) if nxt in "ux" else None
            if hx:
                cs, j, code = hx
                if body[j:j + 1] == "-" and j + 1 < len(body) and body[j + 1] != "]":
                    hx2 = _read_hex_escape(body, j + 1) if body[j + 1] == "\\" else None
                    hi = hx2[2] if hx2 else ord(body[j + 1])
                    j = hx2[1] if hx2 else j + 2
                    rng = set(range(code, min(hi, 127) + 1)) if code < 128 else set()
                    if hi >= 128:
                        rng.add(OTHER)
                    cs = frozenset(rng)
                items.append(cs)
                i = j
                continue
            if nxt in "p" and i + 2 < len(body) and body[i + 2] == "{":
                j = body.find("}", i)
                i = j + 1 if j > 0 else len(body)
                items.append(frozenset([OTHER]))
                continue
            items.append(_esc_set(nxt))
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-" and body[i + 2] != "]":
            if body[i + 2] == "\\":
                hi_ch, step = (body[i + 3] if i + 3 < len(body) else c), 4
            else:
                hi_ch, step = body[i + 2], 3
            lo, hi = ord(c), ord(hi_ch)
            rng = set(range(lo, min(hi, 127) + 1))
            if hi >= 128:
                rng.add(OTHER)
            items.append(frozenset(rng))
            i += step
            continue
        items.append(frozenset([ord(c)]) if ord(c) < 128 else frozenset([OTHER]))
        i += 1
    for it in items:
        s |= it
    if neg:
        return (ASCII - s) | {OTHER}
    return frozenset(s)


ANY = ASCII | {OTHER}
DOT = ANY - {10}  # `.` does not match a newline unless DOTALL is set
END = frozenset()   # zero-width `$`


def _read_hex_escape(rx: str, i: int):
    """At rx[i] == '\\' with rx[i+1] in 'ux'. Return (charset, next_index) or None."""
    m = re.match(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x\{([0-9a-fA-F]+)\}|x([0-9a-fA-F]{2}))", rx[i:])
    if not m:
        return None
    code = int(next(g for g in m.groups() if g), 16)
    return (frozenset([code]) if code < 128 else frozenset([OTHER])), i + len(m.group(0)), code


class _Node:
    __slots__ = ("kind", "chars", "alts", "quant", "atomic")

    def __init__(self, kind, chars=None, alts=None, quant="", atomic=False):
        self.kind, self.chars, self.alts, self.quant, self.atomic = kind, chars, alts, quant, atomic

    def charset(self):
        if self.kind == "atom":
            return self.chars
        out = set()
        for seq in self.alts:
            for n in seq:
                out |= n.charset()
        return frozenset(out)

    def has_unbounded(self):
        """True when this piece can match text of many different lengths."""
        if self.kind == "atom":
            return self.quant in ("*", "+", "V")
        if self.atomic:
            return self.quant in ("*", "+", "V")
        return self.quant in ("*", "+", "V") or any(n.has_unbounded() for seq in self.alts for n in seq)


def _parse_regex(rx: str):
    pos = 0
    n = len(rx)

    def parse_alts():
        nonlocal pos
        alts = [[]]
        while pos < n:
            c = rx[pos]
            if c == ")":
                return alts
            if c == "|":
                alts.append([])
                pos += 1
                continue
            if c == "(":
                pos += 1
                atomic = False
                if rx[pos:pos + 1] == "?":
                    m = re.match(r"\?(?:[:>]|P?<\w+>|'\w+')", rx[pos:])
                    look = re.match(r"\?(?:[=!]|<[=!])", rx[pos:])
                    if look:  # lookaround: zero width, skip its contents
                        pos += len(look.group(0))
                        parse_alts()
                        pos += 1
                        _, pos2 = _read_quant(rx, pos)
                        pos = pos2
                        continue
                    if m:
                        atomic = m.group(0) == "?>"
                        pos += len(m.group(0))
                    else:
                        fl = re.match(r"\?[a-zA-Z-]+[:)]", rx[pos:])
                        if fl:
                            pos += len(fl.group(0))
                            if fl.group(0).endswith(")"):
                                continue
                inner = parse_alts()
                pos += 1  # ')'
                q, pos = _read_quant(rx, pos)
                alts[-1].append(_Node("group", alts=inner, quant=q, atomic=atomic))
                atomic = False
                continue
            if c == "\\" and pos + 1 < n:
                nxt = rx[pos + 1]
                hx = _read_hex_escape(rx, pos) if nxt in "ux" else None
                if hx:
                    chars, pos = hx[0], hx[1]
                elif nxt == "p" and pos + 2 < n and rx[pos + 2] == "{":
                    j = rx.find("}", pos)
                    pos = j + 1 if j > 0 else n
                    chars = frozenset([OTHER])
                elif nxt in "zZ":
                    pos += 2
                    alts[-1].append(_Node("atom", chars=END, quant=""))
                    continue
                elif nxt in "bBAG":
                    pos += 2
                    continue
                elif nxt.isdigit():
                    pos += 2
                    chars = ANY
                else:
                    pos += 2
                    chars = _esc_set(nxt)
            elif c == "[":
                j = pos + 1
                if j < n and rx[j] == "^":
                    j += 1
                if j < n and rx[j] == "]":
                    j += 1
                while j < n and rx[j] != "]":
                    j += 2 if rx[j] == "\\" else 1
                chars = _class_set(rx[pos + 1:j])
                pos = j + 1
            elif c == "^":
                pos += 1
                continue
            elif c == "$":
                pos += 1
                alts[-1].append(_Node("atom", chars=END, quant=""))
                continue
            elif c == ".":
                chars = DOT
                pos += 1
            else:
                chars = frozenset([ord(c)]) if ord(c) < 128 else frozenset([OTHER])
                pos += 1
            q, pos = _read_quant(rx, pos)
            alts[-1].append(_Node("atom", chars=chars, quant=q))
        return alts

    return parse_alts()


def _first_set(node):
    if node.kind == "atom":
        return node.chars
    out = set()
    for seq in node.alts:
        for n in seq:
            out |= _first_set(n)
            if _mandatory(n) and (n.kind == "group" or n.chars != END):
                break
    return frozenset(out)


def _delimited(node) -> bool:
    """A group whose every alternative starts and ends with a fixed, single-character piece."""
    if node.kind != "group" or node.quant not in ("", "{}"):
        return False
    for seq in node.alts:
        if not seq or seq[0].kind != "atom" or seq[0].quant != "" or seq[-1].kind != "atom" or seq[-1].quant != "":
            return False
    return True


def _mandatory(node) -> bool:
    return node.quant in ("", "+", "{}", "R", "V")


def _can_fail(node) -> bool:
    """True when the node must consume at least one character (so a later mismatch can make it fail)."""
    if node.quant not in ("", "+", "{}", "R", "V"):
        return False
    if node.kind == "atom":
        return True  # includes `$`: an anchor fails when the text continues
    return all(any(_can_fail(n) for n in alt) for alt in node.alts)


def _repeated(q: str) -> bool:
    return q in ("*", "+", "R")


def _group_is_ambiguous(node) -> bool:
    """A repeated group is treated as dangerous unless every alternative contains two mandatory
    pieces with disjoint character sets (a fixed 'separator' pins the iteration boundaries),
    e.g. `(?:[-_][a-z0-9]+)*` is safe, `(\\w+\\s?)*` and `(a+)+` are not."""
    for seq in node.alts:
        if not any(n.has_unbounded() for n in seq):
            continue
        mand = [n for n in seq if _mandatory(n)]
        reps = [n for n in seq if n.has_unbounded()]
        pinned = any(not (a.charset() & b.charset()) for i, a in enumerate(mand) for b in mand[i + 1:])
        if not pinned:  # a fixed separator that no repeating piece can start with
            pinned = any(not a.has_unbounded() and all(not (a.charset() & _first_set(r)) for r in reps) for a in mand)
        if not pinned:  # a quote-delimited piece, e.g. ("[^"]*"|'[^']*')
            pinned = any(_delimited(a) and all(not (_first_set(a) & r.charset()) for r in reps if r is not a) for a in mand)
        if not pinned:
            return True
    return False


def _alts_ambiguous(x, y) -> bool:
    """Two branches of a repeated alternation are ambiguous when they can start on the same character and
    every piece of each branch can be matched by the other branch, e.g. (a|aa), (\\.|[^"]) where `.` and
    [^"] both match a backslash. (\\"|[^"]) is not: [^"] can never match the quote."""
    if not x or not y:
        return False
    if not (_first_set(x[0]) & _first_set(y[0])):
        return False
    ux = frozenset().union(*[n.charset() for n in x])
    uy = frozenset().union(*[n.charset() for n in y])
    return all(n.charset() & uy for n in x) and all(n.charset() & ux for n in y)


def _walk(seq, visit):
    for node in seq:
        visit(node, seq)
        if node.kind == "group":
            for alt in node.alts:
                _walk(alt, visit)


def backtracking_problem(rx: str) -> str | None:
    """Return a short reason if the pattern can backtrack catastrophically, else None."""
    try:
        alts = _parse_regex(rx)
    except Exception:
        return None
    found = []

    def check(seq, tail_can_fail):
        """Walk a sequence; tail_can_fail says whether something after this sequence can still fail."""
        for k, node in enumerate(seq):
            if found:
                return
            after = tail_can_fail or any(_can_fail(x) for x in seq[k + 1:])
            if node.kind != "group":
                continue
            if not node.atomic and _repeated(node.quant) and after:
                inner_unbounded = any(n.has_unbounded() for alt in node.alts for n in alt)
                if inner_unbounded and _group_is_ambiguous(node):
                    found.append("nested quantifier: a repeated group whose contents can match the same text in many ways")
                    return
                singles = [alt[0] for alt in node.alts if len(alt) == 1 and alt[0].kind == "atom" and alt[0].quant == ""]
                single_chars = frozenset().union(*[a.chars for a in singles]) if singles else frozenset()
                spelled = any(len(alt) >= 2 and all(n.kind == "atom" and n.quant == "" for n in alt)
                              and all(n.chars & single_chars for n in alt) and any(a not in alt for a in singles)
                              for alt in node.alts)
                if spelled or any(_alts_ambiguous(node.alts[i], node.alts[j])
                                  for i in range(len(node.alts)) for j in range(i + 1, len(node.alts))):
                    found.append("repeated alternation whose branches can match the same text")
                    return
            if not node.atomic:
                for alt in node.alts:
                    check(alt, after or _repeated(node.quant))

    for seq in alts:
        check(seq, False)
        if found:
            return found[0]
    # adjacent unbounded wildcards with nothing mandatory between them, as in Cloudflare's `.*(?:.*=.*)`
    flat = []

    def flatten(seq):
        for node in seq:
            if node.kind == "group" and len(node.alts) == 1 and node.quant in ("", "{}"):
                flatten(node.alts[0])
            else:
                flat.append(node)

    for seq in alts:
        flat.clear()
        flatten(seq)
        prev_wild = False
        for k, node in enumerate(flat):
            is_wild = node.kind == "atom" and node.chars in (ANY, DOT) and _unbounded(node.quant)
            if is_wild and prev_wild:
                tail = flat[k + 1:]
                if any(_can_fail(x) and not (x.kind == "atom" and x.chars == END) for x in tail):
                    return "two adjacent `.*`-style wildcards (quadratic or worse backtracking)"
            if is_wild:
                prev_wild = True
            elif _mandatory(node):
                prev_wild = False
    return None


def _read_quant(rx: str, i: int):
    n = len(rx)
    if i < n and rx[i] in "*+?":
        q = rx[i]
        i += 1
        if i < n and rx[i] == "+":
            return "{}", i + 1  # possessive: no backtracking into it
        if i < n and rx[i] == "?":
            i += 1
        return q, i
    if i < n and rx[i] == "{":
        m = re.match(r"\{(\d*)(,?)(\d*)\}", rx[i:])
        if m:
            i += len(m.group(0))
            lo, comma, hi = m.groups()
            if comma and not hi:
                return "+", i  # unbounded
            if hi and int(hi) > 10:
                return "+", i
            if not comma and lo and int(lo) >= 2:
                return "R", i  # exact count >= 2: a group repeated N times can still backtrack N-fold
            if comma and hi and int(hi) > int(lo or 0):
                return "V", i  # variable length {m,n}: inside a repeat it can split text in many ways
            return "{}", i
    return "", i


def _unbounded(q: str) -> bool:
    return q in ("*", "+")


def detect_regex(path: Path, text: str, lines: list[str]):
    ext = path.suffix.lower()
    if ext not in BACKTRACKING_LANGS:
        return
    candidates = []
    if ext == ".py":
        for m in RE_PY_REGEX.finditer(text):
            flags = text[m.end():m.end() + 120].split(")")[0]
            if re.search(r"\b(?:re\.X|re\.VERBOSE)\b", flags) or m.group(2).lstrip().startswith("(?x"):
                continue  # verbose mode: whitespace and comments are not part of the pattern
            candidates.append((m.start(2), m.group(2)))
    if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        candidates += [(m.start(2), m.group(2).replace("\\\\", "\\")) for m in RE_JS_NEW_REGEXP.finditer(text)]
        candidates += [(m.start(1), m.group(1)) for m in RE_JS_LITERAL.finditer(text)]
    if ext == ".rb":
        candidates += [(m.start(1), m.group(1)) for m in RE_RUBY_LITERAL.finditer(text)]
        for m in RE_RUBY_PCT.finditer(text):
            g = next(k for k in (1, 2, 3) if m.group(k) is not None)
            candidates.append((m.start(g), m.group(g)))
        candidates += [(m.start(2), m.group(2).replace("\\\\", "\\")) for m in RE_RUBY_NEW.finditer(text)]
    if ext == ".php":
        candidates += [(m.start(3), m.group(3)) for m in RE_PHP_PREG.finditer(text)]
    if ext in {".java", ".kt", ".cs", ".scala"}:
        candidates += [(m.start(1), m.group(1).replace("\\\\", "\\")) for m in RE_JAVA_PATTERN.finditer(text)]
    for pos, rx in candidates:
        if len(rx) < 4:
            continue
        ln = line_of(text, pos)
        if "re2" in lines[ln - 1].lower() if 0 < ln <= len(lines) else False:
            continue  # RE2 runs in linear time
        reason = backtracking_problem(rx)
        if reason:
            shown = rx if len(rx) <= 60 else rx[:57] + "..."
            yield line_of(text, pos), f"{reason}: `{shown}`"


# --------------------------------------------------------------------------
# detector: calendar-year-arithmetic

RE_PY_REPLACE_YEAR = re.compile(r"\.replace\(\s*year\s*=\s*[\w.()]+\.year\s*\+\s*\d+(?![^)]*\bday\s*=\s*(?!29\b)\d+)(?![^)]*\bmonth\s*=\s*(?!2\b)\d+)")
RE_PY_DATETIME_YEAR = re.compile(r"\b(?:datetime|date)(?:\.(?:datetime|date))?\(\s*([\w.()]+)\.year\s*\+\s*\d+\s*,\s*\1\.month\s*,\s*\1\.day\b")
RE_JS_SETFULLYEAR = re.compile(r"\.setFullYear\(\s*[\w.()]+\.getFullYear\(\)\s*\+\s*\d+\s*\)")
RE_JS_NEWDATE_YEAR = re.compile(r"new\s+Date\(\s*([\w.()]+)\.getFullYear\(\)\s*\+\s*\d+\s*,\s*\1\.getMonth\(\)\s*,\s*\1\.getDate\(\)")


def detect_calendar(path: Path, text: str, lines: list[str]):
    ext = path.suffix.lower()
    if ext == ".py":
        for rx, msg in ((RE_PY_REPLACE_YEAR, "`replace(year=... + N)` raises ValueError when the date is Feb 29."),
                        (RE_PY_DATETIME_YEAR, "Building a date from `year + N, month, day` raises ValueError when the date is Feb 29.")):
            for m in rx.finditer(text):
                yield line_of(text, m.start()), msg
    elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        for rx, msg in ((RE_JS_SETFULLYEAR, "`setFullYear(getFullYear() + N)` turns Feb 29 into Mar 1."),
                        (RE_JS_NEWDATE_YEAR, "`new Date(year + N, month, date)` turns Feb 29 into Mar 1.")):
            for m in rx.finditer(text):
                yield line_of(text, m.start()), msg


# --------------------------------------------------------------------------
# detector: wall-clock-durations (Python)

RE_PY_START_TIME = re.compile(r"^[ \t]*([\w.]+)[ \t]*=[ \t]*time\.time\(\)[ \t]*$", re.M)


def detect_wallclock(path: Path, text: str, lines: list[str]):
    if path.suffix.lower() != ".py":
        return
    starts = {m.group(1) for m in RE_PY_START_TIME.finditer(text)}
    if not starts:
        return
    names = "|".join(re.escape(s) for s in sorted(starts, key=len, reverse=True))
    rx = re.compile(r"time\.time\(\)\s*-\s*(?:" + names + r")\b")
    for m in rx.finditer(text):
        yield line_of(text, m.start()), "Elapsed time measured with `time.time()`; it can go backwards. Use `time.monotonic()`."


# --------------------------------------------------------------------------
# detector: rm-rf-unguarded-var

RE_RM_RF = re.compile(r"\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)(?:-{1,2}\w[\w-]*\s+)*(.+)$")
# `$VAR/`, `$VAR/*`, `"$VAR/"*`, `"${VAR}"/*` : the variable is the entire directory being emptied
RE_RM_TARGET = re.compile(r"[\"']?\$(?:\{([A-Za-z_][A-Za-z0-9_]*|\d+)(?:\[[^\]]*\])?(:?[-=?+][^}]*)?\}|([A-Za-z_][A-Za-z0-9_]*|\d))[\"']?/[\"']?\*?[\"']?(?=\s|$)")
SAFE_VARS = {"HOME", "PWD", "OLDPWD", "TMPDIR"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh"}


def _is_shell(path: Path, text: str) -> bool:
    if path.suffix.lower() in SHELL_EXT:
        return True
    if path.name == "Dockerfile" or path.name.startswith("Dockerfile.") or path.suffix.lower() == ".dockerfile":
        return True
    first = text.split("\n", 1)[0]
    return first.startswith("#!") and re.search(r"\b(ba|z|k|da)?sh\b", first) is not None


def detect_rm_rf(path: Path, text: str, lines: list[str]):
    if not _is_shell(path, text):
        return
    for i, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        m = RE_RM_RF.search(raw)
        if not m:
            continue
        before = raw[:m.start()]
        if re.search(r"\b(echo|printf|cat\s*<<)\b", before) or before.count('"') % 2 or before.count("'") % 2:
            continue  # inside a string or a message, not a command
        args = re.split(r"\s(?:&&|\|\||\|)\s|;", m.group(1))[0]
        for vm in RE_RM_TARGET.finditer(args):
            var = vm.group(1) or vm.group(3)
            mod = vm.group(2) or ""
            if mod.lstrip(":").startswith("?") or (mod.lstrip(":")[:1] in "-=" and len(mod.lstrip(":")) > 1):
                continue  # ${X:?} aborts; ${X:-/some/default} never expands to empty
            guard = (r"(?:-[nd]\s+\"?\$\{?" + re.escape(var) + r"\b|\$\{" + re.escape(var) + r":[?]"
                     r"|-z\s+\"?\$\{?" + re.escape(var) + r"\b[^\n]*\|\|)")
            context = "\n".join(lines[max(0, i - 4):i])
            earlier = "\n".join(lines[max(0, i - 40):i])
            if re.search(r"-z\s+\"?\$\{?" + re.escape(var) + r"\b[^\n]*(?:\n[^\n]*){0,3}?\b(?:exit|return|die)\b", earlier):
                continue  # earlier: if [ -z "$X" ]; then exit 1; fi
            if re.search(guard, context):
                continue  # checked on this line or just above: [ -n "$X" ], ${X:?}
            # the variable must be the whole directory being emptied (`$X/`, `$X/*`)
            if vm.start() > 0 and not args[vm.start() - 1].isspace():
                continue
            if var in SAFE_VARS:
                continue
            if re.search(r"\$\{" + re.escape(var) + r":[?]", args):
                continue
            hint = f"${{{var}:?}}" if not var.isdigit() else f"${{{var}:?missing argument}}"
            yield i, f"`rm` on a path that starts with `${var}`; if it is empty this deletes from `/`. Use `{hint}`."
            break


# --------------------------------------------------------------------------
# detector: migration-lock-queue (Postgres SQL migrations)

RE_ALTER_TABLE = re.compile(r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:\{\{.*?\}\}|[^\s(;{])+)([^;]*)", re.I)
RE_CREATE_INDEX = re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)(?:IF\s+NOT\s+EXISTS\s+)?[\w\"`.]*\s*ON\s+(?:ONLY\s+)?([`\"\[]?[\w.]+[`\"\]]?)", re.I)
RE_CREATED_TABLES = re.compile(r"\bCREATE\s+(?:UNLOGGED\s+|TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"\[]?[\w.]+[`\"\]]?)", re.I)
RE_LOCK_TIMEOUT = re.compile(r"\block_timeout\b", re.I)
RE_MYSQL_HINTS = re.compile(r"\b(ENGINE\s*=|AUTO_INCREMENT\b|MergeTree|ADD\s+PROJECTION|ON\s+CLUSTER)\b|`", re.I)


def _table_name(raw: str) -> str:
    raw = re.sub(r"\{\{.*?\}\}\.?", "", raw)
    return _clean_ident(raw.split(".")[-1])


def _looks_like_migration(path: Path) -> bool:
    p = "/" + _rel(path).lower()
    return any(k in p for k in ("migrat", "/db/", "flyway", "liquibase", "schema_change", "/changes/", "alembic")) or re.match(r"^v?\d+[_.-]", path.name.lower()) is not None


# ---- Django and Alembic migrations (parsed with the Python parser)

MIG_META: dict[str, dict] = {}   # rel path -> {"kind", "node", "deps", "sets_lock_timeout"}
RE_SETS_LOCK_TIMEOUT = re.compile(r"(?<![\w])lock_timeout\b\s*(?:=|TO\b|%3D)\s*'?(?!0\b)[1-9]|-c\s*lock_timeout\s*=\s*[1-9]|-c%20lock_timeout%3D[1-9]", re.I)
DJ_NO_SQL_KWARGS = {"choices", "help_text", "verbose_name", "blank", "validators", "editable", "related_name",
                    "related_query_name", "limit_choices_to", "error_messages", "upload_to", "storage", "default",
                    "auto_now", "auto_now_add"}
DJ_WHAT = {
    "AddField": "adds a column", "AlterField": "changes a column", "RemoveField": "drops a column",
    "RenameField": "renames a column", "AddConstraint": "adds a constraint", "AlterUniqueTogether": "changes a unique constraint",
}


def _ast_str(node, consts=None):
    """Resolve a string from a constant, a module constant, an f-string, text("...")/sa.text("..."), op.f("...") or a list."""
    import ast
    consts = consts or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue) and _ast_str(v.value, consts) is not None:
                parts.append(_ast_str(v.value, consts))
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call) and node.args:
        fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if fn in ("text", "f"):
            return _ast_str(node.args[0], consts)
    if isinstance(node, (ast.List, ast.Tuple)):
        parts = [_ast_str(e, consts) for e in node.elts]
        return " ".join(p for p in parts if p) or None
    return None


def _module_consts(tree) -> dict:
    import ast
    out = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = node.value.value
    return out


def _django_findings(text: str, rel: str):
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    app = rel.split("/migrations/")[0].rsplit("/", 1)[-1] if "/migrations/" in "/" + rel else ""
    name = rel.rsplit("/", 1)[-1][:-3]
    deps = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "dependencies" for t in node.targets):
            for elt in getattr(node.value, "elts", []):
                if isinstance(elt, ast.Tuple) and len(elt.elts) == 2:
                    a, n = (_ast_str(e) for e in elt.elts)
                    if a and n:
                        deps.append((a, n))
    MIG_META[rel] = {"kind": "django", "node": (app, name), "deps": deps,
                     "sets_lock_timeout": bool(RE_SETS_LOCK_TIMEOUT.search(text))}
    if MIG_META[rel]["sets_lock_timeout"]:
        return  # this migration sets its own lock_timeout
    skip = set()  # SeparateDatabaseAndState(state_operations=[...]) never touches the database
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg == "state_operations":
                    skip.update(id(n) for n in ast.walk(k.value))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and id(n) not in skip]

    def opname(c):
        return c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", "")

    def arg(c, pos, key):
        kw = {k.arg: k.value for k in c.keywords if k.arg}
        return kw.get(key) or (c.args[pos] if len(c.args) > pos else None)

    created = {(_ast_str(arg(c, 0, "name")) or "").lower() for c in calls if opname(c) == "CreateModel"}
    for c in sorted(calls, key=lambda c: c.lineno):
        op = opname(c)
        if op == "RunSQL":
            sql = _ast_str(arg(c, 0, "sql")) or ""  # forward SQL only, never reverse_sql
            if re.search(r"\bALTER\s+TABLE\b", sql, re.I):
                yield c.lineno, "`RunSQL` runs `ALTER TABLE` with no `lock_timeout`; it can queue behind a long query and block every query on that table."
            elif re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)", sql, re.I):
                yield c.lineno, "`RunSQL` builds an index without `CONCURRENTLY`; it blocks writes while it builds."
            continue
        if op not in DJ_WHAT and op != "AddIndex":
            continue
        model = (_ast_str(arg(c, 0, "model_name")) or "").lower()
        if not model or model in created:
            continue
        if op == "AlterField":
            yield c.lineno, (f"`AlterField` on existing model `{model}` may change a column with `ALTER TABLE` and no `lock_timeout` "
                             f"(Django records the whole field, so check whether its type, null or length changed; a choices-only change runs no SQL).")
            continue
        if op == "AddIndex":
            yield c.lineno, f"`AddIndex` on existing model `{model}` builds the index without `CONCURRENTLY` and blocks writes; use `AddIndexConcurrently` in a non-atomic migration."
        else:
            yield c.lineno, f"`{op}` on existing model `{model}` {DJ_WHAT[op]} with `ALTER TABLE` and no `lock_timeout`; it can queue behind a long query and block every query on that table."


def detect_python_migration(path: Path, text: str, lines: list[str]):
    """Django and Alembic migrations on Postgres: schema changes that take an ACCESS EXCLUSIVE lock."""
    rel = _rel(path)
    full = "/" + path.resolve().as_posix().lower()
    if "/migrations/" in full and "class Migration" in text and "django.db" in text:
        key = rel if "/migrations/" in "/" + rel else path.resolve().as_posix().split("/migrations/")[0].rsplit("/", 1)[-1] + "/migrations/" + path.name
        yield from _django_findings(text, key)
    elif "/versions/" in full and ("from alembic import op" in text or re.search(r"^revision\s*(?::[^=\n]*)?=", text, re.M)):
        yield from _alembic_findings(text, rel)  # revisions without `op` still link the chain


ALEMBIC_TABLE_ARG = {  # op name -> (positional index of the table, keyword name)
    "add_column": (0, "table_name"), "alter_column": (0, "table_name"), "drop_column": (0, "table_name"),
    "create_index": (1, "table_name"), "create_foreign_key": (1, "source_table"),
    "create_unique_constraint": (1, "table_name"), "create_check_constraint": (1, "table_name"),
}


def _alembic_findings(text: str, rel: str = ""):
    """Parse an Alembic revision with the Python parser so constants, f-strings and batch_alter_table resolve."""
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        rv = re.search(r"^revision\s*(?::\s*\w+\s*)?=\s*['\"](\w+)['\"]", text, re.M)
        dv = re.search(r"^down_revision\s*(?::[^=]+)?=\s*(.+)$", text, re.M)
        MIG_META[rel] = {"kind": "alembic", "node": rv.group(1) if rv else None,
                         "deps": re.findall(r"['\"](\w+)['\"]", dv.group(1)) if dv else [], "sets_lock_timeout": False}
        return
    consts = _module_consts(tree)
    down = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "down_revision" for t in targets) and node.value is not None:
                v = node.value
                down = [e.value for e in getattr(v, "elts", []) if isinstance(e, ast.Constant) and e.value] or \
                       ([v.value] if isinstance(v, ast.Constant) and v.value else [])
            if any(isinstance(t, ast.Name) and t.id == "revision" for t in targets) and isinstance(node.value, ast.Constant):
                consts["revision"] = node.value.value
    MIG_META[rel] = {"kind": "alembic", "node": consts.get("revision"), "deps": down,
                     "sets_lock_timeout": bool(RE_SETS_LOCK_TIMEOUT.search(text))}
    upgrade = next((f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == "upgrade"), None)
    if upgrade is None or MIG_META[rel]["sets_lock_timeout"]:
        return
    found = []  # (call, table from an enclosing batch_alter_table or None, owner name)

    def visit(node, aliases):
        if isinstance(node, ast.With):
            inner = dict(aliases)
            for item in node.items:
                c = item.context_expr
                if (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "batch_alter_table"
                        and isinstance(item.optional_vars, ast.Name) and c.args):
                    inner[item.optional_vars.id] = _ast_str(c.args[0], consts) or ""
            for item in node.items:
                visit(item.context_expr, aliases)
            for child in node.body:
                visit(child, inner)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            owner = node.func.value.id
            if owner == "op":
                found.append((node, None, "op"))
            elif owner in aliases:
                found.append((node, aliases[owner], owner))
        for child in ast.iter_child_nodes(node):
            visit(child, aliases)

    try:
        for stmt in upgrade.body:
            visit(stmt, {})
    except RecursionError:  # absurdly deep expressions: fall back to a flat walk without batch scoping
        found = [(n, None, "op") for n in ast.walk(upgrade) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "op"]
    created = {(_ast_str(c.args[0], consts) or "").lower() for c, _, o in found if c.func.attr == "create_table" and c.args}
    for c, batch_table, owner in sorted(found, key=lambda t: t[0].lineno):
        opname = c.func.attr
        kw = {k.arg: k.value for k in c.keywords if k.arg}
        if opname == "execute":
            sql = _ast_str(c.args[0], consts) if c.args else None
            if sql and re.search(r"\bALTER\s+TABLE\b", sql, re.I):
                yield c.lineno, "`op.execute` runs `ALTER TABLE` with no `lock_timeout`; it can queue behind a long query and block every query on that table."
            continue
        if opname not in ALEMBIC_TABLE_ARG:
            continue
        if batch_table is not None:
            table = batch_table
        else:
            pos, key = ALEMBIC_TABLE_ARG[opname]
            node = kw.get(key) or (c.args[pos] if len(c.args) > pos else None)
            table = _ast_str(node, consts) if node is not None else None
        if not table or table.lower() in created:
            continue
        label = f"{owner}.{opname}"
        if opname == "create_index":
            conc = kw.get("postgresql_concurrently")
            if isinstance(conc, ast.Constant) and conc.value is True:
                continue
            yield c.lineno, (f"`{label}` on existing table `{table}` without `postgresql_concurrently=True` blocks writes while it builds "
                             f"(build it inside `with op.get_context().autocommit_block():`).")
        else:
            yield c.lineno, f"`{label}` on existing table `{table}` runs `ALTER TABLE` with no `lock_timeout`; it can queue behind a long query and block every query on `{table}`."


def detect_migration(path: Path, text: str, lines: list[str]):
    if path.suffix.lower() == ".py":
        yield from detect_python_migration(path, text, lines)
        return
    if path.suffix.lower() != ".sql" or not _looks_like_migration(path):
        return
    rel = _rel(path).lower()
    if "clickhouse" in rel or rel.endswith((".down.sql", "_down.sql", "/down.sql")) or "/down/" in rel:
        return  # not Postgres, or a rollback script
    sql = strip_sql_comments(text)
    if RE_LOCK_TIMEOUT.search(sql):
        return
    if RE_MYSQL_HINTS.search(sql):
        return  # MySQL locking differs; this detector is Postgres-specific
    created = {_table_name(m.group(1)) for m in RE_CREATED_TABLES.finditer(sql)}
    for m in RE_ALTER_TABLE.finditer(sql):
        t = _table_name(m.group(1))
        if t in created or not re.search(r"\w", t):
            continue
        rest = " ".join(m.group(2).split()).upper()
        if rest.startswith(("VALIDATE CONSTRAINT", "SET (", "RESET (", "OWNER TO", "RENAME TO")):
            continue
        yield line_of(sql, m.start()), f"`ALTER TABLE {t}` on an existing table with no `lock_timeout`; it can queue behind a long query and block every query on `{t}`."
    for m in RE_CREATE_INDEX.finditer(sql):
        t = _table_name(m.group(1))
        if t in created:
            continue
        yield line_of(sql, m.start()), f"`CREATE INDEX` on existing table `{t}` without `CONCURRENTLY` blocks writes while it builds."


# --------------------------------------------------------------------------
# detector: retry-without-backoff

RE_TENACITY_RETRY = re.compile(r"^[ \t]*@(?:tenacity\.)?retry\b(?![\w.])", re.M)


def _call_args(text: str, i: int) -> str | None:
    """Return the text inside balanced parentheses starting at the first '(' at/after i (same statement)."""
    j = i
    while j < len(text) and text[j] in " \t":
        j += 1
    if j >= len(text) or text[j] != "(":
        return None
    depth = 0
    for k in range(j, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return text[j + 1:k]
    return None
RE_URLLIB3_RETRY = re.compile(r"\bRetry\(\s*((?:[^()]|\([^()]*\))*)\)")
RE_AXIOS_RETRY = re.compile(r"\baxiosRetry\(\s*((?:[^(){}]|\([^()]*\)|\{[^{}]*\})*)\)")


def detect_retry(path: Path, text: str, lines: list[str]):
    ext = path.suffix.lower()
    if ext == ".py":
        if re.search(r"^[ \t]*(?:import\s+tenacity\b|from\s+tenacity(?:\.\w+)*\s+import\b)", text, re.M):
            for m in re.finditer(r"\b(?:Async)?Retrying\(", text):
                args = _call_args(text, m.end() - 1) or ""
                if "wait" not in args and not text[:m.start()].rstrip().endswith(("class", "def")):
                    yield line_of(text, m.start()), "tenacity `Retrying(...)` with no `wait=`: retries fire back-to-back with no backoff."
            for m in RE_TENACITY_RETRY.finditer(text):
                args = _call_args(text, m.end()) or ""
                few = re.search(r"stop_after_attempt\(\s*(\d+)\s*\)", args)
                if few and int(few.group(1)) - 1 < 3:  # N attempts = N-1 retries
                    continue
                if "wait" not in args:
                    yield line_of(text, m.start()), "tenacity `@retry` with no `wait=`: retries fire back-to-back with no backoff."
        if re.search(r"\bfrom\s+(?:urllib3|requests\.packages\.urllib3|requests\.adapters)(?:\.util)?(?:\.retry)?\s+import\b[^\n]*\bRetry\b|\burllib3\.(?:util\.)?Retry\b", text):
            for m in RE_URLLIB3_RETRY.finditer(text):
                args = m.group(1)
                bf = re.search(r"backoff_factor\s*=\s*([^,)\s]+)", args)
                if not args.strip():
                    continue
                first = args.split(",")[0].strip()
                total = re.search(r"\btotal\s*=\s*(\w+)", args)
                if first in ("0", "False", "None") or (total and total.group(1) in ("0", "False")):
                    continue  # no retries at all
                count = total.group(1) if total else (first if re.fullmatch(r"\d+", first) else None)
                if count is not None and count.isdigit() and int(count) < 3:
                    continue  # one or two immediate retries do not make a retry storm
                if bf is None or re.fullmatch(r"0+(?:\.0*)?", bf.group(1)):
                    if re.search(r"\b(total|connect|read|status)\s*=", args) or re.fullmatch(r"[1-9]\d*", first):
                        yield line_of(text, m.start()), "urllib3 `Retry(...)` with no non-zero `backoff_factor`: retries fire immediately."
    elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        if "axios-retry" in text:
            for m in RE_AXIOS_RETRY.finditer(text):
                few = re.search(r"retries\s*:\s*(\d+)", m.group(1))
                if few and int(few.group(1)) < 3:
                    continue
                if "retryDelay" not in m.group(1):
                    yield line_of(text, m.start()), "`axiosRetry(...)` with no `retryDelay`: axios-retry's default is no delay between retries."


# --------------------------------------------------------------------------
# detector: expired-certificate

CERT_EXT = {".pem", ".crt", ".cer", ".cert"}
RE_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def _cert_not_after(pem: str):
    import ssl
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        tmp.write(pem)
        tmp.close()
        info = ssl._ssl._test_decode_cert(tmp.name)  # type: ignore[attr-defined]
        return ssl.cert_time_to_seconds(info["notAfter"]), info.get("subject")
    except Exception:
        return None, None
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def detect_cert(path: Path, text: str, lines: list[str], now: float | None = None):
    if path.suffix.lower() not in CERT_EXT:
        return
    now = now if now is not None else time.time()
    certs = list(RE_PEM_CERT.finditer(text))
    if len(certs) > 1:
        ends = [_cert_not_after(c.group(0))[0] for c in certs]
        if all(e is not None and e < now for e in ends):
            last = time.strftime("%Y-%m-%d", time.gmtime(max(ends)))
            yield 1, f"Every certificate in this {len(certs)}-certificate bundle has expired (the last on {last})."
        return
    for m in certs:
        not_after, subject = _cert_not_after(m.group(0))
        if not_after is None:
            continue
        days = (not_after - now) / 86400
        cn = ""
        try:
            for rdn in subject or ():
                for k, v in rdn:
                    if k == "commonName":
                        cn = v
        except Exception:
            pass
        label = f" ({cn})" if cn else ""
        when = time.strftime("%Y-%m-%d", time.gmtime(not_after))
        if days < 0:
            yield line_of(text, m.start()), f"Certificate{label} expired on {when}."
        elif days <= 30:
            yield line_of(text, m.start()), f"Certificate{label} expires on {when}, in {int(days)} days."


# --------------------------------------------------------------------------
# detector: unbounded-local-log (Python)

RE_PY_FILEHANDLER = re.compile(r"\blogging\.FileHandler\(|\bFileHandler\(|\blogging\.basicConfig\([^)]*\bfilename\s*=")
RE_PY_ROTATING = re.compile(r"Rotating\w*Handler|WatchedFileHandler|logrotate")


def detect_log(path: Path, text: str, lines: list[str]):
    if path.suffix.lower() != ".py":
        return
    if RE_PY_ROTATING.search(text):
        return
    if not re.search(r"^[ \t]*(?:import\s+[^\n]*\blogging\b|from\s+logging\b)", text, re.M):
        return
    for m in RE_PY_FILEHANDLER.finditer(text):
        yield line_of(text, m.start()), "Logs to a local file with no rotation; it grows until the disk is full."


DETECTORS = {
    "int32-id-exhaustion": detect_int32_ids,
    "xid-wraparound": detect_xid,
    "regex-backtracking": detect_regex,
    "calendar-year-arithmetic": detect_calendar,
    "wall-clock-durations": detect_wallclock,
    "rm-rf-unguarded-var": detect_rm_rf,
    "migration-lock-queue": detect_migration,
    "retry-without-backoff": detect_retry,
    "expired-certificate": detect_cert,
    "unbounded-local-log": detect_log,
}

MINIFIED = re.compile(r"(\.min\.(js|css)|[.-]bundle\.js|\.chunk\.js|-[0-9a-f]{8,}\.(js|css))$|(^|/)(vendor|vendored|third_party|third-party)(/|$)", re.I)
TEST_PATH_HINT = re.compile(r"(^|/)(tests?|spec|specs|__tests__|__mocks__|fixtures?|testdata|examples?|demos?)(/|$)"
                            r"|(^|/)test_[^/]*\.py$|_test\.(py|go|rb)$|\.(test|spec)\.[cm]?[jt]sx?$|_spec\.rb$", re.I)


# --------------------------------------------------------------------------
# scanning

def _looks_vendored(path: Path, raw: bytes) -> bool:
    """Large JS/CSS files with a third-party license banner are bundled libraries the team does not own."""
    if path.suffix.lower() not in {".js", ".mjs", ".cjs", ".css"}:
        return False
    head = raw[:600].decode("utf-8", errors="replace").lower()
    return raw.count(b"\n") > 1500 and re.search(r"@license|copyright|\(c\)|licensed under|mit license", head) is not None


REPO_FACTS: set[str] = set()
# where a project configures its database session: settings, config, Alembic env.py, Postgres/compose/k8s config
RE_CONFIG_FILE = re.compile(r"(^|/)(settings[^/]*\.py|[^/]*config[^/]*\.(py|ya?ml|toml|json|ini)|env\.py|alembic\.ini|[^/]*\.conf|"
                            r"docker-compose[^/]*\.ya?ml|compose[^/]*\.ya?ml|database[^/]*\.py|db\.py|\.env[^/]*)$", re.I)
# an actual, non-zero lock_timeout setting (not `deadlock_timeout`, not a commented-out default)
RE_LOCK_TIMEOUT_SET = re.compile(r"^(?![ \t]*[#;]).*?(?:-c\s*lock_timeout\s*=\s*(?:[1-9]|\{|%s|%\(|\$)|-c%20lock_timeout%3D[1-9]|"
                                 r"\bSET\s+(?:LOCAL\s+|SESSION\s+)?lock_timeout\s*(?:=|TO)\s*'?(?:[1-9]|%s|\{)|"
                                 r"server_settings[^\n]{0,200}?[\"']lock_timeout[\"']\s*:\s*[\"'][1-9]\d*\s*(?:ms|s|min)?[\"'])", re.I | re.M)
RE_LOCK_TIMEOUT_DICT = re.compile(r"[\"']lock_timeout[\"']\s*:\s*[\"'][1-9]\d*\s*(?:ms|s|min)?[\"']", re.I)  # asyncpg server_settings, any layout
RE_LOCK_TIMEOUT_CONF = re.compile(r"^[ \t]*lock_timeout\s*=\s*'?[1-9]", re.I | re.M)  # postgresql.conf
RE_PG_HINT = re.compile(r"django\.db\.backends\.postgresql|postgres(?:ql)?(?:\+\w+)?://|\bpsycopg|\basyncpg\b|\bpostgresql_\w+\s*=|dialect\.name\s*==\s*['\"]postgresql", re.I)
SKIPPED_LARGE: list[Path] = []
SKIPPED_LONG_LINES: list[Path] = []
MAX_LINE = 5000  # longer lines are almost always generated or minified code
DETECTOR_ERRORS: list[str] = []


def _repo_level_hints(root: Path) -> None:
    """When scanning a subfolder, read the project files above it (up to the git root) for Postgres and lock_timeout."""
    here = root if root.is_dir() else root.parent
    for parent in [here, *here.parents][:6]:
        for name in ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.cfg", "Pipfile", "poetry.lock",
                     "uv.lock", "alembic.ini", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "settings.py", ".env"):
            f = parent / name
            try:
                if f.is_file() and f.stat().st_size < 2_000_000:
                    t = f.read_text(errors="replace")
                    if RE_PG_HINT.search(t):
                        REPO_FACTS.add("postgres")
                    if RE_LOCK_TIMEOUT_SET.search(t):
                        REPO_FACTS.add("lock_timeout")
            except OSError:
                pass
        if (parent / ".git").exists():
            break


def iter_files(root: Path, max_bytes: int):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > max_bytes:
                    SKIPPED_LARGE.append(p)
                    continue
            except OSError:
                continue
            yield p


def scan(root: Path, patterns: dict, min_severity: str = "low", max_bytes: int = 1_000_000,
         include_tests: bool = False) -> list[Finding]:
    global _SCAN_ROOT
    _SCAN_ROOT = root.resolve()
    SKIPPED_LARGE.clear()
    REPO_FACTS.clear()
    MIG_META.clear()
    _repo_level_hints(root)
    SKIPPED_LONG_LINES.clear()
    DETECTOR_ERRORS.clear()
    findings: list[Finding] = []
    floor = SEVERITY_RANK[min_severity]
    explicit_file = root.is_file()
    for p in iter_files(root, max_bytes):
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        rel = rel.replace("\\", "/")
        if not explicit_file and not include_tests and TEST_PATH_HINT.search(rel):
            continue
        if not explicit_file and MINIFIED.search(rel):
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        if not explicit_file and _looks_vendored(p, raw):
            continue
        text = raw.decode("utf-8", errors="replace")
        lines = text.split("\n")
        in_mig = "/migrations/" in "/" + rel or "/versions/" in "/" + rel or "/migrate/" in "/" + rel
        if ("lock_timeout" in text and not in_mig and RE_CONFIG_FILE.search(rel) and not TEST_PATH_HINT.search(rel)
                and (RE_LOCK_TIMEOUT_SET.search(text) or (rel.endswith(".conf") and RE_LOCK_TIMEOUT_CONF.search(text))
                     or ("server_settings" in text and RE_LOCK_TIMEOUT_DICT.search(text)))):
            REPO_FACTS.add("lock_timeout")
        if p.suffix.lower() in {".py", ".toml", ".txt", ".cfg", ".ini", ".yml", ".yaml", ".env", ".lock", ".json"} and RE_PG_HINT.search(text):
            REPO_FACTS.add("postgres")
        if not explicit_file and max(map(len, lines)) > MAX_LINE:
            SKIPPED_LONG_LINES.append(p)
            continue
        for pid, fn in DETECTORS.items():
            pat = patterns.get(pid)
            if not pat or SEVERITY_RANK[pat["severity"]] < floor:
                continue
            try:
                hits = list(fn(p, text, lines) or [])
            except Exception as exc:  # a detector bug must never stop the scan
                DETECTOR_ERRORS.append(f"{pid} on {_safe_path(rel)}: {type(exc).__name__}: {_safe_path(exc)}")
                continue
            for ln, detail in hits:
                if ignored(lines, ln):
                    continue
                findings.append(Finding(pid, rel, ln, line_text(lines, ln), detail, pat["severity"]))
    findings = _aggregate_migrations(findings)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.pattern, f.file, f.line))
    return findings


def _migration_depths() -> dict:
    """Position of each Django/Alembic migration in its dependency chain, so 'newest' is the true head.
    Iterative: real projects have chains of 800+ migrations."""
    by_node = {(m["kind"], m["node"]): rel for rel, m in MIG_META.items()}
    parents = {rel: [by_node.get((m["kind"], d)) for d in m["deps"]] for rel, m in MIG_META.items()}
    depth: dict = {}
    for start in MIG_META:
        if start in depth:
            continue
        stack, on_stack = [start], {start}
        while stack:
            rel = stack[-1]
            pending = [p for p in parents[rel] if p and p not in depth and p not in on_stack]
            if pending:
                stack.append(pending[0])
                on_stack.add(pending[0])
                continue
            depth[rel] = 1 + max((depth.get(p, 0) for p in parents[rel] if p), default=0)
            stack.pop()
            on_stack.discard(rel)
    return depth


def _aggregate_migrations(findings: list[Finding]) -> list[Finding]:
    """Old migrations have already run. Report the newest risky migration file and count the rest."""
    mig = [f for f in findings if f.pattern == "migration-lock-queue"]
    if not mig:
        return findings
    # Django/Alembic: one project-wide finding. Drop it when the project sets lock_timeout in its config or is not on Postgres.
    # If most migrations set it themselves, report only the newest one that breaks that convention.
    py = [f for f in mig if f.file.endswith(".py")]
    metas = list(MIG_META.values())
    mostly_set = bool(metas) and sum(m["sets_lock_timeout"] for m in metas) * 2 >= len(metas)
    if py and ("lock_timeout" in REPO_FACTS or "postgres" not in REPO_FACTS):
        mig = [f for f in mig if not f.file.endswith(".py")]
        findings = [f for f in findings if not (f.pattern == "migration-lock-queue" and f.file.endswith(".py"))]
        if not mig:
            return findings
    convention_breakers = mostly_set and py
    def natural(path: str):
        return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", path)]

    def folder(path: str) -> str:
        if path.endswith(".py"):
            return "__python__"  # Django/Alembic: one runner setting fixes every app
        parts = path.split("/")[:-1]  # directories only; the outermost migrations folder wins
        for k in range(len(parts)):
            if "migrat" in parts[k].lower() or parts[k].lower() in ("changes", "flyway"):
                return "/".join(parts[:k + 1])
        return "/".join(parts)

    keep: list[Finding] = []
    groups: dict[str, list[Finding]] = {}
    for f in mig:
        groups.setdefault(folder(f.file), []).append(f)
    for _, items in groups.items():
        depth = _migration_depths()
        definite = {f.file for f in items if not f.detail.startswith("`AlterField`")}
        conv = bool(convention_breakers) and all(f.file.endswith(".py") for f in items)
        files = sorted({f.file for f in items},
                       key=lambda x: (() if conv else (x in definite,)) + (depth.get(x, -1), natural(x.rsplit("/", 1)[-1]), natural(x)))
        newest = [f for f in items if f.file == files[-1]]
        if conv:
            others = len(files) - 1
            newest[0].detail += (" Most of this project's migrations set `lock_timeout` themselves; this one does not"
                                 + (f" ({others} older migration file(s) also do not)." if others else "."))
        elif len(files) > 1:
            where = "in this project" if newest[0].file.endswith(".py") else "in this folder"
            if MIG_META.get(newest[0].file, {}).get("kind") == "alembic":
                how = ("set `lock_timeout` for migrations, e.g. `connect_args={\"options\": \"-c lock_timeout=5s\"}` on the engine in env.py "
                       "(asyncpg: `connect_args={\"server_settings\": {\"lock_timeout\": \"5s\"}}`), "
                       "or `op.execute(\"SET LOCAL lock_timeout = '5s'\")` at the top of each `upgrade()`")
            elif newest[0].file.endswith(".py"):
                how = ("set `lock_timeout` for migrations, e.g. `\"OPTIONS\": {\"options\": \"-c lock_timeout=5s\"}` on a database alias used "
                       "only for migrations (it applies to all traffic on that alias, and PgBouncer in transaction mode ignores it), "
                       "or use django-pg-zero-downtime-migrations")
            else:
                how = "set `lock_timeout` in your migration runner and build indexes `CONCURRENTLY`"
            newest[0].detail += f" {len(files) - 1} earlier migration file(s) {where} have the same issue; {how}."
        if len(newest) > 1:
            newest[0].detail += f" (+{len(newest) - 1} more operation(s) in this file, lines {', '.join(str(x.line) for x in newest[1:6])}{', ...' if len(newest) > 6 else ''}.)"
        keep.append(newest[0])  # one finding per migrations group: the fix is one runner setting
    return [f for f in findings if f.pattern != "migration-lock-queue"] + keep


# --------------------------------------------------------------------------
# output

class Style:
    def __init__(self, color: bool):
        self.color = color

    def __call__(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.color else s


def _incident_line(inc: dict) -> str:
    date = f" ({inc['date']})" if inc.get("date") else ""
    return f"{inc['org']}{date}"


def _key_kind(f: "Finding") -> str | None:
    if f.pattern != "int32-id-exhaustion":
        return None
    return "fk" if "foreign key" in f.detail or "reference" in f.detail or "column `" in f.detail else "pk"


def _relation(inc: dict, f: "Finding") -> str:
    """An incident is 'same' only if it shares the mechanism of this particular finding."""
    rel = inc.get("relation", "same")
    kind = _key_kind(f)
    if rel == "same" and kind and inc.get("key") != kind:
        return "related"
    return rel


def _incident_summary(incs: list[dict]) -> str:
    by_org: dict[str, list[dict]] = {}
    for i in incs:
        by_org.setdefault(i["org"], []).append(i)
    parts = []
    for org, items in by_org.items():
        if len(items) == 1:
            parts.append(_incident_line(items[0]))
        else:
            dates = [i["date"] for i in items if i.get("date")]
            parts.append(f"{org} ({', '.join(dates)})" if len(dates) == len(items) else f"{org} ({len(items)} incidents)")
    return "; ".join(parts[:4]) + (f"; +{len(parts) - 4} more" if len(parts) > 4 else "")


def render_text(findings: list[Finding], patterns: dict, scanned: str, color: bool, checked: int = 0) -> str:
    st = Style(color)
    out = []
    sev_style = {"high": "1;31", "medium": "1;33", "low": "1;36"}
    if not findings:
        out.append(st("1;32", "No matches.") + f" Checked {scanned} against {checked} outage patterns.")
        out.append("No match means no finding. Run the review checklist (SKILL.md) for the patterns a scanner cannot see.")
        return "\n".join(out)
    groups: list[list[Finding]] = []
    for f in findings:
        if groups and groups[-1][0].pattern == f.pattern and groups[-1][0].file == f.file and _key_kind(groups[-1][0]) == _key_kind(f):
            groups[-1].append(f)
        else:
            groups.append([f])
    for g in groups:
        f = g[0]
        p = patterns[f.pattern]
        out.append(st(sev_style[f.severity], f"✖ {p['title']}") + st("2", f"  [{f.pattern}, {f.severity}]"))
        snippet = f.snippet if len(f.snippet) <= 90 else f.snippet[:87] + "..."
        out.append(f"  {st('1', f'{f.file}:{f.line}')}  {snippet}")
        out.append(f"  {f.detail}")
        if len(g) > 1:
            more = ", ".join(str(x.line) for x in g[1:8]) + (", ..." if len(g) > 8 else "")
            out.append(f"  + {len(g) - 1} more in this file ({'line' if len(g) == 2 else 'lines'} {more})")
        same = [i for i in p["incidents"] if _relation(i, f) == "same"]
        related = [i for i in p["incidents"] if _relation(i, f) == "related"]
        if same:
            out.append("  " + st("35", "Same root cause as: ") + _incident_summary(same))
        if related:
            out.append("  " + st("35", "Related outage" + ("s" if len(related) > 1 else "") + ": ") + _incident_summary(related))
        out.append("  " + st("2", (same or related)[0]["url"]))
        out.append("  " + st("32", "Fix: ") + p["fix"])
        out.append("")
    n_pat = len({f.pattern for f in findings})
    out.append(st("1", f"{len(findings)} finding(s), {n_pat} pattern(s).") + " Each has the code shape of a failure behind the public incidents listed above; check the context before acting.")
    return "\n".join(out)


def render_json(findings: list[Finding], patterns: dict) -> str:
    items = []
    for f in findings:
        p = patterns[f.pattern]
        d = asdict(f)
        d["title"] = p["title"]
        d["fix"] = p["fix"]
        d["incidents"] = [{"org": i["org"], "date": i.get("date"), "url": i["url"], "relation": _relation(i, f)} for i in p["incidents"]]
        items.append(d)
    return json.dumps({"version": __version__, "findings": items}, indent=2)


def render_list(patterns: dict) -> str:
    out = []
    for p in patterns.values():
        tag = "scanner" if p["detector"] == "auto" else "review "
        out.append(f"{tag}  {p['id']:<34} {p['title']}  ({len(p['incidents'])} incident(s))")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="outagehunt", description="Find code that matches the root cause of real public outages.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true", help="machine-readable output (same as --format json)")
    ap.add_argument("--format", choices=["text", "json", "github", "markdown"], default=None,
                    help="github: annotations for GitHub Actions plus a job summary; markdown: a report table")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "never"], default="low",
                    help="exit 1 only if a finding is at least this severe (default: any finding)")
    ap.add_argument("--min-severity", choices=["low", "medium", "high"], default="medium",
                    help="default: medium (use 'low' to include wall-clock and log-rotation checks)")
    ap.add_argument("--include-tests", action="store_true", help="also scan test and example directories")
    ap.add_argument("--list", action="store_true", help="list every pattern in the atlas")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--color", action="store_true", help="force colored output")
    ap.add_argument("--max-file-kb", type=int, default=1000)
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(errors="replace")  # e.g. Windows CI with a cp1252 console
    except (AttributeError, ValueError):
        pass

    patterns = load_patterns()
    if args.list:
        print(render_list(patterns))
        return 0
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"outagehunt: {args.path}: no such file or directory", file=sys.stderr)
        return 2
    findings = scan(root, patterns, args.min_severity, args.max_file_kb * 1024, args.include_tests)
    fmt = args.format or ("json" if args.json else "text")
    prefix = _workspace_prefix(root)
    if fmt == "json":
        print(render_json(findings, patterns))
    elif fmt == "github":
        print(render_github(findings, patterns, prefix))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write(render_markdown(findings, patterns, prefix) + "\n")
    elif fmt == "markdown":
        print(render_markdown(findings, patterns, prefix))
    else:
        color = args.color or (sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None)
        checked = sum(1 for p in patterns.values() if p["detector"] == "auto" and SEVERITY_RANK[p["severity"]] >= SEVERITY_RANK[args.min_severity])
        print(render_text(findings, patterns, args.path, color, checked))
    if SKIPPED_LARGE:
        print(f"note: skipped {len(SKIPPED_LARGE)} file(s) larger than {args.max_file_kb} KB, e.g. {_safe_path(SKIPPED_LARGE[0])}; "
              f"raise --max-file-kb to include them", file=sys.stderr)
    if SKIPPED_LONG_LINES:
        print(f"note: skipped {len(SKIPPED_LONG_LINES)} file(s) with lines over {MAX_LINE} characters (generated or minified), "
              f"e.g. {_safe_path(SKIPPED_LONG_LINES[0])}; pass a file directly to scan it", file=sys.stderr)
    for err in DETECTOR_ERRORS[:5]:
        print(f"warning: detector error, {err}", file=sys.stderr)
    if args.fail_on == "never":
        return 0
    return 1 if any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in findings) else 0


def _safe_path(p) -> str:
    """File names come from the scanned repo; escape them so they cannot inject workflow commands on stderr."""
    return str(p).encode("unicode_escape").decode()


def _workspace_prefix(root: Path) -> str:
    """Paths in annotations must be relative to the repository root (the current directory in GitHub Actions)."""
    try:
        rel = root.relative_to(Path.cwd().resolve()) if root.is_dir() else root.parent.relative_to(Path.cwd().resolve())
    except ValueError:
        return ""
    rel = rel.as_posix()
    return "" if rel in ("", ".") else rel + "/"


def _gh_escape(s: str, prop: bool = False) -> str:
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return s.replace(":", "%3A").replace(",", "%2C") if prop else s


def render_github(findings: list[Finding], patterns: dict, prefix: str = "") -> str:
    out = []
    for f in findings:
        p = patterns[f.pattern]
        level = "error" if f.severity == "high" else "warning"
        same = [i for i in p["incidents"] if _relation(i, f) == "same"]
        related = [i for i in p["incidents"] if _relation(i, f) == "related"]
        cite = ("Same root cause as: " + _incident_summary(same)) if same else ("Related outage: " + _incident_summary(related))
        msg = f"{f.detail}\n{cite}\n{(same or related)[0]['url']}\nFix: {p['fix']}"
        title = f"OutageHunter: {p['title']}"
        out.append(f"::{level} file={_gh_escape(prefix + f.file, True)},line={f.line},title={_gh_escape(title, True)}::{_gh_escape(msg)}")
    if len(findings) > 10:
        out.append(f"::notice title=OutageHunter::{len(findings)} findings. GitHub shows a limited number of annotations per step; "
                   f"every finding is in the job summary.")
    return "\n".join(out) if out else "::notice title=OutageHunter::No matches."


def render_markdown(findings: list[Finding], patterns: dict, prefix: str = "") -> str:
    if not findings:
        return "### OutageHunter\n\nNo matches. No match means no finding."
    rows = ["### OutageHunter", "", f"**{len(findings)} finding(s)** with the code shape of a failure behind a public outage.", "",
            "| Severity | Pattern | Where | Same root cause as | Fix |", "|---|---|---|---|---|"]
    for f in findings:
        p = patterns[f.pattern]
        same = [i for i in p["incidents"] if _relation(i, f) == "same"]
        related = [i for i in p["incidents"] if _relation(i, f) == "related"]
        first = (same or related)[0]
        cite = f"[{_incident_summary(same or related)}]({first['url']})" + ("" if same else " *(related)*")
        cell = lambda x: x.replace("|", "\\|").replace("\n", " ")
        where = cell(f"{prefix}{f.file}:{f.line}")
        rows.append(f"| {f.severity} | {cell(p['title'])} | `{where}` | {cell(cite)} | {cell(p['fix'])} |")
    return "\n".join(rows)


if __name__ == "__main__":
    sys.exit(main())

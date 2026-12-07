"""Ikkala model uchun belgi (feature) ajratish funksiyalari."""
import math
import re
from collections import Counter
from difflib import SequenceMatcher

import numpy as np

# ---------------------------------------------------------------------------
# MODEL 1: statik kod belgilari
# ---------------------------------------------------------------------------
STRING_RE = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")
SQL_KW_RE = re.compile(r"\b(select|insert|update|delete|from|where|union|order\s+by|values)\b", re.I)
SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"auth|credential|client[_-]?secret|db[_-]?pass|conn(ection)?[_-]?str)", re.I)
CONCAT_RE = re.compile(r"(\+\s*\w|\w\s*\+|\.\s*\$\w|%\s*\(|%s|\{\w*\}|\$\{|f['\"]|\.format\(|\|\|)")
PARAM_RE = re.compile(r"(\?|:\w+|%s\s*['\"]\s*,|\$\d|@\w+)")
ENV_RE = re.compile(r"(os\.environ|getenv|process\.env|System\.getenv|\$_ENV|config\[|settings\.|vault|"
                    r"secrets?manager|\benv\(|\$\{[A-Za-z_]|%\([A-Za-z_]|#\{[A-Za-z_])", re.I)
DEF_RE = re.compile(r"^\s*(@|def |function |func |public |private |protected |static |class |void )")
KNOWN_KEY_RE = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_(live|test)_[A-Za-z0-9]{16,}|xox[bap]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC )?PRIVATE KEY)")
PLACEHOLDER_RE = re.compile(r"(changeme|your[_-]?(password|key|token)|<[^>]+>|xxx+|\*\*\*+|example|placeholder|dummy|todo)", re.I)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def normalize_code(line: str) -> str:
    """Kod satrini normallashtirish: identifikator nomlari saqlanadi,
    satr literallari mazmuni qisqartiriladi (model nomlardan emas, tuzilmadan o'rgansin)."""
    line = line.strip()

    def repl(m):
        body = m.group(0)[1:-1]
        if SQL_KW_RE.search(body):
            return '"' + body.lower() + '"'
        ent = shannon_entropy(body)
        tag = "STRHI" if (len(body) >= 12 and ent > 3.5) else ("STRLO" if body else "STREMPTY")
        return f'"{tag}"'

    return STRING_RE.sub(repl, line)


def static_handcrafted(line: str) -> list:
    """Satr uchun 12 ta qo'lda tuzilgan raqamli belgi."""
    literals = [m.group(0)[1:-1] for m in STRING_RE.finditer(line)]
    max_ent = max((shannon_entropy(s) for s in literals), default=0.0)
    max_len = max((len(s) for s in literals), default=0)
    has_sql = 1.0 if SQL_KW_RE.search(line) else 0.0
    has_concat = 1.0 if CONCAT_RE.search(line) else 0.0
    has_param = 1.0 if PARAM_RE.search(line) else 0.0
    secret_name = 1.0 if SECRET_NAME_RE.search(line) else 0.0
    assign_literal = 1.0 if re.search(r"[=:]\s*['\"][^'\"]{3,}['\"]", line) else 0.0
    env = 1.0 if ENV_RE.search(line) else 0.0
    known_key = 1.0 if KNOWN_KEY_RE.search(line) else 0.0
    placeholder = 1.0 if PLACEHOLDER_RE.search(line) else 0.0
    exec_call = 1.0 if re.search(r"(execute|query|exec|rawQuery|prepareStatement|createStatement|mysqli_query|cursor)", line, re.I) else 0.0
    # qiymat chaqiruv/so'rov/render natijasidan keladimi (maxfiy LITERAL emas) -> xavfsiz signal
    value_from_call = 1.0 if re.search(
        r"(request\.(form|args|query|params|body|POST|GET)|getpass|input\(|prompt\(|"
        r"BuildConfig\.|get_secret|keyring\.get)", line, re.I) else 0.0
    # literalda HTML teglari bormi (shablon matni, maxfiy emas)
    html_literal = 1.0 if any(("<" in s and ">" in s) for s in literals) else 0.0
    # def/decorator/class qatori — maxfiy qiymat tayinlash emas
    decl = 1.0 if DEF_RE.match(line) else 0.0
    return [max_ent, min(max_len, 80) / 80.0, has_sql, has_concat, has_param, secret_name,
            assign_literal, env, known_key, placeholder, exec_call, len(literals),
            value_from_call, html_literal, decl]


STATIC_HANDCRAFTED_NAMES = ["max_entropy", "max_literal_len", "has_sql_kw", "has_concat", "has_param_placeholder",
                            "secret_like_name", "assign_literal", "env_lookup", "known_key_format",
                            "placeholder_value", "exec_call", "n_literals", "value_from_call", "html_literal", "decl"]


# ---------------------------------------------------------------------------
# MODEL 2: dinamik (HTTP zond) belgilari
# ---------------------------------------------------------------------------
SQL_ERROR_RE = re.compile(
    r"(sql syntax|mysql_fetch|mysqli_|mysql_num_rows|mysql_query|"
    r"ORA-\d{4,5}|sqlite3?\.|SQLITE_ERROR|unterminated quoted string|"
    r"pg_query|pg_exec|PostgreSQL.*ERROR|PSQLException|syntax error at or near|"
    r"Unclosed quotation mark|Microsoft OLE DB|System\.Data\.SqlClient|ODBC SQL Server|"
    r"SQLSTATE\[|SQLSTATE|near \".*\": syntax error|unrecognized token|"
    r"You have an error in your SQL|MariaDB|MySqlException|"
    r"java\.sql\.SQLException|JDBC|PDOException|"
    r"quoted string not properly terminated|SQL command not properly ended|"
    r"invalid input syntax for|mssql_query|unterminated string|"
    r"Incorrect syntax near|Conversion failed when converting|"
    r"Column count doesn.t match|Table.*doesn.t exist|"
    r"Unknown column|Duplicate entry.*for key|ODBC)", re.I)
SUCCESS_RE = re.compile(r"(logout|log out|chiqish|dashboard|welcome|xush kelibsiz|my account|profil|admin panel)", re.I)
FAIL_RE = re.compile(r"(invalid|incorrect|wrong|failed|noto'g'ri|xato|denied|unauthori[sz]ed|forbidden|not found|topilmadi|login required)", re.I)

PROBE_TYPES = ["sqli", "auth", "idor"]

DYNAMIC_FEATURE_NAMES = [
    "probe_sqli", "probe_auth", "probe_idor",
    "status_base_2xx", "status_probe_2xx", "status_changed",
    "sim_probe_base",       # zond javobi va bazaviy javob o'xshashligi
    "sim_alt_base",         # muqobil zond (false-payload / boshqa foydalanuvchi) va bazaviy o'xshashlik
    "sim_probe_alt",        # zond va muqobil zond o'xshashligi
    "len_ratio",            # |len(probe)-len(base)| / max(len)
    "sql_error",            # SQL xato matni mavjudligi
    "success_kw", "fail_kw",
    "new_session_cookie", "redirect",
    "time_delta",           # javob vaqti farqi (s)
    "foreign_marker",       # javobda boshqa foydalanuvchi belgisi (IDOR)
]


def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    a, b = a[:4000], b[:4000]
    return SequenceMatcher(None, a, b, autojunk=False).quick_ratio() * 0.5 + \
        SequenceMatcher(None, a, b).ratio() * 0.5


def dynamic_vector(obs: dict) -> np.ndarray:
    """obs - zond kuzatuvi (scanner tomonidan to'ldiriladi)."""
    pt = obs.get("probe_type", "sqli")
    base, probe, alt = obs.get("base_body", ""), obs.get("probe_body", ""), obs.get("alt_body", "")
    sb, sp = obs.get("base_status", 200), obs.get("probe_status", 200)
    lb, lp = len(base), len(probe)
    vec = [
        1.0 if pt == "sqli" else 0.0,
        1.0 if pt == "auth" else 0.0,
        1.0 if pt == "idor" else 0.0,
        1.0 if 200 <= sb < 300 else 0.0,
        1.0 if 200 <= sp < 300 else 0.0,
        1.0 if sb != sp else 0.0,
        similarity(probe, base),
        similarity(alt, base) if alt else 0.0,
        similarity(probe, alt) if alt else 0.0,
        abs(lp - lb) / max(lp, lb, 1),
        1.0 if ((SQL_ERROR_RE.search(probe) or SQL_ERROR_RE.search(obs.get("error_body", "")))
                and not SQL_ERROR_RE.search(base)) else 0.0,
        1.0 if SUCCESS_RE.search(probe) else 0.0,
        1.0 if FAIL_RE.search(probe) else 0.0,
        1.0 if obs.get("new_cookie") else 0.0,
        1.0 if obs.get("redirect") else 0.0,
        min(max(obs.get("probe_time", 0.0) - obs.get("base_time", 0.0), -1.0), 10.0),
        1.0 if obs.get("foreign_marker") else 0.0,
    ]
    return np.array(vec, dtype=float)

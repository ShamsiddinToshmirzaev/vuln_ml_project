"""Statik SQL Injection uchun imzo/taint asosidagi aniqlash (ko'p tilli).

Model 1 (ML) keng evristika beradi; bu modul xavfli SQL-qurilish naqshlarini aniq va
NOMI bilan topadi — foydalanuvchi kiritmasi yoki o'zgaruvchi SQL so'roviga xavfsiz bo'lmagan
tarzda qo'shilganda. Parametrlangan so'rovlar (`?`, `%s` + kortej, `:name`, `$1`) mos kelmaydi.

Qamrab oladigan tillar: Python, PHP, Java, JavaScript/Node, C#, Go, Ruby.
"""
import re

_SQL = r"(?:select|insert\s+into|update|delete\s+from|union(?:\s+all)?\s+select|from|where|order\s+by|drop\s+table|exec(?:ute)?)"
# SQL kalit so'zi bo'lgan satr literali (ichi)
_SQLSTR = r"['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*"

SQLI_PATTERNS = [
    # 1) Satr konkatenatsiyasi: "....SQL...." + var   yoki   var + "....SQL...."
    ("SQL satriga konkatenatsiya (+)",
     re.compile(_SQLSTR + r"['\"]\s*\+\s*\w", re.I)),
    ("O'zgaruvchi + SQL satri (konkatenatsiya)",
     re.compile(r"\w\s*\+\s*['\"][^'\"]*\b" + _SQL + r"\b", re.I)),
    # 2) Python f-string ichida ifoda: f"....SQL....{var}..."
    ("Python f-string ichida SQL (interpolatsiya)",
     re.compile(r"\bf['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*\{[^}]+\}", re.I)),
    # 3) .format(): "....SQL....".format(var)
    (".format() bilan SQL qurish",
     re.compile(_SQLSTR + r"['\"]\s*\.\s*format\s*\(", re.I)),
    # 4) % formatlash operatori: "....SQL....%s...." % var   (kortej/param emas)
    ("% operatori bilan SQL qurish",
     re.compile(_SQLSTR + r"['\"]\s*%\s*[\w(\[]", re.I)),
    # 5) PHP konkatenatsiya va to'g'ridan-to'g'ri superglobal: "....SQL...." . $var  /  $_GET/$_POST ichida
    ("PHP: SQL satriga $o'zgaruvchi (konkatenatsiya)",
     re.compile(_SQLSTR + r"['\"]\s*\.\s*\$", re.I)),
    ("PHP: SQL ichida superglobal ($_GET/$_POST/$_REQUEST)",
     re.compile(r"['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*\$_(get|post|request|cookie)", re.I)),
    # 6) Ruby/JS shablon interpolatsiyasi: "....SQL....#{..}"  yoki  `....SQL....${..}`
    ("Ruby interpolatsiyasi SQL ichida (#{...})",
     re.compile(r"['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*#\{[^}]+\}", re.I)),
    ("Ruby: so'rov metodida interpolatsiya (#{...})",
     re.compile(r"\.(?:where|find_by_sql|exec_query|execute|select_all|pluck)\s*\(\s*['\"][^'\"]*#\{[^}]+\}", re.I)),
    ("JS shablon-literal SQL ichida (${...})",
     re.compile(r"`[^`]*\b" + _SQL + r"\b[^`]*\$\{[^}]+\}", re.I)),
    # 7) Go fmt.Sprintf bilan SQL
    ("Go: fmt.Sprintf bilan SQL qurish",
     re.compile(r"Sprintf\(\s*['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*%[sdvq]", re.I)),
    # 8) Raw query ichida interpolatsiya: execute/query(f"...") allaqachon yuqorida; qo'shimcha
    ("Bajariladigan so'rovда konkatenatsiya",
     re.compile(r"(?:execute|executeQuery|rawQuery|query|exec)\s*\(\s*['\"][^'\"]*\b" + _SQL + r"\b[^'\"]*['\"]\s*[+.]\s*\w", re.I)),
]

# Parametrlangan (xavfsiz) belgilar — mavjud bo'lsa, FP ehtimolini kamaytirish
SAFE_PARAM = re.compile(r"(\?\s*['\"]?\s*,|%s['\"]?\s*,|:\w+\b|\$\d\b|@\w+\b|VALUES\s*\(\s*\?)", re.I)


def scan_line(line: str):
    """Satrdagi xavfli SQL-qurilish naqshlarini qaytaradi: [(naqsh_nomi, qisqa_parcha)]."""
    hits = []
    seen = set()
    for name, rx in SQLI_PATTERNS:
        m = rx.search(line)
        if m and name not in seen:
            seen.add(name)
            frag = m.group(0)
            hits.append((name, frag[:120]))
    return hits

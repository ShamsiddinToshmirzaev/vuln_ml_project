"""Hardcoded credentials uchun keng imzo (signature) asosidagi aniqlash.

Model 1 (ML) keng evristika beradi; bu modul esa ko'plab aniq maxfiy ma'lumot turlarini
(AWS, GitHub, Stripe, Google, Slack, private key, JWT, ulanish satrlari va h.k.) nomi bilan
aniqlaydi — gitleaks/trufflehog uslubida. Shunday qilib qamrov kengayadi va natija aniqроq
("AWS Access Key" kabi).
"""
import re

from .features import ENV_RE, PLACEHOLDER_RE, shannon_entropy

# (nom, regex) — yuqori ishonchli imzolar
SIGNATURES = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", re.compile(r"(?i)aws.{0,20}(secret|private).{0,20}['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("GitHub Fine-grained PAT", re.compile(r"\bgithub_pat_[0-9a-zA-Z_]{22,}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[0-9A-Za-z\-_]{20}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Za-z_/]+")),
    ("Stripe Secret Key", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{24,}\b")),
    ("Stripe Test Key", re.compile(r"\b[rs]k_test_[0-9a-zA-Z]{24,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Google OAuth Client", re.compile(r"[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com")),
    ("Twilio SID/Key", re.compile(r"\b(AC|SK)[0-9a-fA-F]{32}\b")),
    ("SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("Mailgun API Key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("npm Token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI Token", re.compile(r"\bpypi-AgEIcHlwaS[A-Za-z0-9_\-]{20,}")),
    ("Heroku/DigitalOcean/UUID Secret", re.compile(r"(?i)(heroku|digitalocean|do).{0,15}['\"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]")),
    ("Azure Storage Key", re.compile(r"AccountKey=[A-Za-z0-9+/]{76}==")),
    ("Private Key (PEM/OpenSSH)", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JSON Web Token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("HTTP Basic Auth header", re.compile(r"(?i)authorization\s*:\s*basic\s+[A-Za-z0-9+/=]{8,}")),
    ("HTTP Bearer token", re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{15,}")),
    ("URL bilan ulanish-satri (user:parol)", re.compile(r"(?i)(postgres|postgresql|mysql|mongodb(\+srv)?|redis|amqp|ftp|sftp|https?)://[^:/\s]+:[^@/\s]{3,}@[^\s'\"]+")),
    ("Basic-auth URL", re.compile(r"://[A-Za-z0-9._%\-]+:[^@/\s]{3,}@")),
]

# Umumiy: maxfiy-nomli o'zgaruvchiга literal qiymat tayinlash
GENERIC_ASSIGN = re.compile(
    r"""(?i)\b(pass(word|wd)?|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|
        auth[_-]?token|token|client[_-]?secret|db[_-]?pass|jwt[_-]?secret|
        encryption[_-]?key|signing[_-]?key)\b\s*[:=]\s*['"]([^'"\s]{6,})['"]""",
    re.X)


def mask(value: str) -> str:
    if len(value) <= 6:
        return value[:2] + "***"
    return value[:3] + "*" * min(len(value) - 3, 14)


def scan_line(line: str, mask_value: bool = False):
    """Satrdagi maxfiy ma'lumotlarni qaytaradi: [(tur_nomi, qiymat)].
    mask_value=True bo'lsa qiymat niqoblanadi; default — to'liq ko'rsatiladi."""
    def show(v):
        return mask(v) if mask_value else v

    hits = []
    seen = set()
    for name, rx in SIGNATURES:
        m = rx.search(line)
        if m and name not in seen:
            seen.add(name)
            frag = m.group(0)
            hits.append((name, show(frag) if len(frag) < 120 else frag[:60] + "...[private key]"))
    # aniq imzo bo'lsa, kengroq/umumiy qoidalar takror bermasin
    names = {n for n, _ in hits}
    if "URL bilan ulanish-satri (user:parol)" in names:
        hits = [(n, v) for n, v in hits if n != "Basic-auth URL"]
        names = {n for n, _ in hits}
    # umumiy tayinlash — faqat boshqa imzo topilmagan va literal/placeholder/env bo'lmaganда
    if not names:
        gm = GENERIC_ASSIGN.search(line)
        if gm and not ENV_RE.search(line):
            val = gm.group(gm.lastindex)
            if not PLACEHOLDER_RE.search(val) and shannon_entropy(val) > 1.5:
                hits.append(("Qattiq yozilgan parol/kalit (tayinlash)", show(val)))
    return hits

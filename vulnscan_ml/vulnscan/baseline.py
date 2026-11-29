"""Taqqoslash uchun an'anaviy qoidaga asoslangan (regex/signature) detektorlar.
Dissertatsiyada ML modellarining afzalligini ko'rsatish uchun bazaviy chiziq (baseline)."""
import re

from .features import SQL_ERROR_RE

SQLI_RE = re.compile(r"(select|insert|update|delete)\b.*(\"\s*\+|'\s*\+|\+\s*\"|%\s*\w|\.format\(|f\"|\$\{|\.\s*\$)", re.I)
SECRET_RE = re.compile(r"(password|passwd|pwd|secret|api_?key|token)\w*\s*[=:]\s*['\"][^'\"]{4,}['\"]", re.I)


def static_rule(line: str) -> str:
    if SQLI_RE.search(line):
        return "sqli"
    if SECRET_RE.search(line):
        return "hardcoded_credential"
    return "safe"


def dynamic_rule(obs: dict) -> str:
    pt = obs["probe_type"]
    probe = obs.get("probe_body", "") + obs.get("error_body", "")
    if pt == "sqli":
        return "sqli" if SQL_ERROR_RE.search(probe) else "normal"
    if pt == "auth":
        return "default_credential" if obs.get("probe_status") in (301, 302, 303) else "normal"
    if pt == "idor":
        return "idor" if obs.get("probe_status") == 200 else "normal"
    return "normal"

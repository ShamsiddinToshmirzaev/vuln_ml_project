"""Autentifikatsiyasiz shaxsga doir ma'lumotlar oshkor bo'lishini aniqlash
(Sensitive Data Exposure / PII Leakage — CWE-359).

Login qilmasdan (autentifikatsiyasiz) foydalanuvchiga tegishli shaxsiy
ma'lumotlarni qaytaradigan endpointlarni topadi:
  • API endpointlar: /api/users, /api/profiles, /api/clients, ...
  • JSON javoblardagi PII maydonlar: email, phone, passport, address, ...
  • HTML sahifalardagi PII — ko'p foydalanuvchi ma'lumotlari jadvallari

Tekshiruv mantiqiy (rule-based, ML emas), lekin ScanResult'ga Finding
sifatida qo'shiladi va hisobotda ko'rsatiladi.
"""
import re
from urllib.parse import urljoin

# ---- PII regex naqshlari ----
# Email
EMAIL_RE = re.compile(
    r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
)

# Telefon raqamlari (xalqaro va O'zbekiston formatlari)
PHONE_RE = re.compile(
    r'(?:\+998|998|0)[\s\-]?\d{2}[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}'  # O'zbekiston
    r'|(?:\+?[1-9]\d{0,2})[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{2,4}',  # Xalqaro
)

# Passport (O'zbekiston: AA1234567, umumiy)
PASSPORT_RE = re.compile(
    r'\b[A-Z]{2}\s?\d{7}\b',  # O'zbekiston formati
)

# JSHSHIR / INN (O'zbekiston 14 xonali)
JSHSHIR_RE = re.compile(
    r'\b\d{14}\b',
)

# Karta raqami (16 xonali, bo'shliqlar bilan)
CARD_RE = re.compile(
    r'\b(?:\d{4}[\s\-]?){3}\d{4}\b',
)

# PII kalitlari (JSON kalitlari yoki HTML jadval sarlavhalari)
PII_KEYS_RE = re.compile(
    r'\b(?:email|e[-_]?mail|phone|telefon|tel_raqam|mobile|passport|pasport|'
    r'address|manzil|birth[-_]?date|tug[\'i]lgan|inn|jshshir|pinfl|'
    r'fio|first[-_]?name|last[-_]?name|familiya|ism|otasining|'
    r'password|parol|ssn|social[-_]?security|card[-_]?number|'
    r'karta|salary|maosh|ish[-_]?haqi)\b',
    re.I,
)

# Tibbiy ma'lumot kalitlari
MEDICAL_KEYS_RE = re.compile(
    r'\b(?:diagnoz|diagnosis|kasallik|disease|blood[-_]?type|qon[-_]?guruhi|'
    r'allerg|dori|medication|patient|bemor)\b',
    re.I,
)

# ---- Nomzod API endpointlar ----
PII_API_PATHS = [
    "/api/users", "/api/user", "/api/profiles", "/api/profile",
    "/api/clients", "/api/client", "/api/customers", "/api/customer",
    "/api/employees", "/api/employee", "/api/staff",
    "/api/members", "/api/member",
    "/api/accounts", "/api/account",
    "/api/contacts", "/api/contact",
    "/api/people", "/api/persons",
    "/api/students", "/api/student",
    "/api/teachers", "/api/teacher",
    "/api/patients", "/api/patient",
    "/api/data/users", "/api/v1/users", "/api/v2/users",
    "/users", "/users/list", "/users/all",
    "/profiles", "/clients", "/employees", "/staff",
    "/admin/users", "/admin/clients",
    "/export/users", "/export/clients",
    "/foydalanuvchilar", "/xodimlar", "/talabalar",
    "/hodimlar", "/mijozlar", "/bemorlar",
]

# HTML sahifalardagi PII jadvallari
PII_PAGE_PATHS = [
    "/users", "/clients", "/employees", "/staff", "/members",
    "/admin/users", "/admin/clients", "/admin/employees",
    "/foydalanuvchilar", "/xodimlar", "/talabalar",
    "/hodimlar", "/mijozlar", "/bemorlar",
    "/reports/users", "/reports/clients",
    "/export", "/download/users",
]

# ---- Tekshirgich natijalari ----
MIN_PII_SCORE = 3  # kamida 3 ta PII belgisi bo'lishi kerak


def _count_pii_in_text(text):
    """Matndagi PII belgilarini hisoblaydi.
    Qaytaradi: (umumiy_ball, tafsilotlar_dict)
    """
    if not text:
        return 0, {}

    details = {}
    score = 0

    # Email topish
    emails = EMAIL_RE.findall(text)
    # Oddiy system/noreply emaillarni olib tashlash
    real_emails = [e for e in emails if not any(
        x in e.lower() for x in ("noreply", "no-reply", "example.com", "test.com",
                                  "localhost", "placeholder", "@sentry"))]
    if real_emails:
        details["emaillar"] = real_emails[:5]
        score += min(len(real_emails), 3)

    # Telefon raqamlar
    phones = PHONE_RE.findall(text)
    if phones:
        details["telefon_raqamlar"] = phones[:5]
        score += min(len(phones), 3)

    # Passport
    passports = PASSPORT_RE.findall(text)
    if passports:
        details["passport_raqamlar"] = passports[:5]
        score += min(len(passports), 2) * 3  # passport juda og'ir

    # JSHSHIR
    jshshir = JSHSHIR_RE.findall(text)
    if jshshir:
        details["jshshir_raqamlar"] = jshshir[:5]
        score += min(len(jshshir), 2) * 3

    # Karta raqamlari
    cards = CARD_RE.findall(text)
    # JavaScript'dagi hex va timestamplarni filtrlash
    real_cards = [c for c in cards if not all(ch in "0123456789 -" and len(c.replace(" ", "").replace("-", "")) == 16
                                              for _ in [None])]
    if real_cards:
        details["karta_raqamlar"] = real_cards[:3]
        score += min(len(real_cards), 2) * 4  # karta juda og'ir

    # PII kalitlari (JSON/HTML)
    pii_keys = PII_KEYS_RE.findall(text)
    if pii_keys:
        # Faqat haqiqiy PII kalit-qiymat juftliklari (email, phone kabi)
        unique_keys = list(set(k.lower() for k in pii_keys))
        details["pii_maydonlar"] = unique_keys[:10]
        score += min(len(unique_keys), 5)

    # Tibbiy kalitlar
    med_keys = MEDICAL_KEYS_RE.findall(text)
    if med_keys:
        unique_med = list(set(k.lower() for k in med_keys))
        details["tibbiy_maydonlar"] = unique_med[:5]
        score += min(len(unique_med), 3) * 2

    return score, details


def _has_multiple_records(text):
    """Javobda bir nechta foydalanuvchi/yozuv borligini tekshiradi (ro'yxat)."""
    # JSON massiv
    if text.lstrip().startswith("[") and text.rstrip().endswith("]"):
        return True
    # JSON ichidagi massiv kaliti
    if re.search(r'"(?:users|data|results|items|records|list|rows|foydalanuvchilar|'
                 r'xodimlar|mijozlar)"\s*:\s*\[', text, re.I):
        return True
    # HTML jadval (ko'p <tr>)
    trs = re.findall(r'<tr[>\s]', text, re.I)
    if len(trs) > 3:  # jadval sarlavhasi + kamida 2 ta yozuv
        return True
    return False


def _is_auth_required(status, text):
    """Javob autentifikatsiya talab qilayotganini tekshiradi."""
    if status in (401, 403):
        return True
    if status in (301, 302, 303, 307, 308):
        return True  # redirect — odatda login'ga
    auth_re = re.compile(
        r'(login|sign.?in|unauthorized|forbidden|authenticate|kirish|avtorizatsiya|'
        r'tizimga kiring|parol kiriting)', re.I)
    if auth_re.search((text or "")[:2000]):
        return True
    return False


def check_pii_exposure(tgt, res, progress=None, on_finding=None):
    """Autentifikatsiyasiz PII oshkor bo'lishini tekshiradi.

    tgt: Target instansiyasi (autentifikatsiyaSIZ sessiya — cookie'siz)
    res: ScanResult — topilmalar shu yerga qo'shiladi
    """
    from .report import Finding

    if progress:
        progress("PII exposure tekshirilmoqda (autentifikatsiyasiz) ...")

    checked = set()
    findings_before = len(res.findings)

    # 1) API endpointlarni tekshirish
    for path in PII_API_PATHS:
        url = tgt.base_url + path
        if url in checked:
            continue
        checked.add(url)

        try:
            r, _ = tgt.get(url)
        except Exception:  # noqa: BLE001
            continue

        # 404 / 405 — endpoint mavjud emas
        if r.status_code in (404, 405, 500, 502, 503):
            continue

        # Autentifikatsiya talab qilinsa — himoyalangan (yaxshi)
        if _is_auth_required(r.status_code, r.text):
            continue

        body = r.text[:50000]  # katta javoblarni cheklash

        # PII borligini tekshirish
        score, details = _count_pii_in_text(body)
        has_multiple = _has_multiple_records(body)

        # Kamida MIN_PII_SCORE ball va javob 200 OK
        if score >= MIN_PII_SCORE and r.status_code == 200:
            confidence = min(0.99, 0.6 + score * 0.03 + (0.15 if has_multiple else 0))

            evidence_parts = []
            if details.get("emaillar"):
                evidence_parts.append(f"email: {details['emaillar'][0]}")
            if details.get("telefon_raqamlar"):
                evidence_parts.append(f"tel: {details['telefon_raqamlar'][0]}")
            if details.get("passport_raqamlar"):
                evidence_parts.append(f"passport: {details['passport_raqamlar'][0]}")
            if details.get("pii_maydonlar"):
                evidence_parts.append(f"maydonlar: {', '.join(details['pii_maydonlar'][:4])}")
            evidence = "; ".join(evidence_parts) or "PII ma'lumotlar topildi"

            f = Finding(
                vuln_type="pii_exposure",
                location=f"{url} [GET, auth=yo'q]",
                evidence=evidence[:300],
                confidence=confidence,
                model="pii-rule",
                details={
                    "endpoint": path,
                    "http_status": r.status_code,
                    "pii_ball": score,
                    "ko'p_yozuv": has_multiple,
                    "topilgan_pii": details,
                    "javob_uzunligi": len(body),
                    "tasdiqlash": (f"Autentifikatsiyasiz {path} endpointda "
                                  f"{'ko\'p foydalanuvchi' if has_multiple else 'shaxsiy'} "
                                  f"ma'lumotlari oshkor (PII ball: {score})"),
                },
            )
            res.findings.append(f)
            res.log.append(f"PII exposure: {path} — ball={score}, "
                           f"ko'p_yozuv={has_multiple}")
            if on_finding:
                on_finding(f)

    # 2) HTML sahifalarda PII jadvallarini tekshirish
    for path in PII_PAGE_PATHS:
        url = tgt.base_url + path
        if url in checked:
            continue
        checked.add(url)

        try:
            r, _ = tgt.get(url)
        except Exception:  # noqa: BLE001
            continue

        if r.status_code in (404, 405, 500, 502, 503):
            continue
        if _is_auth_required(r.status_code, r.text):
            continue

        body = r.text[:50000]
        score, details = _count_pii_in_text(body)
        has_multiple = _has_multiple_records(body)

        if score >= MIN_PII_SCORE and r.status_code == 200 and has_multiple:
            confidence = min(0.99, 0.65 + score * 0.03)

            evidence_parts = []
            for k, v in details.items():
                if isinstance(v, list) and v:
                    evidence_parts.append(f"{k}: {v[0]}")
            evidence = "; ".join(evidence_parts[:3]) or "PII jadval topildi"

            f = Finding(
                vuln_type="pii_exposure",
                location=f"{url} [GET, auth=yo'q, HTML jadval]",
                evidence=evidence[:300],
                confidence=confidence,
                model="pii-rule",
                details={
                    "endpoint": path,
                    "http_status": r.status_code,
                    "pii_ball": score,
                    "ko'p_yozuv": True,
                    "topilgan_pii": details,
                    "turi": "HTML jadval",
                    "tasdiqlash": (f"Autentifikatsiyasiz {path} sahifada "
                                  f"foydalanuvchilar jadvali oshkor (PII ball: {score})"),
                },
            )
            res.findings.append(f)
            res.log.append(f"PII exposure (HTML): {path} — ball={score}")
            if on_finding:
                on_finding(f)

    new_count = len(res.findings) - findings_before
    if progress:
        if new_count:
            progress(f"PII exposure: {new_count} ta oshkor endpoint topildi!")
        else:
            progress("PII exposure: oshkor endpoint topilmadi")

    return new_count

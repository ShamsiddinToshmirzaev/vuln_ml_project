"""Default Credentials va IDOR uchun deterministik tasdiqlash (confirmation).

SQLi'dagi kabi, ML model shubha qilgач, zaiflik mustaqil, aniq tekshiruvlar bilan
qayta tasdiqlanadi. Hech narsa o'zgartirmaydi — faqat so'rov yuborib, javoblarni solishtiradi.
"""
import random
import re
import string
from difflib import SequenceMatcher

from .features import FAIL_RE, SUCCESS_RE


def _sim(a, b):
    return SequenceMatcher(None, a[:4000], b[:4000]).ratio()


def _rand(n=10):
    return "".join(random.choice(string.ascii_lowercase) for _ in range(n))


# ---------------------------------------------------------------- Default credentials
def verify_default_creds(tgt, login_url, user_field, pass_field, user, pw):
    """Standart login/parol haqiqatan kirgizadimi — mustaqil tekshiradi.
    Natija: {confirmed, techniques:[(nom, dalil)]}."""
    techniques = []
    from .dynamic_scanner import attempt_login
    try:
        bad_r, _, _, _ = attempt_login(tgt, login_url, _rand(), _rand(), {})
        good_r, _, _, _ = attempt_login(tgt, login_url, user, pw, {})
    except Exception:  # noqa: BLE001
        return {"confirmed": False, "techniques": []}

    good_body, bad_body = good_r.text, bad_r.text

    # 1) Muvaffaqiyat indikatori (dashboard/logout/welcome) faqat to'g'ri loginда
    if SUCCESS_RE.search(good_body) and not SUCCESS_RE.search(bad_body):
        techniques.append(("success-indikator", f"javobda muvaffaqiyat belgisi (login '{user}')"))
    # 2) Xato xabari yo'qolishi: noto'g'ri loginда "invalid", to'g'risida yo'q
    if FAIL_RE.search(bad_body) and not FAIL_RE.search(good_body):
        techniques.append(("xato-xabari-yo'qoldi", "noto'g'ri loginда xato bor, standart loginда yo'q"))
    # 3) Yangi sessiya / redirect faqat to'g'ri loginда
    def has_cookie(r):
        return bool(r.cookies) or "set-cookie" in {k.lower() for k in r.headers}
    good_sess = has_cookie(good_r) or good_r.status_code in (301, 302, 303)
    bad_sess = has_cookie(bad_r) or bad_r.status_code in (301, 302, 303)
    if good_sess and not bad_sess:
        techniques.append(("sessiya/redirect", f"to'g'ri loginда sessiya ochildi (status {good_r.status_code})"))
    # 4) Redirect URL farqi — to'g'ri login boshqa sahifaga yo'naltirsa
    good_url = good_r.url if good_r.url else ""
    bad_url = bad_r.url if bad_r.url else ""
    if good_url != bad_url and good_r.status_code < 400:
        techniques.append(("redirect-url-farqi", f"to'g'ri login: {good_url}, noto'g'ri: {bad_url}"))
    # 5) Status code farqi (200 vs 401, 302 vs 200, va h.k.)
    if good_r.status_code != bad_r.status_code:
        techniques.append(("status-code-farqi", f"to'g'ri: {good_r.status_code}, noto'g'ri: {bad_r.status_code}"))
    # 6) Javob hajmi sezilarli farq qiladi
    len_diff = abs(len(good_body) - len(bad_body))
    if len_diff > 200 and good_r.status_code < 400:
        techniques.append(("javob-hajm-farqi", f"farq={len_diff} bayt"))
    # 7) Javoblar sezilarli farq qiladi (noto'g'ri login ≠ standart login)
    sim = _sim(good_body, bad_body)
    if sim < 0.90 and good_r.status_code < 400:
        techniques.append(("javob-farqi", f"o'xshashlik={sim:.2f}"))

    # 1 ta texnika yetarli — ko'p ilovalar faqat 1 ta aniq belgi beradi
    return {"confirmed": len(techniques) >= 1, "techniques": techniques, "count": len(techniques)}


# ---------------------------------------------------------------- JSON API login (SPA)
# Muvaffaqiyat: token/jwt/success/role qaytishi. Xato: error/invalid/false.
TOKEN_RE = re.compile(
    r"(\"?(access_?token|token|jwt|id_?token|refresh_?token|api_?key|session)\"?\s*[:=]\s*\"?[\w.\-]{8,}"
    r"|\"(success|authenticated|ok|isauth\w*)\"\s*:\s*true"
    r"|\"(role|roles|user|userId|user_id|data)\"\s*:)", re.I)
JSON_FAIL_RE = re.compile(
    r"(\"?(error|message|detail|msg)\"?\s*[:=].{0,50}(invalid|incorrect|wrong|failed|denied|unauthor|not\s*found|xato|noto)"
    r"|\"(success|ok|authenticated)\"\s*:\s*false)", re.I)


def _login_attempt(tgt, url, user, pw, user_keys=("login", "username", "email", "user"),
                   pass_keys=("password", "pass", "parol"), enc="json", extras=None,
                   single_key=False):
    """Login urinishi — JSON yoki form-encoded, bir nechta ehtimoliy maydon nomi bilan.
       extras — tanaga qo'shiladigan doimiy maydonlar (masalan {'action':'login'}), JS'dan olingan.
       single_key=True — faqat birinchi user_key va pass_key yuboriladi (aniqlanganidan keyin).
       AJAX sarlavhasi (X-Requested-With) qo'shiladi — ko'p PHP/JS login'lar shuni talab qiladi."""
    from .dynamic_scanner import AJAX_HEADERS
    body = dict(extras or {})
    if single_key:
        # Faqat birinchi (aniqlangan) kalitni yuborish — server uchun toza so'rov
        body[user_keys[0]] = user
        body[pass_keys[0]] = pw
    else:
        for k in user_keys:
            body[k] = user
        for k in pass_keys:
            body[k] = pw
    if enc == "form":
        return tgt.send("POST", url, data=body, headers=dict(AJAX_HEADERS))
    return tgt.send("POST", url, json=body, headers=dict(AJAX_HEADERS))


# eski nom bilan moslik
def _json_login(tgt, url, user, pw, user_keys=("login", "username", "email", "user"),
                pass_keys=("password", "pass", "parol")):
    return _login_attempt(tgt, url, user, pw, user_keys, pass_keys, enc="json")


def verify_default_creds_json(tgt, url, user, pw, user_keys=("login", "username", "email", "user"),
                              pass_keys=("password", "pass", "parol"), enc="json", extras=None):
    """API login'да (JSON yoki form) standart hisob ishlaydimi — mustaqil tekshiradi."""
    techniques = []
    try:
        bad, _ = _login_attempt(tgt, url, _rand(), _rand(), user_keys, pass_keys, enc, extras,
                                single_key=True)
        good, _ = _login_attempt(tgt, url, user, pw, user_keys, pass_keys, enc, extras,
                                 single_key=True)
    except Exception:  # noqa: BLE001
        return {"confirmed": False, "techniques": [], "count": 0}
    gb, bb = good.text or "", bad.text or ""
    # 1) Status farqi: to'g'ri login 200/201, noto'g'risi 401/400/403/422
    if good.status_code in (200, 201) and bad.status_code in (400, 401, 403, 422):
        techniques.append(("status-farqi", f"to'g'ri={good.status_code}, noto'g'ri={bad.status_code}"))
    # 1b) Umumiy status farqi (har qanday turli status)
    elif good.status_code != bad.status_code:
        techniques.append(("status-farqi", f"to'g'ri={good.status_code}, noto'g'ri={bad.status_code}"))
    # 2) Token/JWT faqat to'g'ri loginда
    if TOKEN_RE.search(gb) and not TOKEN_RE.search(bb):
        techniques.append(("token/jwt", "to'g'ri loginда token/jwt/sessiya qaytdi"))
    # 3) Xato xabari yo'qolishi
    if JSON_FAIL_RE.search(bb) and not JSON_FAIL_RE.search(gb):
        techniques.append(("xato-yo'qoldi", "noto'g'ri loginда xato, to'g'risida yo'q"))
    # 4) Yangi sessiya cookie faqat to'g'ri loginда
    if (bool(good.cookies) or "set-cookie" in {k.lower() for k in good.headers}) and \
       not (bool(bad.cookies) or "set-cookie" in {k.lower() for k in bad.headers}):
        techniques.append(("sessiya", "to'g'ri loginда sessiya cookie o'rnatildi"))
    # 5) Redirect URL farqi
    good_url = good.url if good.url else ""
    bad_url = bad.url if bad.url else ""
    if good_url != bad_url and good.status_code < 400:
        techniques.append(("redirect-url-farqi", f"to'g'ri: {good_url}, noto'g'ri: {bad_url}"))
    # 6) Javob hajmi sezilarli farq qiladi
    len_diff = abs(len(gb) - len(bb))
    if len_diff > 100 and good.status_code < 500:
        techniques.append(("javob-hajm-farqi", f"farq={len_diff} bayt"))
    # 7) Javob sezilarli farq qiladi
    sim = _sim(gb, bb)
    if sim < 0.90 and good.status_code < 500:
        techniques.append(("javob-farqi", f"o'xshashlik={sim:.2f}"))
    # Muvaffaqiyat indikatori (HTML sahifaga redirect bo'lganda ham)
    if SUCCESS_RE.search(gb) and not SUCCESS_RE.search(bb):
        techniques.append(("success-indikator", "muvaffaqiyat belgisi topildi"))
    # 1 ta texnika yetarli
    return {"confirmed": len(techniques) >= 1, "techniques": techniques, "count": len(techniques)}


# ---------------------------------------------------------------- IDOR
# Maxfiy (shaxsiy) ma'lumot belgilari — begona obyektda topilsa IDOR ehtimoli yuqori
SENSITIVE_RE = re.compile(
    r"([\w.+-]+@[\w-]+\.[\w.-]+"                      # email
    r"|\b(?:\+?\d[\s-]?){9,13}\d\b"                    # telefon
    r"|\b\d{3}-\d{2}-\d{4}\b"                          # SSN
    r"|\b(?:\d[ -]?){13,16}\b"                         # karta raqami
    r"|\"?(?:balance|amount|salary|ssn|token|api[_-]?key|secret|password|"
    r"credit_?card|iban|phone|address|email)\"?\s*[:=])", re.I)
# Egalik maydonlari — own va other'da QIYMATI farq qilsa, obyekt foydalanuvchiga bog'liq
OWNER_FIELD_RE = re.compile(
    r"\"?(username|user_?id|owner|email|account|name|full_?name|login)\"?\s*[:=]\s*\"?([\w.@+-]+)", re.I)


def _owner_values(text):
    return {k.lower(): v for k, v in OWNER_FIELD_RE.findall(text or "")}


def verify_idor(fetch, own, other, unauth_fetch=None, missing_id="99999999", authed=False):
    """Boshqa foydalanuvchi obyekti ruxsatsiz ochiladimi — mustaqil, injeksiya nuqtasidan
       mustaqil tekshiradi. fetch(value)->Response (query/path/body/json/header orqali).
       unauth_fetch — sessiyasiz (anonim) so'rov; broken-access tekshiruvi uchun."""
    techniques = []
    own_r = fetch(own)
    other_r = fetch(other)
    missing_r = fetch(missing_id)
    if other_r is None or own_r is None:
        return {"confirmed": False, "techniques": [], "count": 0}

    ob = own_r.text or ""
    xb = other_r.text or ""
    mb = (missing_r.text or "") if missing_r is not None else ""

    # 1) Begona obyekt: id={other} 200 va mazmuni o'zinikidan FARQ qiladi
    foreign = (other_r.status_code == 200 and _sim(xb, ob) < 0.97 and len(xb) > 0.4 * max(len(ob), 1))
    if foreign:
        techniques.append(("begona-obyekt",
                           f"id={other} 200 qaytdi, o'zinikidan farqli (o'xshashlik={_sim(xb, ob):.2f})"))
    # 2) Ruxsat rad etilmagan (403/denied emas)
    if other_r.status_code == 200 and not FAIL_RE.search(xb):
        techniques.append(("rad-etilmagan", "ruxsat tekshiruvi yo'q (403/denied emas)"))
    # 3) Mavjud-emas ID javobidan farq qiladi (haqiqiy obyekt, bo'sh/404 emas)
    if other_r.status_code == 200 and missing_r is not None and _sim(xb, mb) < 0.9:
        techniques.append(("haqiqiy-ma'lumot", "mavjud-emas ID javobidan farqli (real obyekt)"))
    # 4) Maxfiy ma'lumot: begona obyektda shaxsiy ma'lumot bor VA u O'ZINIKIDA YO'Q
    #    (public footer'dagi doimiy email har ikkala sahifada bo'ladi -> IDOR emas)
    sens = None
    for mm in SENSITIVE_RE.finditer(xb):
        if mm.group(0) not in ob:
            sens = mm.group(0)
            break
    if other_r.status_code == 200 and sens:
        techniques.append(("maxfiy-maydon", f"begona obyektda o'zinikida yo'q shaxsiy ma'lumot: '{sens[:40]}'"))
    # 5) Egalik farqi: own va other'da egalik maydoni bor, ammo QIYMATI boshqa
    ov, xv = _owner_values(ob), _owner_values(xb)
    diff_keys = [k for k in ov if k in xv and ov[k] != xv[k]]
    if other_r.status_code == 200 and diff_keys:
        k = diff_keys[0]
        techniques.append(("egalik-farqi", f"'{k}': o'zimizники='{ov[k]}' ≠ begona='{xv[k]}' (obyekt foydalanuvchiга tegishli)"))
    # 6) Autentifikatsiyasiz kirish (broken access control): obyekt SESSIYA bilan ochilgan,
    #    ammo anonim (sessiyasiz) ham ochiladi. Faqat autentifikatsiyali skanda ma'noga ega —
    #    public saytда hamma narsa anonim ochiladi, bu IDOR emas.
    if authed and unauth_fetch is not None:
        ur = unauth_fetch(other)
        if ur is not None and ur.status_code == 200 and not FAIL_RE.search(ur.text or "") \
                and _sim(ur.text or "", xb) > 0.85:
            techniques.append(("autentifikatsiyasiz-kirish",
                               "obyekt sessiyasiz (anonim) ham ochildi — buzilgan kirish nazorati"))

    # Tasdiq: obyekt ochildi (rad etilmagan) VA kamida bitta KUCHLI dalil bor:
    # egalik-farqi / maxfiy-maydon / autentifikatsiyasiz-kirish. Bu public sahifalarда
    # (egalik/maxfiy belgisiz) noto'g'ri ishoratni kamaytiradi.
    other_ok = other_r.status_code == 200 and not FAIL_RE.search(xb)
    strong = {t[0] for t in techniques} & {"egalik-farqi", "maxfiy-maydon", "autentifikatsiyasiz-kirish"}
    confirmed = other_ok and bool(strong)
    return {"confirmed": confirmed, "techniques": techniques, "count": len(techniques)}

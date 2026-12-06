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
    # CSRF/yashirin maydonlar bilan: har bir urinish uchun tokenni yangilaymiz (bir martalik
    # tokenlar uchun ham ishlashi uchun). attempt_login login sahifasini olib token qo'shadi.
    try:
        from .dynamic_scanner import attempt_login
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
    # 4) Javoblar sezilarli farq qiladi (noto'g'ri login ≠ standart login)
    if _sim(good_body, bad_body) < 0.85 and good_r.status_code < 400:
        techniques.append(("javob-farqi", f"o'xshashlik={_sim(good_body, bad_body):.2f}"))

    return {"confirmed": len(techniques) >= 2, "techniques": techniques, "count": len(techniques)}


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

"""Default Credentials va IDOR uchun deterministik tasdiqlash (confirmation).

SQLi'dagi kabi, ML model shubha qilgач, zaiflik mustaqil, aniq tekshiruvlar bilan
qayta tasdiqlanadi. Hech narsa o'zgartirmaydi — faqat so'rov yuborib, javoblarni solishtiradi.
"""
import random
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
    try:
        bad_r, _ = tgt.post(login_url, {user_field: _rand(), pass_field: _rand()})
        good_r, _ = tgt.post(login_url, {user_field: user, pass_field: pw})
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
def verify_idor(tgt, url, param, own, other):
    """Boshqa foydalanuvchi obyekti ruxsatsiz ochiladimi — mustaqil tekshiradi."""
    from .dynamic_scanner import _set_param
    techniques = []
    try:
        own_r, _ = tgt.get(_set_param(url, param, str(own)))
        other_r, _ = tgt.get(_set_param(url, param, str(other)))
        missing_r, _ = tgt.get(_set_param(url, param, "99999999"))
    except Exception:  # noqa: BLE001
        return {"confirmed": False, "techniques": []}

    ob, xb, mb = own_r.text, other_r.text, missing_r.text

    # 1) Boshqa ID 200 qaytaradi va mazmuni o'zinikidan FARQ qiladi (boshqa obyekt ko'rindi)
    foreign = (other_r.status_code == 200 and _sim(xb, ob) < 0.97 and len(xb) > 0.5 * max(len(ob), 1))
    if foreign:
        techniques.append(("begona-obyekt", f"id={other} 200 qaytdi, o'zinikidan farqli (o'xshashlik={_sim(xb, ob):.2f})"))
    # 2) Ruxsat rad etilmagan (403/forbidden/denied emas)
    if other_r.status_code == 200 and not FAIL_RE.search(xb):
        techniques.append(("rad-etilmagan", "ruxsat tekshiruvi yo'q (403/denied emas)"))
    # 3) "Topilmadi" javobidan farq qiladi (haqiqiy ma'lumot, bo'sh/404 emas)
    if other_r.status_code == 200 and _sim(xb, mb) < 0.9:
        techniques.append(("haqiqiy-ma'lumot", "mavjud-emas ID javobidan farqli (real obyekt)"))

    confirmed = foreign and len(techniques) >= 2
    return {"confirmed": confirmed, "techniques": techniques, "count": len(techniques)}

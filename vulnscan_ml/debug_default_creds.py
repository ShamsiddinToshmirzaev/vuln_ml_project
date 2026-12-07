#!/usr/bin/env python3
"""Default credentials aniqlash diagnostikasi.
Ishlatish: python debug_default_creds.py http://91.90.216.159:8080
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://91.90.216.159:8080"
print(f"=== Default Credentials Diagnostika: {TARGET} ===\n")

# 1) Wordlist tekshiruvi
print("[1] Wordlist tekshiruvi:")
from vulnscan.wordlists import default_pairs, WL_DIR
pairs = default_pairs()
print(f"    WL_DIR = {WL_DIR}")
print(f"    default_creds.txt: {len(pairs)} ta juftlik yuklandi")
admin1234 = [p for p in pairs if p[1] == "Admin1234"]
print(f"    'Admin1234' parol bilan: {admin1234}")
if not admin1234:
    print("    ⚠️  MUAMMO: Admin1234 wordlist'da YO'Q! git pull qilganmisiz?")
print()

# 2) Login sahifasini topish
print("[2] Login sahifasi qidiruvi:")
from vulnscan.dynamic_scanner import Target, discover_login, _has_password_form
tgt = Target(TARGET)
try:
    r = tgt.s.get(TARGET + "/", timeout=10, allow_redirects=True)
    print(f"    GET / -> status={r.status_code}, final_url={r.url}")
    print(f"    Password form bosh sahifada: {_has_password_form(r.text)}")
    if r.history:
        print(f"    Redirectlar: {' -> '.join(rr.url for rr in r.history)} -> {r.url}")
except Exception as e:
    print(f"    ⚠️  Xato: {e}")

login_path = discover_login(tgt, progress=lambda msg: print(f"    > {msg}"))
print(f"    discover_login natijasi: {login_path}")
print()

# 3) Login sahifasi formasi
print("[3] Login formasini tahlil qilish:")
if login_path:
    from vulnscan.dynamic_scanner import fetch_login_form, INPUT_RE, _input_attrs, _pick_password_form
    login_url = TARGET.rstrip("/") + "/" + login_path.lstrip("/")
    try:
        r, _ = tgt.get(login_path)
        print(f"    GET {login_path} -> status={r.status_code}")

        # Barcha inputlarni ko'rsatish
        inputs = [_input_attrs(t) for t in INPUT_RE.findall(r.text)]
        print(f"    Topilgan inputlar ({len(inputs)} ta):")
        for inp in inputs:
            print(f"      name={inp.get('name')!r}, type={inp.get('type')!r}, "
                  f"value={inp.get('value', '')[:30]!r}")

        # Form action
        import re
        forms = re.findall(r"<form\b([^>]*)>(.*?)</form>", r.text, re.I | re.S)
        print(f"    Topilgan formalar: {len(forms)} ta")
        for i, (attrs, _) in enumerate(forms):
            action_m = re.search(r'action\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
            method_m = re.search(r'method\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
            print(f"      Form {i}: action={action_m.group(1) if action_m else 'YO\'Q'}, "
                  f"method={method_m.group(1) if method_m else 'YO\'Q'}")

        action, hidden, uf, pf = fetch_login_form(tgt, login_path)
        print(f"\n    fetch_login_form natijasi:")
        print(f"      action_url = {action}")
        print(f"      user_field = {uf}")
        print(f"      pass_field = {pf}")
        print(f"      hidden_fields = {hidden}")
    except Exception as e:
        print(f"    ⚠️  Xato: {e}")
else:
    print("    ⚠️  Login sahifasi TOPILMADI!")
    # Tekshirib ko'ramiz
    for path in ["/login", "/signin", "/admin", "/auth/login"]:
        try:
            r = tgt.s.get(TARGET + path, timeout=10, allow_redirects=True)
            has_pw = _has_password_form(r.text)
            print(f"    {path} -> status={r.status_code}, password_form={has_pw}, "
                  f"len={len(r.text)}")
        except Exception as e:
            print(f"    {path} -> XATO: {e}")
print()

# 4) Login urinishi
print("[4] Login urinishi (admin:Admin1234):")
if login_path:
    from vulnscan.dynamic_scanner import attempt_login
    login_state = {}
    try:
        # Noto'g'ri login
        bad_r, bad_t, uf_d, pf_d = attempt_login(tgt, login_path, "randomuser123", "randompass456", {})
        print(f"    Noto'g'ri login: status={bad_r.status_code}, len={len(bad_r.text)}, "
              f"url={bad_r.url}, time={bad_t:.2f}s")
        print(f"    Maydonlar: user={uf_d}, pass={pf_d}")

        # To'g'ri login
        good_r, good_t, _, _ = attempt_login(tgt, login_path, "admin", "Admin1234", {})
        print(f"    admin:Admin1234: status={good_r.status_code}, len={len(good_r.text)}, "
              f"url={good_r.url}, time={good_t:.2f}s")

        # Farqlarni ko'rsatish
        print(f"\n    Taqqoslash:")
        print(f"      Status farqi: {bad_r.status_code} vs {good_r.status_code}")
        print(f"      URL farqi: {bad_r.url} vs {good_r.url}")
        print(f"      Hajm farqi: {len(bad_r.text)} vs {len(good_r.text)}")
        print(f"      Cookie (noto'g'ri): {dict(bad_r.cookies)}")
        print(f"      Cookie (to'g'ri): {dict(good_r.cookies)}")
        print(f"      Set-Cookie (noto'g'ri): {'set-cookie' in {k.lower() for k in bad_r.headers}}")
        print(f"      Set-Cookie (to'g'ri): {'set-cookie' in {k.lower() for k in good_r.headers}}")

        # Javob matni qisqacha
        from vulnscan.features import SUCCESS_RE, FAIL_RE
        print(f"      SUCCESS_RE (noto'g'ri): {bool(SUCCESS_RE.search(bad_r.text))}")
        print(f"      SUCCESS_RE (to'g'ri): {bool(SUCCESS_RE.search(good_r.text))}")
        print(f"      FAIL_RE (noto'g'ri): {bool(FAIL_RE.search(bad_r.text))}")
        print(f"      FAIL_RE (to'g'ri): {bool(FAIL_RE.search(good_r.text))}")

        # Javob boshi
        print(f"\n    Noto'g'ri login javobi (birinchi 500 belgi):")
        print(f"      {bad_r.text[:500]}")
        print(f"\n    To'g'ri login javobi (birinchi 500 belgi):")
        print(f"      {good_r.text[:500]}")

    except Exception as e:
        print(f"    ⚠️  Xato: {e}")
        import traceback; traceback.print_exc()
print()

# 5) API login tekshiruvi
print("[5] API login (JSON) tekshiruvi:")
import requests
for path in ["/login", "/api/login", "/auth/login"]:
    url = TARGET.rstrip("/") + path
    for enc in ["json", "form"]:
        try:
            if enc == "json":
                r = requests.post(url, json={"username": "admin", "password": "Admin1234"},
                                  timeout=10, allow_redirects=False)
            else:
                r = requests.post(url, data={"username": "admin", "password": "Admin1234"},
                                  timeout=10, allow_redirects=False)
            print(f"    POST {path} [{enc}]: status={r.status_code}, len={len(r.text)}, "
                  f"cookies={bool(r.cookies)}")
            if r.status_code not in (404, 405):
                print(f"      Javob: {r.text[:200]}")
        except Exception as e:
            print(f"    POST {path} [{enc}]: XATO: {e}")
print()

print("=== Diagnostika tugadi ===")
print("Natijani Claude'ga ko'rsating — muammoni aniq topamiz.")

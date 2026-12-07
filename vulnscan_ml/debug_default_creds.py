#!/usr/bin/env python3
"""Default credentials aniqlash diagnostikasi (v2 — SPA ilovalari uchun).
Ishlatish: python debug_default_creds.py http://91.90.216.159:8080
"""
import sys
import os
import re
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://91.90.216.159:8080"
print(f"=== Default Credentials Diagnostika v2: {TARGET} ===\n")

s = requests.Session()
s.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

# 1) Bosh sahifa HTML ni ko'rsatish
print("[1] Bosh sahifa HTML (to'liq):")
try:
    r = s.get(TARGET + "/", timeout=10)
    print(r.text)
    print(f"\n    Status: {r.status_code}, Hajm: {len(r.text)} bayt")
except Exception as e:
    print(f"    XATO: {e}")
print()

# 2) /login sahifasi HTML
print("[2] /login sahifasi HTML (to'liq):")
try:
    r = s.get(TARGET + "/login", timeout=10)
    print(r.text)
    print(f"\n    Status: {r.status_code}, Hajm: {len(r.text)} bayt")
except Exception as e:
    print(f"    XATO: {e}")
print()

# 3) JS fayllarini topish va API endpointlarini qidirish
print("[3] JS fayllarini tahlil qilish:")
try:
    r = s.get(TARGET + "/", timeout=10)
    js_srcs = re.findall(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', r.text, re.I)
    all_links = re.findall(r'(?:href|src)\s*=\s*["\']([^"\']+)["\']', r.text, re.I)
    print(f"    Topilgan JS fayllar: {js_srcs}")
    print(f"    Barcha resurslar: {all_links}")

    for js_url in js_srcs:
        if not js_url.startswith("http"):
            js_url = TARGET.rstrip("/") + "/" + js_url.lstrip("/")
        try:
            jr = s.get(js_url, timeout=15)
            js_text = jr.text
            print(f"\n    JS fayl: {js_url} ({len(js_text)} bayt)")

            api_patterns = re.findall(
                r'["\'](/[A-Za-z0-9_/.?=-]*(?:login|auth|signin|token|session|user|account)'
                r'[A-Za-z0-9_/.?=-]*)["\']', js_text, re.I)
            if api_patterns:
                print(f"      API endpointlar: {list(set(api_patterns))[:20]}")

            fetch_urls = re.findall(
                r'(?:fetch|axios[.\w]*|\.post|\.get|\.put|\.delete|request)\s*\(\s*["`\']([^"`\']+)["`\']',
                js_text, re.I)
            if fetch_urls:
                print(f"      Fetch/axios URL: {list(set(fetch_urls))[:20]}")

            field_names = re.findall(
                r'["\'](?:username|password|email|login|user|pass|passwd|token|'
                r'user_?name|pass_?word|credential)["\']', js_text, re.I)
            if field_names:
                print(f"      Maydon nomlari: {list(set(field_names))[:15]}")

        except Exception as e:
            print(f"      XATO: {e}")
except Exception as e:
    print(f"    XATO: {e}")
print()

# 4) Ko'p API yo'llarini sinab ko'rish
print("[4] API endpoint qidiruvi:")
api_paths = [
    "/api/login", "/api/auth/login", "/api/v1/login", "/api/v1/auth/login",
    "/api/auth", "/api/signin", "/api/account/login", "/api/users/login",
    "/api/user/login", "/auth/login", "/api/token", "/api/session",
    "/api/authenticate", "/api/v1/auth", "/api/v2/login",
    "/ajax/login", "/ajax/auth", "/process_login", "/do_login",
    "/admin/api/login", "/api/admin/login",
    "/j_spring_security_check", "/j_security_check",
    "/oauth/token", "/connect/token",
    "/rest/login", "/rest/auth", "/rest/api/login",
    "/graphql",
    "/api/v1/session", "/api/sessions",
    "/account/login", "/users/sign_in",
    "/user/login", "/admin/login",
    "/api/auth/signin", "/api/v1/signin",
    "/auth/signin", "/signin",
    "/api/user/auth", "/api/users/auth",
]

found_endpoints = []
for path in api_paths:
    url = TARGET.rstrip("/") + path
    for enc_name, kw in [("json", {"json": {"username": "test", "password": "test"}}),
                          ("form", {"data": {"username": "test", "password": "test"}})]:
        try:
            r = s.post(url, timeout=5, allow_redirects=False, **kw)
            if r.status_code not in (404, 405, 301, 308):
                print(f"    * {enc_name} POST {path}: status={r.status_code}, len={len(r.text)}")
                print(f"      Javob: {r.text[:300]}")
                found_endpoints.append((path, enc_name, r.status_code))
        except Exception:
            pass

if not found_endpoints:
    print("    Hech qanday API endpoint topilmadi standart yo'llarda!")
    print("    JS fayllaridagi API yo'llarni tekshiring (yuqorida [3])")
print()

# 5) Topilgan endpointda admin:Admin1234 sinash
if found_endpoints:
    print("[5] Topilgan endpointlarda admin:Admin1234:")
    for path, enc, _ in found_endpoints:
        url = TARGET.rstrip("/") + path
        for ukey, pkey in [("username","password"), ("login","password"),
                           ("email","password"), ("user","pass"),
                           ("user","password"), ("username","pass")]:
            try:
                if enc == "json":
                    r = s.post(url, json={ukey: "admin", pkey: "Admin1234"},
                               timeout=5, allow_redirects=False)
                else:
                    r = s.post(url, data={ukey: "admin", pkey: "Admin1234"},
                               timeout=5, allow_redirects=False)
                print(f"    {path} [{ukey}:{pkey}] {enc}: status={r.status_code}, "
                      f"len={len(r.text)}")
                if r.status_code in (200, 201, 302):
                    print(f"      Javob: {r.text[:300]}")
            except Exception:
                pass

print("\n=== Diagnostika tugadi ===")
print("Natijani Claude'ga yuboring.")

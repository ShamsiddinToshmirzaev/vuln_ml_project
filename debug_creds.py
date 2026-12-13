"""Default credentials diagnostikasi — har bir qadamni tekshiradi."""
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "vulnscan_ml"))

import requests
from urllib.parse import urlparse, urljoin

if len(sys.argv) < 2:
    print("Usage: python debug_creds.py <target_url> [username] [password]")
    print("Example: python debug_creds.py http://example.com:8080 admin Admin1234")
    sys.exit(1)

TARGET = sys.argv[1]
USER = sys.argv[2] if len(sys.argv) > 2 else "admin"
PASS = sys.argv[3] if len(sys.argv) > 3 else "admin"

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0 VulnScan-ML/1.0"})

print(f"={'='*60}")
print(f"TARGET: {TARGET}")
print(f"CREDS:  {USER} / {PASS}")
print(f"={'='*60}\n")

# 1) Bosh sahifaga GET
print("[1] Bosh sahifaga GET ...")
try:
    r = s.get(TARGET, timeout=10, allow_redirects=True)
    print(f"    Status: {r.status_code}")
    print(f"    Final URL: {r.url}")
    print(f"    Redirects: {[rr.status_code for rr in r.history]}")
    print(f"    Content-Type: {r.headers.get('content-type', '?')}")
    print(f"    Body length: {len(r.text)}")
    # Password form check
    has_pw = "password" in r.text.lower() and "<input" in r.text.lower()
    print(f"    Has password input: {has_pw}")
    # Form topish
    import re
    forms = re.findall(r'<form\b([^>]*)>(.*?)</form>', r.text, re.I | re.S)
    print(f"    Forms found: {len(forms)}")
    for i, (attrs, inner) in enumerate(forms):
        action = re.search(r'action\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        method = re.search(r'method\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        inputs = re.findall(r'<input\b[^>]*>', inner, re.I)
        print(f"    Form #{i}: action={action.group(1) if action else '(none)'}, method={method.group(1) if method else '(none)'}")
        for inp in inputs:
            name = re.search(r'name\s*=\s*["\']([^"\']*)["\']', inp, re.I)
            typ = re.search(r'type\s*=\s*["\']([^"\']*)["\']', inp, re.I)
            val = re.search(r'value\s*=\s*["\']([^"\']*)["\']', inp, re.I)
            print(f"      <input name={name.group(1) if name else '?'} type={typ.group(1) if typ else '?'} value={val.group(1)[:30] if val else ''}/>")
    home_html = r.text
    home_url = r.url
except Exception as e:
    print(f"    XATO: {e}")
    home_html = ""
    home_url = TARGET

# 2) /login sahifasiga GET
print(f"\n[2] /login sahifasiga GET ...")
login_url = urljoin(TARGET + "/", "login")
try:
    r2 = s.get(login_url, timeout=10, allow_redirects=True)
    print(f"    Status: {r2.status_code}")
    print(f"    Final URL: {r2.url}")
    print(f"    Content-Type: {r2.headers.get('content-type', '?')}")
    print(f"    Body length: {len(r2.text)}")
    has_pw2 = "password" in r2.text.lower() and "<input" in r2.text.lower()
    print(f"    Has password input: {has_pw2}")
    forms2 = re.findall(r'<form\b([^>]*)>(.*?)</form>', r2.text, re.I | re.S)
    print(f"    Forms found: {len(forms2)}")
    for i, (attrs, inner) in enumerate(forms2):
        action = re.search(r'action\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        method = re.search(r'method\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        inputs = re.findall(r'<input\b[^>]*>', inner, re.I)
        print(f"    Form #{i}: action={action.group(1) if action else '(none)'}, method={method.group(1) if method else '(none)'}")
        for inp in inputs:
            name = re.search(r'name\s*=\s*["\']([^"\']*)["\']', inp, re.I)
            typ = re.search(r'type\s*=\s*["\']([^"\']*)["\']', inp, re.I)
            print(f"      <input name={name.group(1) if name else '?'} type={typ.group(1) if typ else '?'}/>")
except Exception as e:
    print(f"    XATO: {e}")

# 3) Noto'g'ri login — form-data POST
print(f"\n[3] Noto'g'ri login (form-data POST) ...")
for uf, pf in [("username", "password"), ("login", "password"), ("email", "password"), ("user", "pass")]:
    try:
        r3 = s.post(login_url, data={uf: "zz_wrong_zz", pf: "zz_wrong_zz"},
                     headers={"X-Requested-With": "XMLHttpRequest"}, timeout=10, allow_redirects=False)
        print(f"    [{uf}/{pf}] Status: {r3.status_code}, Body: {r3.text[:150]!r}")
        if r3.status_code in (200, 400, 401, 403, 422):
            break
    except Exception as e:
        print(f"    [{uf}/{pf}] XATO: {e}")

# 4) To'g'ri login — form-data POST
print(f"\n[4] To'g'ri login (form-data POST) ...")
for uf, pf in [("username", "password"), ("login", "password"), ("email", "password"), ("user", "pass")]:
    try:
        s2 = requests.Session()
        s2.headers.update({"User-Agent": "Mozilla/5.0 VulnScan-ML/1.0"})
        r4 = s2.post(login_url, data={uf: USER, pf: PASS},
                      headers={"X-Requested-With": "XMLHttpRequest"}, timeout=10, allow_redirects=False)
        print(f"    [{uf}/{pf}] Status: {r4.status_code}, Cookies: {dict(r4.cookies)}, Body: {r4.text[:150]!r}")
        if r4.status_code in (200, 302, 303):
            if r4.status_code in (302, 303):
                print(f"    [{uf}/{pf}] Redirect to: {r4.headers.get('location', '?')}")
            break
    except Exception as e:
        print(f"    [{uf}/{pf}] XATO: {e}")

# 5) Noto'g'ri login — JSON POST
print(f"\n[5] Noto'g'ri login (JSON POST) ...")
for uf, pf in [("username", "password"), ("login", "password"), ("email", "password"), ("user", "pass")]:
    try:
        r5 = requests.post(login_url, json={uf: "zz_wrong_zz", pf: "zz_wrong_zz"},
                            headers={"X-Requested-With": "XMLHttpRequest",
                                     "Content-Type": "application/json"},
                            timeout=10, allow_redirects=False)
        ct = r5.headers.get("content-type", "")
        print(f"    [{uf}/{pf}] Status: {r5.status_code}, CT: {ct}, Body: {r5.text[:150]!r}")
        if r5.status_code in (200, 400, 401, 403, 422):
            break
    except Exception as e:
        print(f"    [{uf}/{pf}] XATO: {e}")

# 6) To'g'ri login — JSON POST
print(f"\n[6] To'g'ri login (JSON POST) ...")
for uf, pf in [("username", "password"), ("login", "password"), ("email", "password"), ("user", "pass")]:
    try:
        s3 = requests.Session()
        r6 = s3.post(login_url, json={uf: USER, pf: PASS},
                      headers={"X-Requested-With": "XMLHttpRequest",
                               "Content-Type": "application/json"},
                      timeout=10, allow_redirects=False)
        ct = r6.headers.get("content-type", "")
        print(f"    [{uf}/{pf}] Status: {r6.status_code}, CT: {ct}, Cookies: {dict(r6.cookies)}, Body: {r6.text[:150]!r}")
        if r6.status_code in (200, 201, 302, 303):
            break
    except Exception as e:
        print(f"    [{uf}/{pf}] XATO: {e}")

# 7) Scanner discover_login testi
print(f"\n[7] Scanner discover_login testi ...")
try:
    from vulnscan.dynamic_scanner import Target, discover_login, _has_password_form
    tgt = Target(TARGET.rstrip("/"))
    login_path = discover_login(tgt, progress=lambda m: print(f"    {m}"))
    print(f"    Natija: {login_path}")
except Exception as e:
    print(f"    XATO: {e}")

# 8) Scanner discover_api_login testi
print(f"\n[8] Scanner discover_api_login testi ...")
try:
    from vulnscan.dynamic_scanner import discover_api_login, harvest_login_hints
    tgt2 = Target(TARGET.rstrip("/"))
    hints = harvest_login_hints(tgt2, progress=lambda m: print(f"    harvest: {m}"))
    print(f"    Hints: eps={hints[0][:5]}, ufs={hints[1][:3]}, pfs={hints[2][:3]}, extras={hints[3]}, enc={hints[4]}")
    api = discover_api_login(tgt2, progress=lambda m: print(f"    api: {m}"),
                              extra_paths=hints[0], user_keys=hints[1], pass_keys=hints[2],
                              extras=hints[3], preferred_enc=hints[4])
    print(f"    API login: {api}")
except Exception as e:
    print(f"    XATO: {e}")

# 9) HTML sahifadan 200 bayt
print(f"\n[9] Login sahifasi HTML (birinchi 500 bayt) ...")
try:
    rh = requests.get(login_url, timeout=10, allow_redirects=True)
    print(rh.text[:500])
except Exception as e:
    print(f"    XATO: {e}")

print(f"\n{'='*60}")
print("DIAGNOSTIKA TUGADI")
print(f"{'='*60}")

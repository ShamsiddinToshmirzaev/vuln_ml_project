"""UNIVERSAL default-cred flow test — SPA va boshqa targetlar uchun.
Har bir bosqichni ko'rsatadi: endpoint topish → cascade login → verification."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vulnscan.dynamic_scanner import (
    Target, discover_login, harvest_login_hints, discover_api_login
)
from vulnscan.access_verify import (
    _login_attempt, _cascade_login, verify_default_creds_json
)

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://91.90.216.159:8080"

def log(msg):
    print(f"  → {msg}")

print(f"\n{'='*60}")
print(f"UNIVERSAL Default-Cred Flow Test: {TARGET}")
print(f"{'='*60}")

tgt = Target(TARGET, timeout=10)

# 1) HTML login form
print("\n[1] HTML login form (discover_login):")
login = discover_login(tgt, progress=log)
print(f"  Natija: {login or 'TOPILMADI'}")

# 2) JS bundle tahlili
print("\n[2] JS bundle tahlili (harvest_login_hints):")
hint_eps, hint_uf, hint_pf, hint_extras, hint_enc = harvest_login_hints(tgt, progress=log)
print(f"  Endpoints: {hint_eps}")
print(f"  User fields: {hint_uf}")
print(f"  Pass fields: {hint_pf}")
print(f"  Preferred enc: {hint_enc}")

# 3) API login discovery
print("\n[3] API login discovery:")
api_login = discover_api_login(tgt, progress=log, extra_paths=hint_eps,
                                user_keys=hint_uf, pass_keys=hint_pf,
                                extras=hint_extras, preferred_enc=hint_enc)
if api_login:
    print(f"  ✓ Topildi: {api_login['path']} [{api_login['enc']}]")
    print(f"    User keys: {api_login['user_keys']}")
    print(f"    Pass keys: {api_login['pass_keys']}")
else:
    print("  ✗ API login topilmadi!")
    # Fallback manual probe
    print("\n  Manual probe:")
    uks = ["login", "username", "email", "user"]
    pks = ["password", "pass", "parol"]
    for path in ["/api/auth/login", "/api/login", "/login"]:
        url = TARGET.rstrip("/") + path
        try:
            r, _ = _login_attempt(tgt, url, "test", "test", uks, pks, "json")
            print(f"    {path} [json]: status={r.status_code}, body={r.text[:80] if r.text else ''}")
        except Exception as e:
            print(f"    {path}: {e}")
    sys.exit(1)

url = TARGET.rstrip("/") + "/" + api_login["path"].lstrip("/")
uks = api_login["user_keys"]
pks = api_login["pass_keys"]
enc = api_login["enc"]

# 4) CASCADE LOGIN TEST — eng muhim qism
print(f"\n[4] CASCADE LOGIN TEST (admin:Admin1234):")
print(f"  URL: {url}")
print(f"  Kalitlar: user={uks[:4]}, pass={pks[:3]}")
try:
    r, used_uk, used_pk = _cascade_login(tgt, url, "admin", "Admin1234", uks, pks, enc)
    print(f"  ✓ Natija: status={r.status_code}, used_key={used_uk}:{used_pk}")
    print(f"    Body: {(r.text or '')[:150]}")
    if r.status_code in (200, 201):
        print(f"  ★ MUVAFFAQIYAT! Login ishladi!")
    else:
        print(f"  ✗ Login ishlamadi (status {r.status_code})")
except Exception as e:
    print(f"  ✗ XATO: {e}")

# 5) Noto'g'ri hisob bilan cascade
print(f"\n[5] CASCADE LOGIN (noto'g'ri hisob - random):")
import random, string
rand_user = "".join(random.choices(string.ascii_lowercase, k=8))
rand_pass = "".join(random.choices(string.ascii_lowercase, k=8))
try:
    r2, used_uk2, used_pk2 = _cascade_login(tgt, url, rand_user, rand_pass, uks, pks, enc)
    print(f"  Natija: status={r2.status_code}, used_key={used_uk2}:{used_pk2}")
    print(f"    Body: {(r2.text or '')[:150]}")
except Exception as e:
    print(f"  XATO: {e}")

# 6) Verification
print(f"\n[6] VERIFICATION (verify_default_creds_json):")
try:
    v = verify_default_creds_json(tgt, url, "admin", "Admin1234", uks, pks, enc)
    print(f"  confirmed: {v['confirmed']}")
    print(f"  techniques: {v['techniques']}")
    if v.get('used_keys'):
        print(f"  used_keys: {v['used_keys']}")
    if v['confirmed']:
        print(f"  ★★★ DEFAULT CREDENTIAL TOPILDI! ★★★")
    else:
        print(f"  ✗ Verification muvaffaqiyatsiz")
except Exception as e:
    print(f"  XATO: {e}")

print(f"\n{'='*60}")
print("Test tugadi")
print(f"{'='*60}\n")

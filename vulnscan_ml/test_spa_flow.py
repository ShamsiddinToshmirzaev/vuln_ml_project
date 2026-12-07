"""SPA target uchun skaner flow'ini bosqichma-bosqich test qilish.
Qaysi bosqichda muammo borligini ko'rsatadi."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vulnscan.dynamic_scanner import (
    Target, discover_login, harvest_login_hints, discover_api_login,
    _narrow_key_pair
)
from vulnscan.access_verify import _login_attempt, verify_default_creds_json

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://91.90.216.159:8080"

def log(msg):
    print(f"  → {msg}")

print(f"\n{'='*60}")
print(f"SPA Login Flow Test: {TARGET}")
print(f"{'='*60}")

tgt = Target(TARGET, timeout=10)

# 1) HTML login form qidiruvi
print("\n[1] HTML login form (discover_login):")
login = discover_login(tgt, progress=log)
print(f"  Natija: {login}")

# 2) JS bundle tahlili
print("\n[2] JS bundle tahlili (harvest_login_hints):")
hint_eps, hint_uf, hint_pf, hint_extras, hint_enc = harvest_login_hints(tgt, progress=log)
print(f"  Endpoints: {hint_eps}")
print(f"  User fields: {hint_uf}")
print(f"  Pass fields: {hint_pf}")
print(f"  Extras: {hint_extras}")
print(f"  Preferred enc: {hint_enc}")

# 3) API login discovery
print("\n[3] API login discovery (discover_api_login):")
api_login = discover_api_login(tgt, progress=log, extra_paths=hint_eps,
                                user_keys=hint_uf, pass_keys=hint_pf,
                                extras=hint_extras, preferred_enc=hint_enc)
print(f"  Natija: {api_login}")

if not api_login:
    print("\n  ⚠ API login topilmadi! JSON_LOGIN_PATHS dan sinab ko'raman...")
    # Manual probe
    from vulnscan.access_verify import _login_attempt
    uks = ["login", "username", "email", "user"]
    pks = ["password", "pass", "parol"]
    for path in ["/api/auth/login", "/api/login", "/login"]:
        url = TARGET.rstrip("/") + path
        for enc in ("json", "form"):
            try:
                r, _ = _login_attempt(tgt, url, "zz_probe_zz", "zz_probe_zz", uks, pks, enc)
                print(f"    {path} [{enc}]: status={r.status_code}, len={len(r.text or '')}")
                if r.status_code < 500:
                    print(f"      Body: {(r.text or '')[:100]}")
            except Exception as e:
                print(f"    {path} [{enc}]: XATO: {e}")
    sys.exit(1)

# 4) Kalit juftligi aniqlash
print("\n[4] Kalit juftligi tekshiruvi:")
url = TARGET.rstrip("/") + "/" + api_login["path"].lstrip("/")
uks = api_login["user_keys"]
pks = api_login["pass_keys"]
enc = api_login["enc"]
print(f"  URL: {url}")
print(f"  Kalitlar: user={uks}, pass={pks}")

# Har bir kalitni alohida sinash
print("\n  Har bir user_key alohida:")
for uk in ["login", "username", "email", "user"]:
    try:
        r, _ = _login_attempt(tgt, url, "zz_probe_zz", "zz_probe_zz", [uk], ["password"], enc)
        print(f"    {uk}:password → status={r.status_code}, body={r.text[:80] if r.text else ''}")
    except Exception as e:
        print(f"    {uk}:password → XATO: {e}")

# 5) admin:Admin1234 ni single_key bilan sinash
print("\n[5] admin:Admin1234 sinovi:")
# a) single_key=True, uks[0] bilan
print(f"  a) single_key=True, key={uks[0]}:")
try:
    r, _ = _login_attempt(tgt, url, "admin", "Admin1234", uks, pks, enc, single_key=True)
    print(f"     status={r.status_code}, body={r.text[:120] if r.text else ''}")
except Exception as e:
    print(f"     XATO: {e}")

# b) single_key=True, email bilan
print(f"  b) single_key=True, key=email:")
try:
    r, _ = _login_attempt(tgt, url, "admin", "Admin1234", ["email"], ["password"], enc, single_key=True)
    print(f"     status={r.status_code}, body={r.text[:120] if r.text else ''}")
except Exception as e:
    print(f"     XATO: {e}")

# c) barcha kalitlar bilan (eski usul)
print(f"  c) barcha kalitlar (single_key=False):")
try:
    r, _ = _login_attempt(tgt, url, "admin", "Admin1234", uks, pks, enc, single_key=False)
    print(f"     status={r.status_code}, body={r.text[:120] if r.text else ''}")
except Exception as e:
    print(f"     XATO: {e}")

# 6) Verification
print("\n[6] Verification (verify_default_creds_json):")
v = verify_default_creds_json(tgt, url, "admin", "Admin1234", uks, pks, enc)
print(f"  Natija: {v}")

print(f"\n{'='*60}")
print("Test tugadi")
print(f"{'='*60}\n")

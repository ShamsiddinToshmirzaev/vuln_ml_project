"""API login endpointini to'g'ridan-to'g'ri test qiladi."""
import sys, requests, json

if len(sys.argv) < 2:
    print("Usage: python debug_api_login.py <base_url> [username] [password]")
    sys.exit(1)

BASE = sys.argv[1].rstrip("/")
USER = sys.argv[2] if len(sys.argv) > 2 else "admin"
PASS = sys.argv[3] if len(sys.argv) > 3 else "admin"

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})

# API yo'llar ro'yxati
API_PATHS = [
    "/api/auth/login",
    "/api/login",
    "/auth/login",
    "/api/v1/auth/login",
    "/api/v1/login",
    "/api/auth/signin",
]

# User field nomlari
USER_FIELDS = ["tel", "phone", "Phone", "login", "Login", "LogIn", "username", "email", "user"]
PASS_FIELDS = ["password", "Password", "Parol", "pass"]

print(f"BASE: {BASE}")
print(f"CREDS: {USER} / {PASS}")
print("=" * 60)

# 1) Har bir API path ni probe qilish
print("\n[1] API PATHS PROBE (noto'g'ri creds, JSON):")
working_paths = []
for path in API_PATHS:
    url = BASE + path
    try:
        r = s.post(url, json={"username": "zz_probe", "password": "zz_probe"},
                   headers={"Content-Type": "application/json"}, timeout=10, allow_redirects=False)
        status = r.status_code
        ct = r.headers.get("content-type", "")
        body = r.text[:200]
        print(f"  {path:30s} -> {status} [{ct[:30]}] {body!r}")
        if status in (200, 201, 400, 401, 403, 422):
            working_paths.append(path)
    except Exception as e:
        print(f"  {path:30s} -> XATO: {e}")

if not working_paths:
    print("\n  HECH QANDAY API PATH ISHLAMADI!")
    # Bosh sahifadan JS fayllarini ko'rib, API endpointlarni topish
    print("\n[1b] Bosh sahifadan API endpointlarni qidirish...")
    try:
        import re
        r = s.get(BASE, timeout=10)
        # Script src larni topish
        scripts = re.findall(r'src\s*=\s*["\']([^"\']*\.js[^"\']*)["\']', r.text, re.I)
        print(f"  JS fayllar: {scripts[:10]}")
        for js_url in scripts[:5]:
            if js_url.startswith("/"):
                js_url = BASE + js_url
            elif not js_url.startswith("http"):
                js_url = BASE + "/" + js_url
            try:
                jr = s.get(js_url, timeout=10)
                # API endpointlarni topish
                api_eps = re.findall(r'["\'](/api/[^"\']{3,60})["\']', jr.text)
                api_eps = list(set(api_eps))
                if api_eps:
                    print(f"  {js_url[-40:]}: {api_eps[:15]}")
                # fetch/axios POST qilish yo'llarini topish
                posts = re.findall(r'(?:post|POST|fetch)\s*\(\s*["\']([^"\']+)["\']', jr.text)
                if posts:
                    print(f"  POST urls: {posts[:10]}")
            except:
                pass
    except Exception as e:
        print(f"  XATO: {e}")

# 2) Har bir field nomi bilan to'g'ri creds test
print(f"\n[2] TO'G'RI CREDS BILAN TEST (JSON POST):")
if not working_paths:
    working_paths = API_PATHS[:3]  # baribir sinab ko'ramiz
for path in working_paths[:3]:
    url = BASE + path
    print(f"\n  --- {path} ---")
    for uf in USER_FIELDS[:6]:
        for pf in PASS_FIELDS[:2]:
            try:
                # Alohida session — cookie tozalash
                s2 = requests.Session()
                body = {uf: USER, pf: PASS}
                r = s2.post(url, json=body, headers={"Content-Type": "application/json"},
                           timeout=10, allow_redirects=False)
                marker = ""
                if r.status_code in (200, 201, 302, 303):
                    # Muvaffaqiyat belgisini tekshirish
                    try:
                        data = r.json()
                        if any(k in str(data).lower() for k in ["token", "jwt", "success", "true", "role"]):
                            marker = " <<<< MUVAFFAQIYAT!"
                    except:
                        if r.status_code in (302, 303):
                            marker = f" <<<< REDIRECT to {r.headers.get('location', '?')}"
                cookies = dict(r.cookies)
                print(f"    {uf:12s}/{pf:12s} -> {r.status_code} cookies={cookies} body={r.text[:120]!r}{marker}")
            except Exception as e:
                print(f"    {uf:12s}/{pf:12s} -> XATO: {e}")

# 3) Form-encoded ham sinab ko'ramiz
print(f"\n[3] TO'G'RI CREDS BILAN TEST (FORM-ENCODED POST):")
for path in working_paths[:2]:
    url = BASE + path
    print(f"\n  --- {path} ---")
    for uf in USER_FIELDS[:4]:
        for pf in PASS_FIELDS[:2]:
            try:
                s3 = requests.Session()
                r = s3.post(url, data={uf: USER, pf: PASS},
                           headers={"X-Requested-With": "XMLHttpRequest"},
                           timeout=10, allow_redirects=False)
                marker = ""
                if r.status_code in (200, 201, 302, 303):
                    marker = " <<<< POSSIBLE SUCCESS"
                print(f"    {uf:12s}/{pf:12s} -> {r.status_code} body={r.text[:120]!r}{marker}")
            except Exception as e:
                print(f"    {uf:12s}/{pf:12s} -> XATO: {e}")

# 4) Scanner tuzatilgan discover_api_login testi
print(f"\n[4] TUZATILGAN discover_api_login testi:")
try:
    sys.path.insert(0, "vulnscan_ml")
    from vulnscan.dynamic_scanner import Target, discover_api_login, harvest_login_hints
    tgt = Target(BASE)
    hints = harvest_login_hints(tgt, progress=lambda m: print(f"    {m}"))
    print(f"    Hints: eps={hints[0][:5]}, ufs={hints[1][:3]}, pfs={hints[2][:3]}")
    api = discover_api_login(tgt, progress=lambda m: print(f"    {m}"),
                              extra_paths=hints[0], user_keys=hints[1], pass_keys=hints[2],
                              extras=hints[3], preferred_enc=hints[4])
    print(f"    API login: {api}")
except Exception as e:
    import traceback
    print(f"    XATO: {e}")
    traceback.print_exc()

print(f"\n{'='*60}")
print("DIAGNOSTIKA TUGADI")

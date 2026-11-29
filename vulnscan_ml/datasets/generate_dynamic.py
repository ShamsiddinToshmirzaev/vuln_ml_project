"""Model 2 uchun sintetik o'quv to'plami: HTTP zond kuzatuvlari simulyatsiyasi.

Har bir namuna - skaner real ilovadan yig'adigan kuzatuv bilan bir xil tuzilmadagi
lug'at (base/probe/alt javoblar, status kodlar, vaqt, cookie, redirect). Belgilar
`vulnscan.features.dynamic_vector` orqali hisoblanadi, shuning uchun o'qitish va
real skanerlashda aynan bir xil belgi ajratish ishlatiladi.

Sinflar: normal / sqli / default_credential / idor
Ishlatish: python datasets/generate_dynamic.py --n 8000 --out data/dynamic_dataset.json
"""
import argparse
import json
import os
import random
import string
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

R = random.Random(7)

NAMES = ["alice", "bob", "carol", "dave", "eve", "frank", "grace", "heidi", "ivan", "judy", "aziz", "dilnoza", "sardor"]
PRODUCTS = ["Laptop", "Phone", "Monitor", "Keyboard", "Mouse", "Tablet", "Camera", "Printer", "Router", "Speaker"]
SQL_ERRORS = [
    "sqlite3.OperationalError: unrecognized token: \"'\"",
    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
    "ERROR: unterminated quoted string at or near \"'\"",
    "Microsoft OLE DB Provider for ODBC Drivers error: Unclosed quotation mark after the character string",
    "ORA-01756: quoted string not properly terminated",
    "SQLSTATE[42000]: Syntax error or access violation",
]


def word(n=6):
    return "".join(R.choice(string.ascii_lowercase) for _ in range(n))


def page(title, body):
    nav = R.choice(["<nav>Home | Products | Account</nav>", "<header>MyShop</header>", "<div class='menu'>Bosh sahifa | Profil</div>"])
    foot = R.choice(["<footer>(c) 2025</footer>", "<footer>All rights reserved</footer>", ""])
    return f"<html><head><title>{title}</title></head><body>{nav}<h1>{title}</h1>{body}{foot}</body></html>"


def rows(k):
    items = R.sample(PRODUCTS, min(k, len(PRODUCTS)))
    return "".join(f"<tr><td>{R.randint(1, 500)}</td><td>{p}</td><td>${R.randint(5, 999)}</td></tr>" for p in items)


def results_page(k):
    if k == 0:
        return page("Results", R.choice(["<p>No results found</p>", "<p>Hech narsa topilmadi</p>", "<table></table>"]))
    return page("Results", f"<table>{rows(k)}</table>")


def jitter():
    return R.uniform(0.01, 0.25)


# ------------------------------------------------------------------ SQLi
def sqli_obs(vulnerable):
    base_k = R.randint(1, 3)
    base = results_page(base_k)
    bt = jitter()
    o = {"probe_type": "sqli", "base_body": base, "base_status": 200, "base_time": bt,
         "new_cookie": False, "redirect": False, "foreign_marker": False}
    if vulnerable:
        mode = R.choice(["boolean", "boolean", "error", "error_only", "error_only", "error500", "time", "union"])
        o["probe_body"] = results_page(R.randint(base_k + 2, 10))   # ' OR '1'='1 -> barcha yozuvlar
        o["alt_body"] = results_page(0)                               # ' AND '1'='2 -> bo'sh
        o["probe_status"] = 200
        o["probe_time"] = bt + jitter() - 0.1
        o["error_body"] = ""
        if mode == "error":
            o["error_body"] = page("Error", f"<pre>{R.choice(SQL_ERRORS)}</pre>")
        elif mode == "error_only":
            # boolean payload kontekstga mos kelmadi (true/false/base deyarli bir xil),
            # yagona signal — buzuq-qo'shtirnoq zondidan qaytgan SQL xatosi (error-based)
            o["probe_body"] = base
            o["alt_body"] = base if R.random() < 0.7 else results_page(base_k)
            o["probe_status"] = R.choice([200, 200, 500])
            o["error_body"] = page("Error", f"<pre>{R.choice(SQL_ERRORS)}</pre>")
            if o["probe_status"] == 500:
                o["probe_body"] = page("Internal Server Error", f"<pre>{R.choice(SQL_ERRORS)}</pre>")
        elif mode == "error500":
            o["probe_status"] = 500
            o["probe_body"] = page("Internal Server Error", R.choice(["<p>Server error</p>", f"<pre>{R.choice(SQL_ERRORS)}</pre>"]))
            o["alt_body"] = results_page(0)
        elif mode == "time":
            o["probe_body"] = base
            o["alt_body"] = base if R.random() < 0.5 else results_page(0)
            o["probe_time"] = bt + R.uniform(2.0, 5.5)
        elif mode == "union":
            o["probe_body"] = page("Results", f"<table>{rows(base_k)}<tr><td>admin</td><td>5f4dcc3b5aa765d61d8327deb882cf99</td></tr></table>")
    else:
        mode = R.choice(["literal", "literal", "validated", "waf", "static", "noisy"])
        o["probe_status"] = 200
        o["probe_time"] = bt + jitter() - 0.1
        o["error_body"] = ""
        if mode == "literal":          # parametrlangan: payload oddiy matn sifatida qidiriladi
            o["probe_body"] = results_page(0)
            o["alt_body"] = results_page(0)
        elif mode == "validated":      # 400 Bad Request - kiritma validatsiyasi
            o["probe_status"] = 400
            o["probe_body"] = page("Bad Request", "<p>Invalid input</p>")
            o["alt_body"] = o["probe_body"]
        elif mode == "waf":
            o["probe_status"] = 403
            o["probe_body"] = page("Forbidden", "<p>Request blocked by WAF</p>")
            o["alt_body"] = o["probe_body"]
        elif mode == "static":         # parametr javobga ta'sir qilmaydi
            o["probe_body"] = base
            o["alt_body"] = base
        else:                          # dinamik kontent (reklama, vaqt) -> kichik farqlar
            o["probe_body"] = base.replace("</body>", f"<!-- {word(10)} --></body>")
            o["alt_body"] = base.replace("</body>", f"<!-- {word(10)} --></body>")
            o["probe_time"] = bt + R.uniform(0.0, 0.8)
    return o


# ------------------------------------------------------------------ Default credentials
def login_page(msg=""):
    return page("Login", f"<form method='post'><input name='username'><input type='password' name='password'></form>{msg}")


def auth_obs(vulnerable):
    fail_msg = R.choice(["<p class='err'>Invalid username or password</p>", "<p>Login yoki parol noto'g'ri</p>",
                         "<p>Authentication failed</p>", "<p>Incorrect credentials</p>"])
    base = login_page(fail_msg)
    o = {"probe_type": "auth", "base_body": base, "base_status": R.choice([200, 200, 401]),
         "base_time": jitter(), "probe_time": jitter(), "alt_body": "", "error_body": "", "foreign_marker": False}
    if vulnerable:
        style = R.choice(["redirect", "dashboard", "json", "basic"])
        user = R.choice(["admin", "root", "administrator", "tomcat", "guest"])
        if style == "redirect":
            o.update(probe_status=R.choice([302, 303]), probe_body="", redirect=True, new_cookie=True)
        elif style == "dashboard":
            o.update(probe_status=200, redirect=R.random() < 0.5, new_cookie=True,
                     probe_body=page("Dashboard", f"<p>Welcome, {user}!</p><a href='/logout'>Logout</a>"))
        elif style == "json":
            o.update(probe_status=200, redirect=False, new_cookie=R.random() < 0.6,
                     probe_body='{"status":"ok","token":"%s","user":"%s"}' % (word(32), user))
        else:
            o.update(probe_status=200, redirect=False, new_cookie=False, base_status=401,
                     probe_body=page("Admin panel", f"<p>Admin panel - {user}</p><a href='/logout'>Log out</a>"))
    else:
        style = R.choice(["same", "same", "lockout", "captcha", "redirect_back"])
        if style == "same":
            o.update(probe_status=o["base_status"], probe_body=login_page(fail_msg), redirect=False,
                     new_cookie=R.random() < 0.15)   # ba'zi ilovalar har doim yangi sessiya cookie beradi
        elif style == "lockout":
            o.update(probe_status=R.choice([429, 403]), probe_body=page("Locked", "<p>Too many attempts. Account locked, access denied.</p>"),
                     redirect=False, new_cookie=False)
        elif style == "captcha":
            o.update(probe_status=200, probe_body=login_page("<p>Invalid captcha</p><div class='g-recaptcha'></div>"),
                     redirect=False, new_cookie=False)
        else:                                  # muvaffaqiyatsiz kirishda /login ga qayta yo'naltirish
            o.update(probe_status=302, probe_body="", redirect=True, new_cookie=R.random() < 0.3,
                     base_status=302, base_body="")
    return o


# ------------------------------------------------------------------ IDOR
def profile_page(user, extra=""):
    return page("Profile", f"<p>User: {user}</p><p>Email: {user}@example.com</p><p>Balance: ${R.randint(0, 9999)}</p>{extra}")


def order_page(user, oid):
    return page(f"Order #{oid}", f"<p>Customer: {user}</p><p>Address: {R.randint(1, 99)} {word(7).title()} St.</p>{rows(R.randint(1, 3))}")


def idor_obs(vulnerable):
    a, b = R.sample(NAMES, 2)
    kind = R.choice(["profile", "order"])
    mk = (lambda u: profile_page(u)) if kind == "profile" else (lambda u: order_page(u, R.randint(100, 999)))
    own = mk(a)                     # A o'z obyektini ko'radi (baza)
    victim_view = mk(b)             # B o'z obyektini ko'radi (muqobil / haqiqat)
    o = {"probe_type": "idor", "base_body": own, "base_status": 200, "alt_body": victim_view,
         "base_time": jitter(), "probe_time": jitter(), "error_body": "", "new_cookie": False}
    if vulnerable:
        o.update(probe_status=200, probe_body=mk(b), foreign_marker=True, redirect=False)
        if R.random() < 0.25:      # API JSON javobi
            o["base_body"] = json.dumps({"id": R.randint(1, 50), "owner": a, "email": f"{a}@example.com"})
            o["alt_body"] = json.dumps({"id": R.randint(51, 99), "owner": b, "email": f"{b}@example.com"})
            o["probe_body"] = o["alt_body"]
    else:
        style = R.choice(["403", "404", "redirect", "200denied", "public", "own_data"])
        if style == "403":
            o.update(probe_status=403, probe_body=page("Forbidden", "<p>Access denied</p>"), foreign_marker=False, redirect=False)
        elif style == "404":
            o.update(probe_status=404, probe_body=page("Not Found", "<p>Object not found</p>"), foreign_marker=False, redirect=False)
        elif style == "redirect":
            o.update(probe_status=302, probe_body="", foreign_marker=False, redirect=True)
        elif style == "200denied":     # status 200, lekin ruxsat yo'q xabari
            o.update(probe_status=200, probe_body=page("Error", "<p>You are not authorized to view this resource</p>"),
                     foreign_marker=False, redirect=False)
        elif style == "public":        # umumiy (public) obyekt - hamma uchun bir xil, egasi yo'q
            pub = page("Product", f"<p>{R.choice(PRODUCTS)}</p><p>Price: ${R.randint(5, 999)}</p>")
            o.update(base_body=pub, alt_body=pub, probe_body=pub, probe_status=200, foreign_marker=False, redirect=False)
        else:                          # server ID ni e'tiborsiz qoldirib, joriy foydalanuvchi ma'lumotini qaytaradi
            o.update(probe_status=200, probe_body=mk(a), foreign_marker=False, redirect=False)
    return o


def make_dataset(n):
    out = []
    gens = [("sqli", sqli_obs), ("default_credential", auth_obs), ("idor", idor_obs)]
    for i in range(n):
        label, g = gens[i % 3]
        vuln = R.random() < 0.5
        o = g(vuln)
        out.append({"obs": o, "label": label if vuln else "normal"})
    R.shuffle(out)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=8000)
    ap.add_argument("--out", default="data/dynamic_dataset.json")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    data = make_dataset(a.n)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f)
    print(f"[+] {len(data)} ta kuzatuv yozildi: {a.out}")

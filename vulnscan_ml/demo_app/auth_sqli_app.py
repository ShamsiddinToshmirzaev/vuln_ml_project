"""ATAYLAB ZAIF ilova — autentifikatsiya ORTIDAGI SQLi (crawl bilan topiladi).

Maqsad: skanerning avtomatik 2 bosqichli autentifikatsiyali skanini namoyish qilish.
  - Ommaviy (login'siz) sahifalarda SQLi YO'Q.
  - SQLi FAQAT login ortidagi sahifalarda, va ular bosh sahifaga bevosita bog'lanmagan —
    skaner login qilib, /dashboard dan boshlab REKURSIV CRAWL qilib topishi kerak:
        /dashboard  ->  /orders  ->  /order?id=1   (zaif: SQLi)
        /dashboard  ->  /invoices?q=... (POST forma, zaif: SQLi)
  - Default hisob: admin/admin  (skaner buni 1-bosqichda topib, 2-bosqichda qayta ishlatadi).

OGOHLANTIRISH: o'quv maqsadida ataylab zaif. Faqat localhost'da ishlating.
Ishga tushirish:  python demo_app/auth_sqli_app.py   (http://127.0.0.1:5010)
"""
import os
import sqlite3

from flask import Flask, g, redirect, request, session

app = Flask(__name__)
app.secret_key = "demo-only-not-secret"
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "auth_sqli.db")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
    return g.db


@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.executescript(
        "CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);"
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT, total INTEGER, owner TEXT);"
        "CREATE TABLE invoices(id INTEGER PRIMARY KEY, number TEXT, amount INTEGER);"
    )
    c.executemany("INSERT INTO users(username,password) VALUES(?,?)",
                  [("admin", "admin"), ("user", "user")])
    c.executemany("INSERT INTO orders(item,total,owner) VALUES(?,?,?)",
                  [("Laptop", 1200, "admin"), ("Mouse", 25, "admin"), ("Keyboard", 80, "user")])
    c.executemany("INSERT INTO invoices(number,amount) VALUES(?,?)",
                  [("INV-1001", 500), ("INV-1002", 750), ("INV-1003", 900)])
    c.commit()
    c.close()


PAGE = ("<!doctype html><html><head><meta charset=utf-8><title>{t}</title></head>"
        "<body style='font-family:system-ui;max-width:640px;margin:40px auto'>{b}</body></html>")


def logged_in():
    return bool(session.get("user"))


# --------------------------------------------------------- Ommaviy (login'siz)
@app.route("/")
def home():
    # Bosh sahifa FAQAT login'ga bog'langan — ichki zaif sahifalarga havola YO'Q.
    return PAGE.format(t="Bosh sahifa", b=(
        "<h1>Demo Portal</h1>"
        "<p>Buyurtmalar tizimiga kirish uchun tizimga kiring.</p>"
        "<p><a href='/login'>Kirish (login)</a></p>"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # login tekshiruvi parametrlangan (bu yerda SQLi yo'q) — default hisob zaifligi
        row = db().execute("SELECT id FROM users WHERE username=? AND password=?", (u, p)).fetchone()
        if row:
            session["user"] = u
            return redirect("/dashboard")
        return PAGE.format(t="Kirish", b="<p style='color:red'>Noto'g'ri login yoki parol</p>"
                                          "<p><a href='/login'>Qayta urinish</a></p>"), 401
    return PAGE.format(t="Kirish", b=(
        "<h1>Kirish</h1>"
        "<form method='post' action='/login'>"
        "<p>Login: <input name='username'></p>"
        "<p>Parol: <input name='password' type='password'></p>"
        "<button type='submit'>Kirish</button></form>"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# --------------------------------------------- Himoyalangan (login ORTIDA)
@app.route("/dashboard")
def dashboard():
    if not logged_in():
        return redirect("/login")
    # Bu yerdan ichki sahifalarга havolalar — crawl shu havolalar orqali davom etadi.
    return PAGE.format(t="Boshqaruv paneli", b=(
        f"<h1>Salom, {session['user']}</h1>"
        "<ul>"
        "<li><a href='/orders'>Buyurtmalar</a></li>"
        "<li><a href='/invoices'>Hisob-fakturalar</a></li>"
        "</ul>"
        "<p><a href='/logout'>Chiqish</a></p>"))


@app.route("/orders")
def orders():
    if not logged_in():
        return redirect("/login")
    rows = db().execute("SELECT id,item FROM orders").fetchall()
    links = "".join(f"<li><a href='/order?id={r[0]}'>{r[1]}</a></li>" for r in rows)
    return PAGE.format(t="Buyurtmalar", b=f"<h1>Buyurtmalar</h1><ul>{links}</ul>")


@app.route("/order")
def order():
    if not logged_in():
        return redirect("/login")
    oid = request.args.get("id", "1")
    # ZAIF: parametr to'g'ridan-to'g'ri so'rovga qo'shilgan (SQL Injection)
    q = "SELECT item,total,owner FROM orders WHERE id=" + oid
    try:
        row = db().execute(q).fetchone()
    except sqlite3.Error as e:
        # xato-asosidagi SQLi — xato matni qaytariladi
        return PAGE.format(t="Xato", b=f"<pre>SQL error: {e}\nQuery: {q}</pre>"), 500
    if not row:
        return PAGE.format(t="Topilmadi", b="<p>Buyurtma topilmadi</p>"), 404
    return PAGE.format(t="Buyurtma", b=(
        f"<h1>Buyurtma #{oid}</h1>"
        f"<p>Mahsulot: {row[0]}</p><p>Summa: ${row[1]}</p><p>Egasi: {row[2]}</p>"))


@app.route("/invoices", methods=["GET", "POST"])
def invoices():
    if not logged_in():
        return redirect("/login")
    results = ""
    q = request.values.get("q", "")
    if q:
        # ZAIF: qidiruv parametri to'g'ridan-to'g'ri so'rovga qo'shilgan (SQL Injection)
        sql = "SELECT number,amount FROM invoices WHERE number LIKE '%" + q + "%'"
        try:
            rows = db().execute(sql).fetchall()
            results = "<ul>" + "".join(f"<li>{r[0]} — ${r[1]}</li>" for r in rows) + "</ul>"
        except sqlite3.Error as e:
            results = f"<pre>SQL error: {e}\nQuery: {sql}</pre>"
    return PAGE.format(t="Hisob-fakturalar", b=(
        "<h1>Hisob-fakturalar</h1>"
        "<form method='post' action='/invoices'>"
        "<input name='q' placeholder='raqam bo'yicha qidirish'>"
        "<button type='submit'>Qidirish</button></form>" + results))


if __name__ == "__main__":
    init_db()
    app.run(port=5010, debug=False)

"""Zaif test-ilovasi (Flask) — SQL Injection (CWE-89) va Hardcoded Credentials (CWE-798).

OGOHLANTIRISH: bu ilova ATAYLAB zaif yozilgan va faqat VulnScan-ML skanerini sinash
hamda o'quv maqsadida mo'ljallangan. Uni internetga yoki ishlab chiqarish muhitiga
JOYLAMANG — faqat localhost'da ishga tushiring.

Ishga tushirish:
    python -m app.main        (loyiha ildizidan)
    yoki:  python run.py
URL: http://127.0.0.1:5001
"""
import sqlite3

from flask import Flask, redirect, request, session

from app.db import get_conn, init_db
from config import settings

app = Flask(__name__)

# ATAYLAB: maxfiy kalit kodga qattiq yozilgan (hardcoded)
app.secret_key = "flask-hardcoded-session-key-0192837465"

PAGE = ("<html><head><title>{t}</title></head><body>"
        "<nav><a href='/'>Bosh</a> | <a href='/search'>Qidiruv</a> | "
        "<a href='/products'>Mahsulotlar</a> | <a href='/login'>Kirish</a></nav>"
        "<h1>{t}</h1>{b}<footer>Vuln Test App — faqat localhost</footer></body></html>")


@app.route("/")
def home():
    return PAGE.format(t="Vuln Test Shop", b=(
        "<p>Bu ATAYLAB zaif test-ilovasi (SQLi + Hardcoded Credentials).</p>"
        "<ul><li><code>/search?q=Laptop</code> — SQLi (qidiruv)</li>"
        "<li><code>/products?category=electronics&sort=price</code> — SQLi (filtr/ORDER BY)</li>"
        "<li><code>/user?id=1</code> — SQLi (raqamli parametr)</li>"
        "<li><code>/login</code> — SQLi (autentifikatsiyani chetlab o'tish)</li></ul>"))


# --- SQLi #1: qidiruv parametri LIKE ichida (string konkatenatsiya) ---
@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT name, price FROM products WHERE name LIKE '%" + q + "%'"
    try:
        rows = get_conn().execute(sql).fetchall()
    except sqlite3.Error as e:
        return PAGE.format(t="SQL xato", b=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    body = "<table border=1><tr><th>Nomi</th><th>Narx</th></tr>" + "".join(
        f"<tr><td>{r['name']}</td><td>${r['price']}</td></tr>" for r in rows) + "</table>"
    return PAGE.format(t="Qidiruv natijasi", b=body if rows else "<p>Hech narsa topilmadi</p>")


# --- SQLi #2: kategoriya filtri + ORDER BY (f-string) ---
@app.route("/products")
def products():
    category = request.args.get("category", "")
    sort = request.args.get("sort", "id")
    sql = f"SELECT name, category, price FROM products WHERE category = '{category}' ORDER BY {sort}"
    try:
        rows = get_conn().execute(sql).fetchall()
    except sqlite3.Error as e:
        return PAGE.format(t="SQL xato", b=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    body = "<table border=1><tr><th>Nomi</th><th>Kategoriya</th><th>Narx</th></tr>" + "".join(
        f"<tr><td>{r['name']}</td><td>{r['category']}</td><td>${r['price']}</td></tr>" for r in rows) + "</table>"
    return PAGE.format(t="Mahsulotlar", b=body if rows else "<p>Topilmadi</p>")


# --- SQLi #3: raqamli parametr (qo'shtirnoqsiz) ---
@app.route("/user")
def user():
    uid = request.args.get("id", "1")
    sql = "SELECT username, email, role FROM users WHERE id = " + uid
    try:
        row = get_conn().execute(sql).fetchone()
    except sqlite3.Error as e:
        return PAGE.format(t="SQL xato", b=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    if not row:
        return PAGE.format(t="Topilmadi", b="<p>Foydalanuvchi yo'q</p>"), 404
    return PAGE.format(t="Foydalanuvchi", b=(
        f"<p>Username: {row['username']}</p><p>Email: {row['email']}</p><p>Role: {row['role']}</p>"))


# --- SQLi #4: autentifikatsiyani chetlab o'tish (login) ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        sql = "SELECT id, role FROM users WHERE username = '" + u + "' AND password = '" + p + "'"
        try:
            row = get_conn().execute(sql).fetchone()
        except sqlite3.Error as e:
            return PAGE.format(t="SQL xato", b=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
        if row:
            session["uid"], session["role"] = row["id"], row["role"]
            return PAGE.format(t="Boshqaruv paneli", b="<p>Welcome! Siz tizimga kirdingiz.</p><a href='/logout'>Chiqish</a>")
        return PAGE.format(t="Kirish", b="<p class='err'>Invalid username or password</p>"
                                         "<form method='post'><input name='username'>"
                                         "<input type='password' name='password'><button>Kirish</button></form>"), 200
    return PAGE.format(t="Kirish", b="<form method='post'><input name='username' placeholder='login'>"
                                     "<input type='password' name='password' placeholder='parol'>"
                                     "<button>Kirish</button></form>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


def create_app():
    init_db()
    # Hardcoded parollar sozlamalardan yuklanadi (demo uchun log)
    app.config["DB_PASSWORD"] = settings.DB_PASSWORD
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)

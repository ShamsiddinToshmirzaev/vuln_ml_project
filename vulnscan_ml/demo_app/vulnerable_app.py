"""ATAYLAB ZAIF qilingan namunaviy ilova — FAQAT skanerni sinash uchun.

OGOHLANTIRISH: bu ilova o'quv maqsadida ataylab zaif yozilgan (SQLi, standart
parol, IDOR). Uni hech qachon internetga yoki ishlab chiqarish (production)
muhitiga joylamang. Faqat localhost'da, skanerni namoyish qilish uchun ishlating.

Ishga tushirish:  python demo_app/vulnerable_app.py   (http://127.0.0.1:5001)
"""
import os
import sqlite3

from flask import Flask, g, redirect, request, session

app = Flask(__name__)
app.secret_key = "demo-only-not-secret"
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.db")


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
    c.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
        CREATE TABLE profiles(id INTEGER PRIMARY KEY, user_id INTEGER, email TEXT, balance INTEGER);
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price INTEGER);
    """)
    c.executemany("INSERT INTO users VALUES(?,?,?,?)", [
        (1, "admin", "admin", "admin"), (2, "alice", "Alice#2024", "user"), (3, "bob", "b0bPass!", "user")])
    c.executemany("INSERT INTO profiles VALUES(?,?,?,?)", [
        (1, 1, "admin@demo.local", 99999), (2, 2, "alice@demo.local", 1500), (3, 3, "bob@demo.local", 320)])
    c.executemany("INSERT INTO products VALUES(?,?,?)", [
        (1, "Laptop", 1200), (2, "Phone", 800), (3, "Monitor", 300)])
    c.commit()
    c.close()


PAGE = "<html><head><title>{t}</title></head><body><nav>Demo Shop | Home | Products | Account</nav>{b}<footer>(c) demo</footer></body></html>"


@app.route("/")
def home():
    return PAGE.format(t="Demo Shop", b="<h1>Demo Shop</h1><p>VulnScan-ML test nishoni</p>")


# --- SQLi: qidiruv parametri to'g'ridan-to'g'ri SQL ga qo'shilgan (ZAIF) ---
@app.route("/search")
def search():
    q = request.args.get("q", "")
    try:
        cur = db().execute("SELECT name, price FROM products WHERE name LIKE '%" + q + "%'")
        rows = cur.fetchall()
    except sqlite3.Error as e:
        return PAGE.format(t="Error", b=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    body = "<h1>Results</h1><table>" + "".join(f"<tr><td>{n}</td><td>${p}</td></tr>" for n, p in rows) + "</table>"
    if not rows:
        body = "<h1>Results</h1><p>No results found</p>"
    return PAGE.format(t="Results", b=body)


# --- Default credentials: 'admin/admin' mavjud, brute-force himoyasi yo'q (ZAIF) ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        row = db().execute("SELECT id, role FROM users WHERE username=? AND password=?", (u, p)).fetchone()
        if row:
            session["uid"], session["role"] = row[0], row[1]
            return PAGE.format(t="Dashboard", b=f"<h1>Dashboard</h1><p>Welcome, {u}!</p><a href='/logout'>Logout</a>")
        return PAGE.format(t="Login", b="<h1>Login</h1><p class='err'>Invalid username or password</p>"), 200
    return PAGE.format(t="Login", b="<form method='post'><input name='username'><input type='password' name='password'><button>Kirish</button></form>")


# --- IDOR: profil id server tomonda egalik tekshirilmasdan ochiladi (ZAIF) ---
@app.route("/profile")
def profile():
    pid = request.args.get("id", "1")
    row = db().execute("SELECT u.username, p.email, p.balance FROM profiles p JOIN users u ON u.id=p.user_id WHERE p.id=?", (pid,)).fetchone()
    if not row:
        return PAGE.format(t="Not Found", b="<p>Object not found</p>"), 404
    return PAGE.format(t="Profile", b=f"<h1>Profile</h1><p>User: {row[0]}</p><p>Email: {row[1]}</p><p>Balance: ${row[2]}</p>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    app.run(port=5001, debug=False)

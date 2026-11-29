"""Demo ilovaning XAVFSIZ varianti — skanerning noto'g'ri ishorat (false positive)
bermasligini ko'rsatish uchun. Barcha to'rt zaiflik bartaraf etilgan:
  • SQLi  -> parametrlangan so'rovlar
  • Default creds -> admin/admin yo'q + urinishlarni cheklash (lockout)
  • IDOR  -> server tomonda egalik tekshiruvi
Ishga tushirish: python demo_app/secure_app.py   (http://127.0.0.1:5002)
"""
import os
import sqlite3

from flask import Flask, g, redirect, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", os.urandom(16).hex())
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure.db")
_attempts = {}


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
    c.executescript("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, pw_hash TEXT, role TEXT);"
                    "CREATE TABLE profiles(id INTEGER PRIMARY KEY, user_id INTEGER, email TEXT);"
                    "CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price INTEGER);")
    # Kuchli, noyob parollar (hash saqlanadi); 'admin/admin' yo'q
    import hashlib
    h = lambda p: hashlib.sha256(p.encode()).hexdigest()
    c.executemany("INSERT INTO users VALUES(?,?,?,?)", [
        (1, "admin", h("S3cure#Adm!n2024"), "admin"), (2, "alice", h("Alice#2024"), "user")])
    c.executemany("INSERT INTO profiles VALUES(?,?,?)", [(1, 1, "admin@demo.local"), (2, 2, "alice@demo.local")])
    c.executemany("INSERT INTO products VALUES(?,?,?)", [(1, "Laptop", 1200), (2, "Phone", 800)])
    c.commit()
    c.close()


PAGE = "<html><head><title>{t}</title></head><body><nav>Secure Shop | Home</nav>{b}<footer>(c)</footer></body></html>"


@app.route("/")
def home():
    return PAGE.format(t="Secure Shop", b="<h1>Secure Shop</h1>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT name, price FROM products WHERE name LIKE ?", ("%" + q + "%",)).fetchall()
    body = ("<h1>Results</h1><table>" + "".join(f"<tr><td>{n}</td><td>${p}</td></tr>" for n, p in rows) + "</table>") \
        if rows else "<h1>Results</h1><p>No results found</p>"
    return PAGE.format(t="Results", b=body)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        import hashlib
        u, p = request.form.get("username", ""), request.form.get("password", "")
        if _attempts.get(u, 0) >= 5:
            return PAGE.format(t="Locked", b="<p>Too many attempts. Account locked, access denied.</p>"), 429
        row = db().execute("SELECT id, role FROM users WHERE username=? AND pw_hash=?",
                           (u, hashlib.sha256(p.encode()).hexdigest())).fetchone()
        if row:
            _attempts[u] = 0
            session["uid"], session["role"] = row[0], row[1]
            return PAGE.format(t="Dashboard", b=f"<h1>Dashboard</h1><p>Welcome, {u}!</p><a href='/logout'>Logout</a>")
        _attempts[u] = _attempts.get(u, 0) + 1
        return PAGE.format(t="Login", b="<p class='err'>Invalid username or password</p>"), 200
    return PAGE.format(t="Login", b="<form method='post'><input name='username'><input type='password' name='password'></form>")


@app.route("/profile")
def profile():
    # IDOR himoyasi: faqat JORIY foydalanuvchining profili (egalik tekshiruvi)
    uid = session.get("uid")
    if not uid:
        return redirect("/login")
    requested = request.args.get("id", str(uid))
    if str(requested) != str(uid):
        return PAGE.format(t="Forbidden", b="<p>Access denied</p>"), 403
    row = db().execute("SELECT u.username, p.email FROM profiles p JOIN users u ON u.id=p.user_id WHERE p.user_id=?", (uid,)).fetchone()
    return PAGE.format(t="Profile", b=f"<h1>Profile</h1><p>User: {row[0]}</p><p>Email: {row[1]}</p>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    app.run(port=5002, debug=False)

"""ATAYLAB ZAIF ilova — IDOR / BOLA (ruxsatsiz obyektga murojaat).

Maqsad: skanerning IDOR aniqlashini namoyish qilish. Bir foydalanuvchi (admin) sifatida
kirib, BOSHQA foydalanuvchilarning (id=2,3) shaxsiy obyektlariga ruxsatsiz kirish mumkin.

Zaifliklar:
  - Query IDOR (login ortida):  GET /account?id=N  -> N-foydalanuvchi profili (email, balance)
      egalik tekshiruvi yo'q -> boshqa hisobni ko'rish mumkin.
  - Path IDOR (login ortida):   GET /api/users/N   -> N-foydalanuvchi JSON (email, phone)
  - Broken access (anonim):     GET /invoice?id=N  -> login talab qilmaydi (sessiyasiz ham ochiladi)

Default hisob: admin/admin (skaner 1-bosqichda topadi, 2-bosqichда login qilib IDOR'ni topadi).

OGOHLANTIRISH: o'quv maqsadida ataylab zaif. Faqat localhost'da.
Ishga tushirish:  python idor_app/app.py   (http://127.0.0.1:5020)
"""
from flask import Flask, request, session, redirect, jsonify

app = Flask(__name__)
app.secret_key = "demo-only-not-secret"

USERS = {
    1: {"username": "admin", "password": "admin", "email": "admin@corp.uz", "phone": "+998901112233", "balance": 1500},
    2: {"username": "alice", "password": "alicepw", "email": "alice@corp.uz", "phone": "+998907778899", "balance": 9200},
    3: {"username": "bob", "password": "bobpw", "email": "bob@corp.uz", "phone": "+998933334455", "balance": 430},
}
INVOICES = {1: {"number": "INV-1001", "amount": 500, "owner": "admin"},
            2: {"number": "INV-1002", "amount": 7400, "owner": "alice"},
            3: {"number": "INV-1003", "amount": 120, "owner": "bob"}}

PAGE = ("<!doctype html><meta charset=utf-8><title>{t}</title>"
        "<body style='font-family:system-ui;max-width:640px;margin:40px auto'>{b}</body>")


def me():
    return session.get("uid")


@app.route("/")
def home():
    return PAGE.format(t="IDOR Demo", b="<h1>Billing Portal</h1><p><a href='/login'>Kirish</a></p>")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        for uid, rec in USERS.items():
            if rec["username"] == u and rec["password"] == p:
                session["uid"] = uid
                return redirect("/dashboard")
        return PAGE.format(t="Kirish", b="<p style='color:red'>Noto'g'ri</p><a href=/login>qayta</a>"), 401
    return PAGE.format(t="Kirish", b=(
        "<form method=post action=/login>"
        "<p>Login: <input name=username></p><p>Parol: <input name=password type=password></p>"
        "<button>Kirish</button></form>"))


@app.route("/dashboard")
def dashboard():
    uid = me()
    if not uid:
        return redirect("/login")
    # O'ZINING id'si bilan havolalar — crawler shu son id'larni IDOR nomzodi sifatida oladi
    return PAGE.format(t="Panel", b=(
        f"<h1>Salom, {USERS[uid]['username']}</h1>"
        f"<ul>"
        f"<li><a href='/account?id={uid}'>Mening hisobim</a></li>"
        f"<li><a href='/api/users/{uid}'>API profil</a></li>"
        f"<li><a href='/invoice?id={uid}'>Mening hisob-fakturam</a></li>"
        f"</ul>"))


@app.route("/account")
def account():
    """Query IDOR: egalik tekshirilmaydi — har qanday id ko'riladi."""
    if not me():
        return redirect("/login")
    try:
        uid = int(request.args.get("id", me()))
    except ValueError:
        return "bad id", 400
    u = USERS.get(uid)
    if not u:
        return PAGE.format(t="Yo'q", b="<p>Hisob topilmadi</p>"), 404
    return PAGE.format(t="Hisob", b=(
        f"<h1>Hisob #{uid}</h1><p>username: {u['username']}</p>"
        f"<p>email: {u['email']}</p><p>phone: {u['phone']}</p><p>balance: ${u['balance']}</p>"))


@app.route("/api/users/<int:uid>")
def api_user(uid):
    """Path IDOR: /api/users/N — egalik tekshirilmaydi."""
    if not me():
        return jsonify({"error": "auth required"}), 401
    u = USERS.get(uid)
    if not u:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": uid, "username": u["username"], "email": u["email"],
                    "phone": u["phone"], "balance": u["balance"]})


@app.route("/invoice")
def invoice():
    """Broken access control: login TALAB QILINMAYDI — sessiyasiz ham ochiladi."""
    try:
        iid = int(request.args.get("id", 1))
    except ValueError:
        return "bad id", 400
    inv = INVOICES.get(iid)
    if not inv:
        return PAGE.format(t="Yo'q", b="<p>Faktura topilmadi</p>"), 404
    return PAGE.format(t="Faktura", b=(
        f"<h1>{inv['number']}</h1><p>owner: {inv['owner']}</p><p>amount: ${inv['amount']}</p>"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(port=5020, debug=False)

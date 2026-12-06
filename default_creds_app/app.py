"""ATAYLAB zaif — standart (default) login/parol bilan kiradigan namunaviy ilova.

VulnScan-ML ning default-credential (CWE-1392) aniqlashini sinash uchun nishon.
Bir nechta zaiflik ko'rsatilgan:
  • admin/admin — klassik standart hisob (wordlist topadi)
  • tomcat/tomcat, user/user — boshqa standart hisoblar
  • brute-force himoyasi YO'Q (urinishlar cheklanmaydi)
  • parollar ochiq (plaintext) saqlanadi

OGOHLANTIRISH: faqat localhost'da, o'quv/test maqsadida. Internetga joylamang!

Ishga tushirish:  python app.py       (http://127.0.0.1:5003)
"""
from flask import Flask, redirect, request, session

app = Flask(__name__)
app.secret_key = "insecure-demo-key"   # hardcoded, demo

# ATAYLAB: standart hisoblar, ochiq parol, o'zgartirish majburiyati yo'q
USERS = {
    "admin": {"password": "admin", "role": "admin"},
    "administrator": {"password": "password", "role": "admin"},
    "tomcat": {"password": "tomcat", "role": "manager"},
    "user": {"password": "user", "role": "user"},
    "guest": {"password": "guest", "role": "guest"},
}

PAGE = ("<html><head><title>{t}</title></head><body>"
        "<nav><a href='/'>Bosh</a> | <a href='/login'>Kirish</a> | <a href='/admin'>Admin</a></nav>"
        "<h1>{t}</h1>{b}<footer>Default-Creds Test App — faqat localhost</footer></body></html>")


@app.route("/")
def home():
    return PAGE.format(t="Default-Creds Test App", b=(
        "<p>Bu ATAYLAB zaif ilova — standart login/parol bilan kiriladi.</p>"
        "<p>Masalan: <code>admin / admin</code>, <code>tomcat / tomcat</code>, <code>user / user</code>.</p>"
        "<p>Brute-force himoyasi yo'q. Skanerni <code>/login</code> ga qarating.</p>"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        rec = USERS.get(u)
        if rec and rec["password"] == p:          # ATAYLAB: oddiy tekshiruv, lockout yo'q
            session["user"] = u
            session["role"] = rec["role"]
            return PAGE.format(t="Dashboard", b=(
                f"<p>Welcome, {u}! Rol: {rec['role']}.</p>"
                "<p>Tizimga muvaffaqiyatli kirdingiz.</p><a href='/logout'>Logout</a>"))
        return PAGE.format(t="Kirish", b=(
            "<p class='err'>Invalid username or password</p>"
            "<form method='post'><input name='username' placeholder='login'>"
            "<input type='password' name='password' placeholder='parol'>"
            "<button>Kirish</button></form>")), 200
    return PAGE.format(t="Kirish", b=(
        "<form method='post'><input name='username' placeholder='login'>"
        "<input type='password' name='password' placeholder='parol'>"
        "<button>Kirish</button></form>"))


@app.route("/admin")
def admin():
    if session.get("role") == "admin":
        return PAGE.format(t="Admin panel", b="<p>Maxfiy admin bo'limi.</p><a href='/logout'>Logout</a>")
    return PAGE.format(t="Ruxsat yo'q", b="<p>Avval admin sifatida kiring.</p>"), 403


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003)

from flask import Flask, request, jsonify
app=Flask(__name__)
USERS=[{"username":"admin","password":"S3cretAdminPass"},{"username":"alice","password":"alicepw"}]

PAGE=("<!doctype html><meta charset=utf-8><title>NoSQL Demo</title>"
      "<body style='font-family:system-ui;max-width:640px;margin:40px auto'>{b}</body>")

@app.route("/")
def home():
    return PAGE.format(b=(
        "<h1>NoSQL Injection Demo</h1>"
        "<p>Bu ilova ataylab zaif (MongoDB <code>$ne</code> operator injeksiyasi). "
        "Faqat localhost'da, o'quv maqsadida.</p>"
        "<h3>Oddiy kirish (to'g'ri parol kerak)</h3>"
        "<form method=post action=/login>"
        "<p>Login: <input name=username value=admin></p>"
        "<p>Parol: <input name=password type=password></p>"
        "<button>Kirish</button></form>"
        "<h3>Zaiflik namoyishi (parolsiz bypass)</h3>"
        "<p>Quyidagi tugma parol o'rniga <code>{\"$ne\":\"x\"}</code> yuboradi — "
        "ya'ni \"paroli x ga teng bo'lmagan admin\" — va tekshiruvni aldaydi:</p>"
        "<form method=post action=/login>"
        "<input type=hidden name=username value=admin>"
        "<input type=hidden name='password[$ne]' value=x>"
        "<button>$ne bilan parolsiz kirish</button></form>"
        "<hr><p style='color:#888;font-size:12px'>Skaner uchun API: "
        "<code>POST /api/login</code> (JSON). Masalan: "
        "<code>{\"username\":\"admin\",\"password\":{\"$ne\":\"x\"}}</code></p>"))

@app.route("/login",methods=["GET","POST"])
def login_html():
    if request.method=="GET":
        return home()
    r=_auth(request)
    if r["ok"]:
        return PAGE.format(b=f"<h1 style='color:green'>Kirish muvaffaqiyatli ✅</h1>"
                             f"<p>{r['msg']}</p><p><a href=/>Orqaga</a></p>")
    return PAGE.format(b="<h1 style='color:red'>Noto'g'ri login yoki parol ❌</h1>"
                         "<p><a href=/>Orqaga</a></p>"),200
def match(cond, value):
    # Mongo-ga o'xshash moslik (ATAYLAB zaif: operator obyektlarни talqin qiladi)
    if isinstance(cond, dict):
        for op,v in cond.items():
            if op=="$ne":  return value!=v
            if op=="$eq":  return value==v
            if op=="$gt":  return str(value)>str(v)
            if op=="$in":  return value in (v or [])
            if op=="$regex": 
                import re; return re.search(v, str(value)) is not None
        return False
    return value==cond
def _auth(req):
    d=req.get_json(silent=True) or req.form.to_dict() or {}
    u=d.get("username"); p=d.get("password")
    # qavs-notatsiya (p[$ne]=) ni ham qo'llab-quvvatlash (Express qs taqlidi)
    if isinstance(u,str) and not isinstance(p,(dict,)):
        br={}
        for k in req.form:
            if k.startswith("password["):
                br[k[k.index("[")+1:-1]]=req.form[k]
        if br: p=br
    for usr in USERS:
        if match(u,usr["username"]) and match(p,usr["password"]):
            return {"ok":True,"msg":"Welcome "+usr["username"]+"! token=abc123"}
    return {"ok":False,"msg":"Invalid username or password"}

@app.route("/api/login",methods=["POST"])
def login():
    return jsonify(_auth(request)),200
app.run(port=5058)

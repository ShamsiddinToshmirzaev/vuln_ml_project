from flask import Flask, request, jsonify
app=Flask(__name__)
USERS=[{"username":"admin","password":"S3cretAdminPass"},{"username":"alice","password":"alicepw"}]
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
@app.route("/api/login",methods=["POST"])
def login():
    d=request.get_json(silent=True) or request.form.to_dict() or {}
    u=d.get("username"); p=d.get("password")
    # qavs-notatsiya (p[$ne]=) ni ham qo'llab-quvvatlash (Express qs taqlidi)
    if isinstance(u,str) and not isinstance(p,(dict,)):
        br={}
        for k in request.form:
            if k.startswith("password["):
                br[k[k.index("[")+1:-1]]=request.form[k]
        if br: p=br
    for usr in USERS:
        if match(u,usr["username"]) and match(p,usr["password"]):
            return jsonify({"ok":True,"msg":"Welcome "+usr["username"]+"! token=abc123"})
    return jsonify({"ok":False,"msg":"Invalid username or password"}),200
app.run(port=5058)

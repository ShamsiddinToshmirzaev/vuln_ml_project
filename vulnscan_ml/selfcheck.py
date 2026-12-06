"""VulnScan-ML o'z-o'zini tekshiruvi — barcha imkoniyatlar ishlayotganini bitta buyruqda sinaydi.

    python selfcheck.py

Har bir tekshiruv uchun ✓ (PASS) yoki ✗ (FAIL) chiqaradi va oxirida umumiy xulosa beradi.
Hech qanday tashqi internet talab qilmaydi (demo ilova va webhook lokal ishga tushiriladi).
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

PASS, FAIL = "\033[92m✓ PASS\033[0m", "\033[91m✗ FAIL\033[0m"
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  {PASS if ok else FAIL}  {name}" + (f"  — {detail}" if detail else ""))
    return ok


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------- 1. Modellar
def t_models():
    print("\n[1] Modellar yuklanishi")
    try:
        from vulnscan.models import DynamicModel, StaticModel
        sm, dm = StaticModel.load(), DynamicModel.load()
        check("Model 1 (statik) yuklandi", "sqli" in sm.classes_ and "hardcoded_credential" in sm.classes_, str(sm.classes_))
        check("Model 2 (dinamik) yuklandi", {"idor", "default_credential"} <= set(dm.classes_), str(dm.classes_))
    except Exception as e:  # noqa: BLE001
        check("Modellarni yuklash", False, str(e))


# ---------------------------------------------------------------- 2. Statik skan + explainability
def t_static():
    print("\n[2] Statik skan (SQLi + Hardcoded) + explainability")
    from vulnscan.static_scanner import scan_path
    target = os.path.join(ROOT, "..", "vuln_test_app")
    if not os.path.isdir(target):
        target = os.path.join(ROOT, "demo_app")
    res = scan_path(target)
    types = {f.vuln_type for f in res.findings}
    check("SQLi topildi", "sqli" in types)
    check("Hardcoded Credentials topildi", "hardcoded_credential" in types)
    has_reason = any(f.details.get("sabab (eng ta'sirli belgilar)", "—") not in ("—", "") for f in res.findings)
    check("Explainability (sabab) mavjud", has_reason,
          next((f.details.get("sabab (eng ta'sirli belgilar)") for f in res.findings if f.vuln_type == "sqli"), ""))


# ---------------------------------------------------------------- 3. Dinamik skan + explainability
def t_dynamic():
    print("\n[3] Dinamik skan (SQLi + Default creds + IDOR) + explainability")
    port = free_port()
    env = dict(os.environ)
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "demo_app", "vulnerable_app.py")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        # demo ilova 5001-portда; tayyor bo'lguncha kutamiz
        import requests
        base = "http://127.0.0.1:5001"
        for _ in range(30):
            try:
                requests.get(base, timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        eps = [{"type": "sqli", "path": "/search", "param": "q"},
               {"type": "auth", "path": "/login", "user": "username", "pass": "password"},
               {"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3]}]
        res = scan_target(base, eps)
        types = {f.vuln_type for f in res.findings}
        check("SQLi topildi", "sqli" in types)
        check("Default Credentials topildi", "default_credential" in types)
        check("IDOR topildi", "idor" in types)
        has_reason = any(f.details.get("sabab (eng ta'sirli belgilar)", "—") not in ("—", "") for f in res.findings)
        check("Explainability (SHAP sabab) mavjud", has_reason,
              next((f.details.get("sabab (eng ta'sirli belgilar)") for f in res.findings if f.vuln_type == "idor"), ""))
        sqli_conf = next((f for f in res.findings if f.vuln_type == "sqli"), None)
        check("SQLi ko'p-texnikali tasdiqlash ishladi",
              bool(sqli_conf) and "✅" in sqli_conf.details.get("tasdiqlash", ""),
              sqli_conf.details.get("tasdiqlash", "") if sqli_conf else "sqli topilmadi")
    except Exception as e:  # noqa: BLE001
        check("Dinamik skan", False, str(e))
    finally:
        proc.terminate()


# ---------------------------------------------------------------- 4. Ogohlantirish (lokal webhook)
def t_notify():
    print("\n[4] Ogohlantirish (webhook) — lokal qabul qiluvchi")
    port = free_port()
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            received.append(self.rfile.read(n))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from vulnscan.notifier import Notifier
        n = Notifier(webhook_url=f"http://127.0.0.1:{port}/hook", min_severity="High")
        dummy = {"scan_type": "static", "target": "selftest", "summary": {"sqli": 1},
                 "findings": [{"vuln_type": "sqli", "title": "SQL Injection", "cwe": "CWE-89",
                               "severity": "Critical", "location": "x.py:1", "confidence": 0.99}]}
        out = n.send(dummy)
        ok = bool(out) and out[0][1] and len(received) == 1
        check("Webhook ogohlantirish yuborildi va qabul qilindi", ok, str(out))
    except Exception as e:  # noqa: BLE001
        check("Ogohlantirish", False, str(e))
    finally:
        srv.shutdown()


# ---------------------------------------------------------------- 5. Watch (yangi-topilma dedup)
def t_watch():
    print("\n[5] Watch rejimi — yangi topilma dedup")
    import tempfile
    from vulnscan.watcher import run_once
    state = os.path.join(tempfile.mkdtemp(), "state.json")
    cfg = {"notify": {}, "watch": {"static_paths": [os.path.join(ROOT, "demo_app")], "state_file": state}}
    try:
        s1 = run_once(cfg, state_path=state, log=lambda *a: None)
        new1 = sum(n for _, _, n, _ in s1)
        s2 = run_once(cfg, state_path=state, log=lambda *a: None)
        new2 = sum(n for _, _, n, _ in s2)
        check("Birinchi skanда yangi topilmalar bor", new1 > 0, f"yangi={new1}")
        check("Ikkinchi skanда yangi topilma yo'q (dedup)", new2 == 0, f"yangi={new2}")
    except Exception as e:  # noqa: BLE001
        check("Watch", False, str(e))


# ---------------------------------------------------------------- 6. Benchmark (ixtiyoriy)
def t_benchmark():
    print("\n[6] Benchmark (Bandit) — ixtiyoriy")
    try:
        import bandit  # noqa: F401
    except ImportError:
        print("  (o'tkazib yuborildi: bandit o'rnatilmagan — `pip install bandit`)")
        return
    try:
        out = subprocess.run([sys.executable, os.path.join(ROOT, "benchmark_tools.py")],
                             capture_output=True, text=True, timeout=300)
        ok = "VulnScan-ML" in out.stdout and "Bandit" in out.stdout
        check("Benchmark ishladi (ML ↔ Bandit)", ok)
    except Exception as e:  # noqa: BLE001
        check("Benchmark", False, str(e))


def t_nosqli():
    print("\n[7] NoSQL injection (MongoDB) aniqlash")
    app_path = os.path.join(ROOT, "..", "nosql_app", "app.py")
    if not os.path.exists(app_path):
        print("  (o'tkazib yuborildi: nosql_app topilmadi)")
        return
    proc = subprocess.Popen([sys.executable, "-I", app_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5058"
        for _ in range(30):
            try:
                requests.post(base + "/api/login", json={"username": "x", "password": "y"}, timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        eps = [{"type": "nosqli", "path": "/api/login", "param": "password", "user": "username", "where": "json"}]
        res = scan_target(base, eps)
        nq = [f for f in res.findings if f.vuln_type == "nosqli"]
        check("NoSQL injection ($ne operator) aniqlandi", bool(nq),
              nq[0].details.get("tasdiqlash", "") if nq else "topilmadi")
    except Exception as e:  # noqa: BLE001
        check("NoSQL injection", False, str(e))
    finally:
        proc.terminate()


def t_auth_sqli():
    print("\n[8] Avtomatik autentifikatsiyali SQLi (login ortida, crawl bilan)")
    app_path = os.path.join(ROOT, "..", "auth_sqli_app", "app.py")
    if not os.path.exists(app_path):
        print("  (o'tkazib yuborildi: auth_sqli_app topilmadi)")
        return
    proc = subprocess.Popen([sys.executable, "-I", app_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5010"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        # 1) login QILMASDAN: login ortidagi SQLi topilmasligi kerak
        r1 = scan_target(base, None, use_sqlmap=False, auto_auth=False)
        sqli1 = [f for f in r1.findings if f.vuln_type == "sqli"]
        check("login'siz: himoyalangan SQLi topilmaydi", not sqli1,
              f"{len(sqli1)} ta topildi" if sqli1 else "0 (kutilganidek)")
        # 2) TO'LIQ AVTOMATIK: default hisob topib, login qilib, crawl bilan SQLi topsin
        r2 = scan_target(base, None, use_sqlmap=False, auto_auth=True)
        sqli2 = [f for f in r2.findings if f.vuln_type == "sqli"]
        check("avtomatik login + crawl: login ortidagi SQLi TASDIQLANDI",
              bool(sqli2) and r2.stats.get("autentifikatsiya") == "discovered",
              f"{len(sqli2)} ta SQLi, auth={r2.stats.get('autentifikatsiya')}")
    except Exception as e:  # noqa: BLE001
        check("Autentifikatsiyali SQLi", False, str(e))
    finally:
        proc.terminate()


def t_idor():
    print("\n[9] IDOR / BOLA aniqlash (query + path, login ortida)")
    app_path = os.path.join(ROOT, "..", "idor_app", "app.py")
    if not os.path.exists(app_path):
        print("  (o'tkazib yuborildi: idor_app topilmadi)")
        return
    proc = subprocess.Popen([sys.executable, "-I", app_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5020"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        idor = [f for f in res.findings if f.vuln_type == "idor" and f.confidence >= 0.95]
        locs = " | ".join(sorted({f.location.split("[")[0].strip() for f in idor}))
        check("IDOR TASDIQLANDI (>=2 endpoint: query + path)", len(idor) >= 2, f"{len(idor)} ta: {locs}")
        has_path = any("api/users" in f.location for f in idor)
        check("Path IDOR (/api/users/N) aniqlandi", has_path, "yo'l-asosidagi IDOR")
    except Exception as e:  # noqa: BLE001
        check("IDOR aniqlash", False, str(e))
    finally:
        proc.terminate()


def t_csrf_creds():
    print("\n[10] CSRF himoyali login'da default-credential aniqlash")
    import tempfile
    app_src = (
        "import secrets\n"
        "from flask import Flask, request, session, redirect\n"
        "app=Flask(__name__); app.secret_key='x'\n"
        "@app.route('/')\n"
        "def h(): return '<a href=\"/login\">login</a>'\n"
        "@app.route('/login', methods=['GET','POST'])\n"
        "def login():\n"
        "    if request.method=='POST':\n"
        "        if request.form.get('_token')!=session.get('csrf'): return 'CSRF token mismatch', 403\n"
        "        if request.form.get('username')=='admin' and request.form.get('password')=='admin123':\n"
        "            session['u']=1; return redirect('/dashboard')\n"
        "        return 'Invalid username or password', 200\n"
        "    t=secrets.token_hex(8); session['csrf']=t\n"
        "    return ('<form method=post action=/login>'\n"
        "            '<input type=hidden name=_token value='+t+'>'\n"
        "            '<input name=username><input name=password type=password><button>K</button></form>')\n"
        "@app.route('/dashboard')\n"
        "def d():\n"
        "    return redirect('/login') if not session.get('u') else '<h1>Welcome admin</h1>'\n"
        "app.run(port=5032)\n")
    f = tempfile.NamedTemporaryFile("w", suffix="_csrfapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5032"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin123" in (x.details or {}).get("topilgan parol", "") for x in dc)
        check("CSRF token bilan admin/admin123 TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta default-cred topildi")
    except Exception as e:  # noqa: BLE001
        check("CSRF default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_spa_json_creds():
    print("\n[11] SPA/JSON API login'da default-credential aniqlash")
    import tempfile
    app_src = (
        "from flask import Flask, request, jsonify\n"
        "app=Flask(__name__)\n"
        "@app.route('/')\n"
        "def h(): return '<!doctype html><title>IT-Markaz | Login</title><div id=app></div>'\n"
        "@app.route('/api/login', methods=['POST'])\n"
        "def a():\n"
        "    d=request.get_json(silent=True) or {}\n"
        "    if d.get('login')=='admin' and d.get('password')=='admin123':\n"
        "        return jsonify({'success':True,'access_token':'eyJhbGciOiJIUzI1NiJ9.ADMIN.sig','role':'admin'})\n"
        "    return jsonify({'success':False,'error':'Login yoki parol notogri'}),401\n"
        "app.run(port=5041)\n")
    f = tempfile.NamedTemporaryFile("w", suffix="_spaapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5041"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin123" in (x.details or {}).get("topilgan parol", "") for x in dc)
        check("JSON API (SPA) admin/admin123 TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta JSON API default-cred topildi")
    except Exception as e:  # noqa: BLE001
        check("SPA JSON default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_universal_spa():
    print("\n[12] Universal: JS'dan endpoint topish + XSRF cookie->header (nostandart SPA)")
    import tempfile
    app_src = (
        "import secrets\n"
        "from flask import Flask, request, jsonify, make_response\n"
        "app=Flask(__name__)\n"
        "@app.route('/')\n"
        "def home():\n"
        "    r=make_response('<!doctype html><title>Login</title><div id=root></div>'\n"
        "                    '<script src=\"/assets/main.9f8e.js\"></script>')\n"
        "    r.set_cookie('XSRF-TOKEN', secrets.token_hex(8)); return r\n"
        "@app.route('/assets/main.9f8e.js')\n"
        "def js():\n"
        "    return ('const API=\"/backend/v3/signin\";axios.post(API,{username:u,password:p},'\n"
        "            '{headers:{\"X-XSRF-TOKEN\":c}})'), 200, {'Content-Type':'application/javascript'}\n"
        "@app.route('/backend/v3/signin', methods=['POST'])\n"
        "def s():\n"
        "    if request.headers.get('X-XSRF-TOKEN') is None: return jsonify({'error':'CSRF required'}),403\n"
        "    d=request.get_json(silent=True) or {}\n"
        "    if d.get('username')=='admin' and d.get('password')=='admin123':\n"
        "        return jsonify({'success':True,'access_token':'eyJ.ADMIN.sig','role':'admin'})\n"
        "    return jsonify({'success':False,'error':'Invalid credentials'}),401\n"
        "app.run(port=5051)\n")
    f = tempfile.NamedTemporaryFile("w", suffix="_uspaapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5051"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin123" in (x.details or {}).get("topilgan parol", "") for x in dc)
        locs = ", ".join(x.location.split("[")[0].strip() for x in dc)
        check("Nostandart endpoint (JS'dan) + XSRF header orqali TASDIQLANDI", ok and bool(dc),
              f"{locs or 'topilmadi'}")
    except Exception as e:  # noqa: BLE001
        check("Universal SPA default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_ajax_form_creds():
    print("\n[13] AJAX forma login: oddiy POST->sahifa, X-Requested-With->JSON (PHP uslubi)")
    import tempfile
    app_src = (
        "from flask import Flask, request, jsonify\n"
        "app=Flask(__name__)\n"
        "PAGE=('<!doctype html><title>IT-Markaz | Login</title>'\n"
        "      '<form method=POST action=\"/\"><input name=username><input name=password type=password>'\n"
        "      '<button>Kirish</button></form>'+'x'*12000)\n"
        "@app.route('/', methods=['GET','POST'])\n"
        "def i():\n"
        "    if request.method=='POST' and request.headers.get('X-Requested-With')=='XMLHttpRequest':\n"
        "        if request.form.get('username')=='admin' and request.form.get('password')=='admin123':\n"
        "            r=jsonify({'success':True,'message':'ok']); r.set_cookie('auth','1'); return r\n"
        "        return jsonify({'success':False,'message':'Login yoki parol notogri'}),200\n"
        "    return PAGE\n"
        "app.run(port=5071)\n").replace("'ok']", "'ok'}")
    f = tempfile.NamedTemporaryFile("w", suffix="_ajaxapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5071"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin123" in (x.details or {}).get("topilgan parol", "") for x in dc)
        check("AJAX forma (X-Requested-With) orqali admin/admin123 TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta topildi")
    except Exception as e:  # noqa: BLE001
        check("AJAX forma default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_query_param_formdata():
    """Query parametr (action=login) + FormData bilan login (PHP uslubi).
    URL: /api/auth.php?action=login, body: FormData(username, password)."""
    print("\n[14] Query param + FormData login: /api/auth.php?action=login (PHP uslubi)")
    import tempfile
    app_src = (
        "from flask import Flask, request, jsonify\n"
        "app=Flask(__name__)\n"
        "PAGE=('<!doctype html><html><head><title>Tizim</title></head><body>'\n"
        "      '<form id=\"loginForm\"><input name=\"username\"><input name=\"password\" type=\"password\">'\n"
        "      '<button>Kirish</button></form>'\n"
        "      '<script>'\n"
        "      'const form=document.getElementById(\"loginForm\");'\n"
        "      'form.addEventListener(\"submit\",async(e)=>{'\n"
        "      '  e.preventDefault();'\n"
        "      '  const fd=new FormData(form);'\n"
        "      '  const res=await fetch(\"api/auth.php?action=login\",{method:\"POST\",body:fd});'\n"
        "      '  const data=await res.json();'\n"
        "      '  Swal.fire({toast:true,position:\"top-end\",timer:2000,'\n"
        "      '    showConfirmButton:false,icon:data.success?\"success\":\"error\",title:data.message});'\n"
        "      '});'\n"
        "      '</script>'+'x'*11000)\n"
        "@app.route('/', methods=['GET'])\n"
        "def index(): return PAGE\n"
        "@app.route('/api/auth.php', methods=['POST'])\n"
        "def auth():\n"
        "    action=request.args.get('action','')\n"
        "    if action!='login': return jsonify({'success':False,'message':'Notogrri sorov.','data':[]})\n"
        "    u=request.form.get('username',''); p=request.form.get('password','')\n"
        "    if u=='admin' and p=='admin123':\n"
        "        r=jsonify({'success':True,'message':'Xush kelibsiz!','data':{'role':'admin'}})\n"
        "        r.set_cookie('session','abc123'); return r\n"
        "    return jsonify({'success':False,'message':'Login yoki parol notogri','data':[]})\n"
        "app.run(port=5072)\n"
    )
    f = tempfile.NamedTemporaryFile("w", suffix="_qparamapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5072"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin123" in (x.details or {}).get("topilgan parol", "") for x in dc)
        check("Query param + FormData: admin/admin123 TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta topildi")
    except Exception as e:  # noqa: BLE001
        check("Query param + FormData default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_root_login_redirect():
    """Bosh sahifada login formasi — redirect bilan dashboard'ga o'tish."""
    print("\n[15] Bosh sahifada (/) login + redirect dashboard'ga")
    import tempfile
    app_src = (
        "from flask import Flask, request, jsonify, redirect\n"
        "app=Flask(__name__)\n"
        "PAGE=('<!doctype html><html><title>Panel</title>'\n"
        "      '<form method=POST action=\"/\"><input name=username>'\n"
        "      '<input name=password type=password><button>Kirish</button></form>'+'x'*11000)\n"
        "DASH='<!doctype html><html><title>Dashboard</title><a href=/logout>Chiqish</a><p>Xush kelibsiz</p></html>'\n"
        "@app.route('/', methods=['GET','POST'])\n"
        "def index():\n"
        "    if request.method=='POST':\n"
        "        if request.form.get('username')=='admin' and request.form.get('password')=='admin':\n"
        "            r=redirect('/dashboard')\n"
        "            r.set_cookie('sess','ok'); return r\n"
        "        return PAGE\n"
        "    return PAGE\n"
        "@app.route('/dashboard')\n"
        "def dash(): return DASH\n"
        "@app.route('/logout')\n"
        "def lo(): return redirect('/')\n"
        "app.run(port=5073)\n"
    )
    f = tempfile.NamedTemporaryFile("w", suffix="_rootlogin.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5073"
        for _ in range(30):
            try:
                requests.get(base + "/", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin" in (x.details or {}).get("topilgan login", "") for x in dc)
        check("Bosh sahifada login: admin/admin TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta topildi")
    except Exception as e:  # noqa: BLE001
        check("Bosh sahifada login default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_redirect_to_login():
    """Bosh sahifa /login ga redirect qiladi."""
    print("\n[16] Bosh sahifa → /login ga redirect")
    import tempfile
    app_src = (
        "from flask import Flask, request, redirect, make_response\n"
        "app=Flask(__name__)\n"
        "LOGIN=('<!doctype html><html><title>Tizimga kirish</title>'\n"
        "       '<form method=POST action=/login><input name=login>'\n"
        "       '<input name=parol type=password><button>Kirish</button></form>'+'x'*11000)\n"
        "@app.route('/')\n"
        "def index(): return redirect('/login')\n"
        "@app.route('/login', methods=['GET','POST'])\n"
        "def lo():\n"
        "    if request.method=='POST':\n"
        "        if request.form.get('login')=='admin' and request.form.get('parol')=='admin':\n"
        "            r=make_response(redirect('/home'))\n"
        "            r.set_cookie('auth','1'); return r\n"
        "    return LOGIN\n"
        "@app.route('/home')\n"
        "def home(): return 'Bosh sahifa'\n"
        "app.run(port=5074)\n"
    )
    f = tempfile.NamedTemporaryFile("w", suffix="_redirlogin.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ))
    try:
        import requests
        base = "http://127.0.0.1:5074"
        for _ in range(30):
            try:
                requests.get(base + "/login", timeout=1); break
            except requests.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        dc = [x for x in res.findings if x.vuln_type == "default_credential" and x.confidence >= 0.95]
        ok = any("admin" in (x.details or {}).get("topilgan login", "") for x in dc)
        check("Redirect /login: admin/admin TASDIQLANDI", ok and bool(dc),
              f"{len(dc)} ta topildi")
    except Exception as e:  # noqa: BLE001
        check("Redirect login default-cred", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_queue_scanner():
    """[17] Navbatli skaner: 2 ta lokal nishonni ketma-ket skanerlab tekshirish."""
    import tempfile, requests
    # ----- App 1: default creds (admin/admin) -----
    app1_code = r"""
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.route("/")
def idx():
    return '''<html><body><form action="/login" method="POST">
    <input name="username"><input name="password" type="password">
    <button>Kirish</button></form></body></html>'''
@app.route("/login", methods=["POST"])
def login():
    u = request.form.get("username","")
    p = request.form.get("password","")
    if u == "admin" and p == "admin":
        return "Xush kelibsiz, admin!", 200
    return "Noto'g'ri", 401
if __name__=="__main__":
    import sys; app.run(port=int(sys.argv[1]),debug=False)
"""
    # ----- App 2: no vulns (login always fails) -----
    app2_code = r"""
from flask import Flask, request
app = Flask(__name__)
@app.route("/")
def idx():
    return "<html><body><p>Oddiy sahifa</p></body></html>"
if __name__=="__main__":
    import sys; app.run(port=int(sys.argv[1]),debug=False)
"""
    p1 = free_port()
    p2 = free_port()
    f1 = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False)
    f1.write(app1_code); f1.close()
    f2 = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False)
    f2.write(app2_code); f2.close()
    proc1 = subprocess.Popen([sys.executable, f1.name, str(p1)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc2 = subprocess.Popen([sys.executable, f2.name, str(p2)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for port in (p1, p2):
            base = f"http://127.0.0.1:{port}"
            for _ in range(30):
                try:
                    requests.get(base, timeout=1); break
                except requests.RequestException:
                    time.sleep(0.3)
        targets = [f"http://127.0.0.1:{p1}", f"http://127.0.0.1:{p2}"]
        from vulnscan.queue_scanner import scan_queue
        qr = scan_queue(targets, use_sqlmap=False, target_delay=0.5,
                         progress=None)  # progress=None — silent
        # Tekshiruv: 2 ta nishon skanerlangan
        check("Queue: 2 ta nishon skanerlangan", qr.scanned == 2,
              f"scanned={qr.scanned}")
        # App1 da default_credential topilgan bo'lishi kerak
        app1_vulns = [it for it in qr.items if str(p1) in it.target and it.findings_count > 0]
        check("Queue: app1 da zaiflik topildi", bool(app1_vulns),
              f"findings={app1_vulns[0].findings_count if app1_vulns else 0}")
        # QueueResult to_json() ishlaydi
        j = json.loads(qr.to_json())
        check("Queue: JSON natija to'g'ri", j["total_targets"] == 2 and "items" in j,
              f"targets={j['total_targets']}")
    except Exception as e:  # noqa: BLE001
        check("Queue scanner", False, str(e))
    finally:
        proc1.terminate()
        proc2.terminate()
        try:
            os.unlink(f1.name)
            os.unlink(f2.name)
        except OSError:
            pass


def t_pii_exposure():
    """[18] PII Exposure: autentifikatsiyasiz shaxsiy ma'lumotlar oshkor bo'lishi."""
    print("\n[18] PII Exposure: autentifikatsiyasiz shaxsiy ma'lumotlar tekshiruvi")
    import tempfile
    app_src = r"""
from flask import Flask, jsonify
app = Flask(__name__)
USERS = [
    {"id": 1, "name": "Alisher Navoiy", "email": "alisher@example.com",
     "phone": "+998901234567", "passport": "AA1234567",
     "jshshir": "12345678901234"},
    {"id": 2, "name": "Bobur Mirzo", "email": "bobur@example.com",
     "phone": "+998937654321", "passport": "AB9876543",
     "jshshir": "98765432109876"},
    {"id": 3, "name": "Ulugbek Temur", "email": "ulugbek@example.com",
     "phone": "+998901112233", "passport": "AC5555555",
     "jshshir": "55555555555555"}
]
@app.route("/")
def index():
    return "<html><body><h1>API Server</h1></body></html>"
@app.route("/api/users")
def users():
    return jsonify(USERS)
@app.route("/api/profiles")
def profiles():
    return jsonify(USERS)
if __name__ == "__main__":
    import sys; app.run(port=int(sys.argv[1]), debug=False)
"""
    port = free_port()
    f = tempfile.NamedTemporaryFile(mode="w", suffix="_piiapp.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name, str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import requests as req
        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                req.get(base, timeout=1); break
            except req.RequestException:
                time.sleep(0.3)
        from vulnscan.pii_exposure import check_pii_exposure
        from vulnscan.dynamic_scanner import Target
        from vulnscan.report import ScanResult
        tgt = Target(base, delay=0)
        res = ScanResult("dynamic", base)
        count = check_pii_exposure(tgt, res)
        pii_findings = [f for f in res.findings if f.vuln_type == "pii_exposure"]
        check("PII Exposure: oshkor endpoint aniqlandi", count > 0,
              f"{count} ta endpoint")
        check("PII Exposure: Finding turi to'g'ri", bool(pii_findings),
              f"{len(pii_findings)} ta finding")
        # Kamida bitta finding'da email yoki passport haqida ma'lumot bo'lishi kerak
        has_detail = any(
            "email" in str(f.details).lower() or "passport" in str(f.details).lower()
            for f in pii_findings
        )
        check("PII Exposure: tafsilotlarda PII turlari bor", has_detail,
              f"details mavjud" if has_detail else "details yo'q")
    except Exception as e:  # noqa: BLE001
        check("PII Exposure", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def t_universal_sqli():
    """[19] Universal SQLi: REST API, path-based, header, JSON body."""
    print("\n[19] Universal SQLi: REST API + path + header + JSON body")
    import tempfile
    # Flask app: REST API (/api/users?id=), path (/api/users/N),
    # JSON body (POST /api/search), header (X-Forwarded-For) — hammasi SQLi zaif
    app_src = r"""
import sqlite3, json
from flask import Flask, request, jsonify, g
app = Flask(__name__)
DB = ":memory:"
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
        g.db.execute("INSERT OR IGNORE INTO users VALUES (1,'Ali','ali@test.com')")
        g.db.execute("INSERT OR IGNORE INTO users VALUES (2,'Vali','vali@test.com')")
        g.db.commit()
    return g.db
@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db: db.close()
@app.route("/")
def index():
    return "<html><body><h1>Test REST API</h1></body></html>"
# 1) Query param SQLi: /api/users?id=1
@app.route("/api/users")
def users_query():
    uid = request.args.get("id", "1")
    try:
        rows = get_db().execute(f"SELECT * FROM users WHERE id={uid}").fetchall()
        return jsonify([{"id":r[0],"name":r[1],"email":r[2]} for r in rows])
    except Exception as e:
        return f"SQL error: {e}", 500
# 2) Path-based SQLi: /api/users/1
@app.route("/api/users/<uid>")
def users_path(uid):
    try:
        rows = get_db().execute(f"SELECT * FROM users WHERE id={uid}").fetchall()
        return jsonify({"id":rows[0][0],"name":rows[0][1]} if rows else {})
    except Exception as e:
        return f"SQL error: {e}", 500
# 3) JSON body SQLi: POST /api/search
@app.route("/api/search", methods=["POST"])
def search_json():
    data = request.get_json(force=True, silent=True) or {}
    q = data.get("query", data.get("q", ""))
    try:
        rows = get_db().execute(f"SELECT * FROM users WHERE name LIKE '%{q}%'").fetchall()
        return jsonify([{"id":r[0],"name":r[1]} for r in rows])
    except Exception as e:
        return f"SQL error: {e}", 500
# 4) Header SQLi: X-Forwarded-For → SELECT query'ga qo'shiladi
@app.route("/api/data")
def data_header():
    xff = request.headers.get("X-Forwarded-For", "unknown")
    try:
        rows = get_db().execute(f"SELECT * FROM users WHERE name='{xff}'").fetchall()
        return jsonify({"status": "ok", "count": len(rows)})
    except Exception as e:
        return f"SQL error: {e}", 500
if __name__ == "__main__":
    import sys; app.run(port=int(sys.argv[1]), debug=False)
"""
    port = free_port()
    f = tempfile.NamedTemporaryFile(mode="w", suffix="_usqli.py", delete=False)
    f.write(app_src); f.close()
    proc = subprocess.Popen([sys.executable, "-I", f.name, str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import requests as req
        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                req.get(base, timeout=1); break
            except req.RequestException:
                time.sleep(0.3)
        from vulnscan.dynamic_scanner import (
            Target, discover_rest_endpoints, discover_path_sqli,
            discover_header_sqli, discover_json_body_sqli
        )
        tgt = Target(base, delay=0)

        # 1) REST API endpoint discovery
        rest_eps = discover_rest_endpoints(tgt)
        rest_found = any(e["path"] == "/api/users" and e["param"] == "id" for e in rest_eps)
        check("Universal SQLi: REST API endpoint aniqlandi", rest_found,
              f"{len(rest_eps)} ta REST endpoint")

        # 2) Path-based SQLi discovery
        path_eps = discover_path_sqli(tgt)
        path_found = any("/api/users/" in e["path"] for e in path_eps)
        check("Universal SQLi: path-based endpoint aniqlandi", path_found,
              f"{len(path_eps)} ta path endpoint")

        # 3) Header injection discovery
        header_eps = discover_header_sqli(tgt, url=base + "/api/data")
        header_found = any(e["param"] == "X-Forwarded-For" for e in header_eps)
        check("Universal SQLi: header injection aniqlandi", header_found,
              f"{len(header_eps)} ta header" if header_eps else "topilmadi")

        # 4) JSON body SQLi discovery
        json_eps = discover_json_body_sqli(tgt)
        json_found = any(e["path"] == "/api/search" for e in json_eps)
        check("Universal SQLi: JSON body SQLi aniqlandi", json_found,
              f"{len(json_eps)} ta JSON endpoint")

        # 5) To'liq skan — barcha turdagi SQLi topilishi kerak
        from vulnscan.dynamic_scanner import scan_target
        res = scan_target(base, None, use_sqlmap=False)
        sqli_findings = [x for x in res.findings if x.vuln_type == "sqli"]
        # Kamida 2 ta turli SQLi topilishi kerak (query + path/json/header)
        check("Universal SQLi: to'liq skanda 2+ SQLi topildi", len(sqli_findings) >= 2,
              f"{len(sqli_findings)} ta SQLi finding")

    except Exception as e:  # noqa: BLE001
        check("Universal SQLi", False, str(e))
    finally:
        proc.terminate()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def main():
    print("=" * 60)
    print("  VulnScan-ML — o'z-o'zini tekshirish")
    print("=" * 60)
    t_models()
    t_static()
    t_dynamic()
    t_notify()
    t_watch()
    t_benchmark()
    t_nosqli()
    t_auth_sqli()
    t_idor()
    t_csrf_creds()
    t_spa_json_creds()
    t_universal_spa()
    t_ajax_form_creds()
    t_query_param_formdata()
    t_root_login_redirect()
    t_redirect_to_login()
    t_queue_scanner()
    t_pii_exposure()
    t_universal_sqli()
    print("\n" + "=" * 60)
    total, passed = len(results), sum(results)
    print(f"  NATIJA: {passed}/{total} tekshiruv o'tdi")
    print("=" * 60)
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()

"""VulnScan-ML — Flask web-interfeys.

Ishga tushirish:  python webapp/app.py    (http://127.0.0.1:5000)

Imkoniyatlar:
  • Statik skan (Model 1): kod matnini yopishtirish yoki ZIP/papka yuklash
  • Dinamik skan (Model 2): nishon URL va endpointlarni kiritish (ruxsat tasdiqlangan holda)
  • Natijalarni jadval va JSON/HTML ko'rinishida ko'rish, yuklab olish
  • Modellar metrikasi (o'qitish natijalari) sahifasi
"""
import io
import json
import os
import queue
import secrets
import sys
import tempfile
import threading
import zipfile
from functools import wraps

from flask import (Flask, Response, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from vulnscan.models import DynamicModel, StaticModel  # noqa: E402
from vulnscan.notifier import Notifier  # noqa: E402
from vulnscan.report import render_html  # noqa: E402
from vulnscan.static_scanner import scan_path  # noqa: E402

# --------------------------------------------------------------------------- Auth
AUTH_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "auth.json")
DEFAULT_USER, DEFAULT_PASS = "admin", "admin"


def _load_auth():
    """Autentifikatsiya ma'lumotini yuklaydi; birinchi marta default admin/admin yaratadi."""
    if os.path.exists(AUTH_FILE):
        try:
            with open(AUTH_FILE, encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            pass
    data = {"username": DEFAULT_USER,
            "password_hash": generate_password_hash(DEFAULT_PASS),
            "secret_key": secrets.token_hex(32)}
    try:
        with open(AUTH_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except OSError:
        pass
    return data


def _save_auth(data):
    with open(AUTH_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f)


_AUTH = _load_auth()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.secret_key = _AUTH.get("secret_key", secrets.token_hex(32))
_CACHE = {}   # oxirgi skan natijalari (yuklab olish uchun)


@app.before_request
def _require_login():
    """Login qilmagan foydalanuvchini /login ga yo'naltiradi (login va static'dan tashqari)."""
    if request.endpoint in ("login", "static") or request.path == "/login":
        return None
    if not session.get("user"):
        return redirect(url_for("login", next=request.path))
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if u == _AUTH.get("username") and check_password_hash(_AUTH.get("password_hash", ""), p):
            session["user"] = u
            return redirect(request.args.get("next") or url_for("index"))
        error = "Login yoki parol noto'g'ri."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/admin/change-password", methods=["POST"])
def admin_change_password():
    cur = request.form.get("current", "")
    new = request.form.get("new", "")
    new2 = request.form.get("new2", "")
    if not check_password_hash(_AUTH.get("password_hash", ""), cur):
        return render_template("admin.html", st=_admin_status(), error="Joriy parol noto'g'ri.")
    if len(new) < 4 or new != new2:
        return render_template("admin.html", st=_admin_status(), error="Yangi parol mos emas yoki juda qisqa (min 4).")
    _AUTH["password_hash"] = generate_password_hash(new)
    _save_auth(_AUTH)
    return redirect(url_for("admin", saved="pw"))


def _build_notifier():
    """Forma maydonlari + config fayl / muhit o'zgaruvchisidan Notifier quradi (request kontekstida)."""
    from vulnscan.config import load_config, notify_settings
    cfg, _ = load_config()
    return Notifier(
        webhook_url=request.form.get("notify_webhook", "").strip() or None,
        slack_url=request.form.get("notify_slack", "").strip() or None,
        telegram_token=request.form.get("telegram_token", "").strip() or None,
        telegram_chat_id=request.form.get("telegram_chat", "").strip() or None,
        min_severity=request.form.get("notify_min", "").strip() or None,
        config=notify_settings(cfg),
    )


def _notify_from_form(result: dict):
    """Forma maydonlaridan ogohlantirish yuboradi. Natija: [(kanal, ok, info)] yoki []."""
    n = _build_notifier()
    if not n.configured:
        return []
    return n.send(result)

HISTORY_FILE = os.path.join(ROOT, "reports", "scan_history.jsonl")


def _save_history(result: dict):
    """Har bir skan natijasining qisqa yozuvini tarixga qo'shadi (dashboard uchun)."""
    try:
        os.makedirs(os.path.dirname(HISTORY_FILE), exist_ok=True)
        rec = {
            "ts": result.get("finished") or result.get("started"),
            "scan_type": result.get("scan_type"),
            "target": result.get("target"),
            "summary": result.get("summary", {}),
            "total": len(result.get("findings", [])),
            "findings": [
                {"vuln_type": f["vuln_type"], "title": f["title"], "severity": f["severity"],
                 "cwe": f["cwe"], "location": f["location"], "confidence": f["confidence"],
                 "model": f.get("model", "")}
                for f in result.get("findings", [])
            ],
        }
        with open(HISTORY_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _load_history():
    recs = []
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        recs.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    return recs


# Modellarni bir marta yuklab, keshlash
_models = {}


def static_model():
    if "static" not in _models:
        _models["static"] = StaticModel.load()
    return _models["static"]


def dynamic_model():
    if "dynamic" not in _models:
        _models["dynamic"] = DynamicModel.load()
    return _models["dynamic"]


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan/static", methods=["POST"])
def scan_static():
    threshold = float(request.form.get("threshold", 0.6))
    code = request.form.get("code", "").strip()
    upload = request.files.get("archive")

    tmp = tempfile.mkdtemp(prefix="vsml_")
    if upload and upload.filename:
        if upload.filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(upload.stream) as z:
                    for member in z.namelist():
                        # Zip-slip himoyasi
                        dest = os.path.realpath(os.path.join(tmp, member))
                        if not dest.startswith(os.path.realpath(tmp) + os.sep) and dest != os.path.realpath(tmp):
                            continue
                        if member.endswith("/"):
                            continue
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        with z.open(member) as src, open(dest, "wb") as out:
                            out.write(src.read())
            except zipfile.BadZipFile:
                return render_template("result.html", error="ZIP fayl buzuq yoki noto'g'ri.")
        else:
            with open(os.path.join(tmp, os.path.basename(upload.filename)), "wb") as f:
                f.write(upload.read())
    elif code:
        with open(os.path.join(tmp, "snippet.py"), "w", encoding="utf-8") as f:
            f.write(code)
    else:
        return render_template("result.html", error="Kod matni yoki arxiv yuklang.")

    res = scan_path(tmp, threshold=threshold, model=static_model())
    d = res.to_dict()
    _CACHE["last"] = d
    _save_history(d)
    return render_template("result.html", result=d, notify=_notify_from_form(d))


@app.route("/scan/dynamic", methods=["POST"])
def scan_dynamic():
    from vulnscan.dynamic_scanner import scan_target
    if not request.form.get("authorize"):
        return render_template("result.html",
                               error="Dinamik skan uchun nishon tizimni tekshirishga ruxsatingiz "
                                     "borligini tasdiqlang (ruxsat katagini belgilang).")
    url = request.form.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        return render_template("result.html", error="To'g'ri URL kiriting (http:// yoki https://).")
    threshold = float(request.form.get("threshold", 0.6))
    delay = float(request.form.get("delay", 0.0))
    raw = request.form.get("endpoints", "").strip()
    try:
        endpoints = json.loads(raw) if raw else None  # bo'sh -> skaner o'zi topadi
    except json.JSONDecodeError as e:
        return render_template("result.html", error=f"Endpointlar JSON xato: {e}")
    try:
        res = scan_target(url, endpoints, threshold=threshold, delay=delay, model=dynamic_model())
    except Exception as e:  # noqa: BLE001
        return render_template("result.html", error=f"Skan xatosi: {e}")
    d = res.to_dict()
    _CACHE["last"] = d
    _save_history(d)
    return render_template("result.html", result=d, notify=_notify_from_form(d))


@app.route("/download/<fmt>")
def download(fmt):
    d = _CACHE.get("last")
    if not d:
        return redirect(url_for("index"))
    if fmt == "json":
        return Response(json.dumps(d, indent=2, ensure_ascii=False), mimetype="application/json",
                        headers={"Content-Disposition": "attachment; filename=vulnscan_report.json"})
    if fmt == "html":
        return Response(render_html(d), mimetype="text/html",
                        headers={"Content-Disposition": "attachment; filename=vulnscan_report.html"})
    if fmt == "pdf":
        from vulnscan.report_pdf import render_pdf
        return Response(render_pdf(d), mimetype="application/pdf",
                        headers={"Content-Disposition": "attachment; filename=vulnscan_report.pdf"})
    return redirect(url_for("index"))


@app.route("/metrics")
def metrics():
    path = os.path.join(ROOT, "reports", "metrics.json")
    data = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None
    bpath = os.path.join(ROOT, "reports", "benchmark_tools.json")
    bench = json.load(open(bpath, encoding="utf-8")) if os.path.exists(bpath) else None
    return render_template("metrics.html", m=data, bench=bench)


def _stream_scan(run, notifier=None):
    """run(progress, on_finding) -> ScanResult. Jarayonni NDJSON qatorlari bilan oqimda yuboradi."""
    q = queue.Queue()

    def progress(msg):
        q.put({"type": "progress", "msg": str(msg)})

    def on_finding(f):
        q.put({"type": "finding", "finding": {
            "vuln_type": f.vuln_type, "title": f.title, "severity": f.severity, "cwe": f.cwe,
            "location": f.location, "evidence": f.evidence, "confidence": f.confidence,
            "model": f.model, "recommendation": f.recommendation, "details": f.details}})

    def worker():
        try:
            res = run(progress, on_finding)
            d = res.to_dict()
            _save_history(d)
            _CACHE["last"] = d
            q.put({"type": "done", "result": d})
            if notifier is not None and notifier.configured:
                try:
                    out = notifier.send(d)
                    q.put({"type": "notify", "channels": [[c, bool(ok), info] for c, ok, info in out]})
                except Exception as e:  # noqa: BLE001
                    q.put({"type": "notify", "channels": [["xato", False, str(e)]]})
        except Exception as e:  # noqa: BLE001
            q.put({"type": "error", "msg": str(e)})
        finally:
            q.put(None)

    threading.Thread(target=worker, daemon=True).start()

    def generate():
        while True:
            item = q.get()
            if item is None:
                break
            yield json.dumps(item, ensure_ascii=False) + "\n"

    return Response(generate(), mimetype="application/x-ndjson")


@app.route("/scan/static/stream", methods=["POST"])
def scan_static_stream():
    code = request.form.get("code", "").strip()
    threshold = float(request.form.get("threshold", 0.6))
    tmp = tempfile.mkdtemp(prefix="vsml_s_")
    if code:
        with open(os.path.join(tmp, "snippet.py"), "w", encoding="utf-8") as f:
            f.write(code)
    else:
        return jsonify({"error": "Kod matni bo'sh"}), 400
    return _stream_scan(lambda progress, on_finding:
                        scan_path(tmp, threshold=threshold, model=static_model(),
                                  progress=progress, on_finding=on_finding),
                        notifier=_build_notifier())


@app.route("/scan/dynamic/stream", methods=["POST"])
def scan_dynamic_stream():
    from vulnscan.dynamic_scanner import scan_target
    if not request.form.get("authorize"):
        return jsonify({"error": "Ruxsat tasdiqlanmagan"}), 400
    url = request.form.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        return jsonify({"error": "Noto'g'ri URL"}), 400
    threshold = float(request.form.get("threshold", 0.6))
    raw = request.form.get("endpoints", "").strip()
    try:
        endpoints = json.loads(raw) if raw else None  # bo'sh -> skaner o'zi topadi
    except json.JSONDecodeError as e:
        return jsonify({"error": f"Endpointlar JSON xato: {e}"}), 400
    use_sqlmap = request.form.get("use_sqlmap") == "1"
    brute = request.form.get("brute") == "1"
    cookie = request.form.get("cookie", "").strip() or None
    auto_auth = request.form.get("auto_auth", "1") != "0"
    login = None
    if request.form.get("login_url", "").strip():
        login = {"url": request.form["login_url"].strip(),
                 "user": request.form.get("login_user", "").strip(),
                 "pass": request.form.get("login_pass", "").strip(),
                 "user_field": request.form.get("login_user_field", "").strip() or "username",
                 "pass_field": request.form.get("login_pass_field", "").strip() or "password"}
    return _stream_scan(lambda progress, on_finding:
                        scan_target(url, endpoints, threshold=threshold, model=dynamic_model(),
                                    progress=progress, on_finding=on_finding, use_sqlmap=use_sqlmap,
                                    brute=brute, cookie=cookie, login=login, auto_auth=auto_auth),
                        notifier=_build_notifier())


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


def _wordlist_counts():
    wl = os.path.join(ROOT, "wordlists")
    out = {}
    for fn in ("default_creds.txt", "usernames.txt", "passwords.txt"):
        p = os.path.join(wl, fn)
        try:
            with open(p, encoding="utf-8") as f:
                out[fn] = sum(1 for ln in f if ln.strip() and not ln.startswith("#"))
        except OSError:
            out[fn] = 0
    return out


def _admin_status():
    from vulnscan.config import load_config, notify_settings
    cfg, cfg_path = load_config()
    n = notify_settings(cfg)
    try:
        sm = static_model().classes_
    except Exception:  # noqa: BLE001
        sm = []
    try:
        dm = dynamic_model().classes_
    except Exception:  # noqa: BLE001
        dm = []
    return {
        "static_classes": list(sm), "dynamic_classes": list(dm),
        "static_ok": bool(sm), "dynamic_ok": bool(dm),
        "wordlists": _wordlist_counts(),
        "history_count": len(_load_history()),
        "config_path": cfg_path or os.path.join(ROOT, "vulnscan.config.json"),
        "notify": {
            "webhook": n.get("webhook", ""), "slack": n.get("slack", ""),
            "telegram_token": n.get("telegram_token", ""), "telegram_chat_id": n.get("telegram_chat_id", ""),
            "min_severity": n.get("min_severity", "High"),
        },
    }


@app.route("/admin")
def admin():
    return render_template("admin.html", st=_admin_status(), saved=request.args.get("saved"))


@app.route("/admin/notify", methods=["POST"])
def admin_notify():
    from vulnscan.config import load_config
    cfg, cfg_path = load_config()
    cfg = cfg or {}
    notify = cfg.get("notify", {}) or {}
    for key, field in [("webhook", "notify_webhook"), ("slack", "notify_slack"),
                       ("telegram_token", "telegram_token"), ("telegram_chat_id", "telegram_chat"),
                       ("min_severity", "notify_min")]:
        notify[key] = request.form.get(field, "").strip()
    cfg["notify"] = notify
    path = cfg_path or os.path.join(ROOT, "vulnscan.config.json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except OSError as e:
        return render_template("admin.html", st=_admin_status(), error=str(e))
    return redirect(url_for("admin", saved=1))


@app.route("/admin/test-notify", methods=["POST"])
def admin_test_notify():
    from vulnscan.notifier import Notifier
    n = Notifier.from_config()
    if not n.configured:
        return jsonify({"ok": False, "msg": "Ogohlantirish sozlanmagan"})
    dummy = {"scan_type": "admin-test", "target": "VulnScan-ML admin", "summary": {"sqli": 1},
             "findings": [{"vuln_type": "sqli", "title": "SINOV ogohlantirishi", "cwe": "CWE-89",
                           "severity": "Critical", "location": "admin/test", "confidence": 0.99,
                           "details": {}}]}
    out = n.send(dummy)
    return jsonify({"ok": all(ok for _, ok, _ in out) if out else False,
                    "channels": [[c, bool(ok), info] for c, ok, info in out]})


@app.route("/api/history")
def api_history():
    return jsonify(_load_history())


@app.route("/api/history/clear", methods=["POST"])
def api_history_clear():
    try:
        if os.path.exists(HISTORY_FILE):
            os.remove(HISTORY_FILE)
    except OSError:
        pass
    return jsonify({"ok": True})


@app.route("/queue")
def queue_page():
    return render_template("queue.html")


@app.route("/scan/queue/stream", methods=["POST"])
def scan_queue_stream():
    """Navbatli skanni NDJSON oqimi bilan ishga tushiradi."""
    from vulnscan.dynamic_scanner import scan_target

    body = request.get_json(force=True, silent=True) or {}
    targets = body.get("targets", [])
    if not targets:
        return jsonify({"error": "Nishonlar ro'yxati bo'sh"}), 400

    threshold = float(body.get("threshold", 0.6))
    target_delay = float(body.get("target_delay", 2))
    use_sqlmap = body.get("use_sqlmap") == "1"
    brute = body.get("brute") == "1"

    # Notifier
    notifier = Notifier(
        webhook_url=body.get("notify_webhook") or None,
        slack_url=body.get("notify_slack") or None,
        telegram_token=body.get("telegram_token") or None,
        telegram_chat_id=body.get("telegram_chat") or None,
        min_severity=body.get("notify_min") or "High",
    )

    q = queue.Queue()

    def worker():
        import time
        from vulnscan.queue_scanner import QueueResult
        result = QueueResult(total_targets=len(targets))
        model = None
        try:
            model = dynamic_model()
        except Exception:
            pass

        for idx, target_url in enumerate(targets):
            q.put({"type": "target_start", "index": idx, "target": target_url})

            try:
                def progress(msg, _idx=idx):
                    q.put({"type": "progress", "msg": str(msg), "target_index": _idx})

                def on_finding(f, _idx=idx):
                    q.put({"type": "finding", "target_index": _idx, "finding": {
                        "vuln_type": f.vuln_type, "title": f.title, "severity": f.severity,
                        "cwe": f.cwe, "location": f.location, "confidence": f.confidence}})

                scan_res = scan_target(
                    target_url, endpoints=None, threshold=threshold,
                    model=model, use_sqlmap=use_sqlmap, brute=brute,
                    auto_auth=True, progress=progress, on_finding=on_finding,
                )

                d = scan_res.to_dict()
                _save_history(d)
                result.scanned += 1
                result.total_findings += len(scan_res.findings)
                result.per_target.append(d)

                q.put({"type": "target_done", "index": idx, "target": target_url,
                       "findings_count": len(scan_res.findings), "error": None})

                # Zaiflik topilganda darhol xabar
                if scan_res.findings and notifier.configured:
                    try:
                        sent = notifier.send(d)
                        q.put({"type": "notify",
                               "channels": [[c, bool(ok), info] for c, ok, info in sent]})
                    except Exception as e:
                        q.put({"type": "notify", "channels": [["xato", False, str(e)]]})

            except Exception as e:  # noqa: BLE001
                result.failed += 1
                q.put({"type": "target_done", "index": idx, "target": target_url,
                       "findings_count": 0, "error": str(e)})

            if idx < len(targets) - 1 and target_delay > 0:
                import time
                time.sleep(target_delay)

        result.finish()
        _CACHE["queue_result"] = result.to_dict()
        q.put({"type": "done", "result": result.to_dict()})
        q.put(None)

    threading.Thread(target=worker, daemon=True).start()

    def generate():
        while True:
            item = q.get()
            if item is None:
                break
            yield json.dumps(item, ensure_ascii=False) + "\n"

    return Response(generate(), mimetype="application/x-ndjson")


@app.route("/queue/download/html")
def queue_download_html():
    d = _CACHE.get("queue_result")
    if not d:
        return redirect(url_for("queue_page"))
    # Simple HTML
    from vulnscan.queue_scanner import QueueResult
    parts = [
        "<!DOCTYPE html><html><head><meta charset='utf-8'>",
        "<title>VulnScan-ML — Navbatli skan natijasi</title>",
        "<style>body{font-family:sans-serif;margin:2em;background:#f5f5f5}",
        ".card{background:#fff;border-radius:8px;padding:1.5em;margin:1em 0;box-shadow:0 1px 3px rgba(0,0,0,.1)}",
        ".ok{border-left:4px solid #2f7d32}.bad{border-left:4px solid #b3261e}",
        ".err{border-left:4px solid #999}h1{color:#333}</style></head>",
        f"<body><h1>Navbatli skan natijasi</h1>",
        f"<div class='card'><p>Jami: <b>{d.get('total_targets',0)}</b> | ",
        f"Skanerlangan: <b>{d.get('scanned',0)}</b> | Xato: <b>{d.get('failed',0)}</b> | ",
        f"Zaifliklar: <b>{d.get('total_findings',0)}</b></p></div>",
    ]
    for item in d.get("items", []):
        cls = "err" if item.get("status") == "error" else ("bad" if item.get("findings_count", 0) > 0 else "ok")
        parts.append(f"<div class='card {cls}'><h3>{item.get('target','')}</h3>")
        if item.get("status") == "error":
            parts.append(f"<p>Xato: {item.get('error','')}</p>")
        elif item.get("findings_count", 0) == 0:
            parts.append("<p>Zaiflik topilmadi</p>")
        else:
            parts.append(f"<p>{item['findings_count']} ta zaiflik:</p><ul>")
            for v in item.get("vulns_found", []):
                parts.append(f"<li>[{v.get('severity','')}] {v.get('title','')} — {v.get('location','')}</li>")
            parts.append("</ul>")
        parts.append("</div>")
    parts.append("</body></html>")
    return Response("\n".join(parts), mimetype="text/html",
                    headers={"Content-Disposition": "attachment; filename=queue_report.html"})


@app.route("/api/scan/static", methods=["POST"])
def api_static():
    """Dasturiy interfeys (API): {"code": "...", "threshold": 0.6}."""
    body = request.get_json(force=True, silent=True) or {}
    code = body.get("code", "")
    tmp = tempfile.mkdtemp(prefix="vsml_api_")
    with open(os.path.join(tmp, "snippet.py"), "w", encoding="utf-8") as f:
        f.write(code)
    res = scan_path(tmp, threshold=float(body.get("threshold", 0.6)), model=static_model())
    return jsonify(res.to_dict())


if __name__ == "__main__":
    app.run(port=5000, debug=False, threaded=True)

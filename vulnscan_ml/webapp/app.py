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
import sys
import tempfile
import threading
import zipfile

from flask import (Flask, Response, jsonify, redirect, render_template,
                   request, send_file, url_for)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from vulnscan.models import DynamicModel, StaticModel  # noqa: E402
from vulnscan.notifier import Notifier  # noqa: E402
from vulnscan.report import render_html  # noqa: E402
from vulnscan.static_scanner import scan_path  # noqa: E402

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
_CACHE = {}   # oxirgi skan natijalari (yuklab olish uchun)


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
        endpoints = json.loads(raw) if raw else [
            {"type": "sqli", "path": "/search", "param": "q"},
            {"type": "auth", "path": "/login", "user": "username", "pass": "password"},
            {"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3, 4]},
        ]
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
        endpoints = json.loads(raw) if raw else [
            {"type": "sqli", "path": "/search", "param": "q"},
            {"type": "auth", "path": "/login", "user": "username", "pass": "password"},
            {"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3, 4]},
        ]
    except json.JSONDecodeError as e:
        return jsonify({"error": f"Endpointlar JSON xato: {e}"}), 400
    use_sqlmap = request.form.get("use_sqlmap") == "1"
    brute = request.form.get("brute") == "1"
    return _stream_scan(lambda progress, on_finding:
                        scan_target(url, endpoints, threshold=threshold, model=dynamic_model(),
                                    progress=progress, on_finding=on_finding, use_sqlmap=use_sqlmap, brute=brute),
                        notifier=_build_notifier())


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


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

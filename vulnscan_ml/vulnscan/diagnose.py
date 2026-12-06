"""Login diagnostikasi — skaner nishonда AYNAN nimani ko'rayotganini ko'rsatadi.

Maqsad: default-credential aniqlanmaganда sababini aniq tushunish. Nishon sahifasi,
forma/maydonlar, JS'dan topilgan endpointlar, cookie'lar va login urinishlarining
javoblari chop etiladi. Faqat o'zingizga tegishli yoki ruxsat berilgan tizimlarda ishlating.
"""
from urllib.parse import urljoin, urlparse

import re

from .dynamic_scanner import (Target, _input_attrs, _pick_password_form, fetch_login_form,
                              harvest_login_hints, discover_api_login, INPUT_RE, JS_SRC_RE,
                              INLINE_JS_RE, FORM_RE)

LOGIN_JS_HINT = re.compile(r"(fetch|axios|\$\.ajax|\$\.post|XMLHttpRequest|addEventListener\(['\"]submit|"
                           r"preventDefault|\.submit|password|login|signin|swal|FormData|\.php|action)", re.I)


def _snip(s, n=240):
    s = (s or "").replace("\n", " ").replace("\r", " ")
    return (s[:n] + " …") if len(s) > n else s


def diagnose(base_url, user=None, pw=None):
    tgt = Target(base_url)
    print("=" * 70)
    print(f"  LOGIN DIAGNOSTIKASI — {base_url}")
    print("=" * 70)

    # 1) Bosh sahifa / login sahifasi
    try:
        r, _ = tgt.get(base_url + "/")
    except Exception as e:  # noqa: BLE001
        print(f"[XATO] bosh sahifani olib bo'lmadi: {e}")
        return
    print(f"\n[1] Bosh sahifa: status={r.status_code}  content-type={r.headers.get('content-type','')}")
    print(f"    HTML uzunligi: {len(r.text)}  (SPA bo'lsa odatda kichik va JS yuklaydi)")
    sc = {k: v for k, v in r.headers.items() if k.lower() == "set-cookie"}
    for c in tgt.s.cookies:
        print(f"    cookie: {c.name} = {_snip(c.value, 40)}")
    if tgt._meta_csrf:
        print(f"    <meta csrf> -> {tgt._meta_csrf}")

    # 2) HTML forma tahlili
    attrs, inner = _pick_password_form(r.text)
    has_pw = any(_input_attrs(t).get("type", "").lower() == "password" for t in INPUT_RE.findall(inner))
    print(f"\n[2] HTML parol formasi: {'BOR' if has_pw else 'YO`Q (ehtimol SPA/JS login)'}")
    if has_pw:
        action, hidden, uf, pf = fetch_login_form(tgt, base_url + "/")
        print(f"    action = {action}")
        print(f"    user maydoni = {uf}   pass maydoni = {pf}")
        print(f"    yashirin (hidden) maydonlar = {hidden or '{}'}")
        print("    barcha inputlar:")
        for t in INPUT_RE.findall(inner):
            a = _input_attrs(t)
            print(f"      - name={a.get('name')!r:24} type={a.get('type','text')!r}")

    # 3) JS bundle'lar
    srcs = JS_SRC_RE.findall(r.text)
    print(f"\n[3] <script src> bundle'lar: {len(srcs)} ta")
    for s in srcs[:10]:
        print(f"    - {s}")

    # 3b) Inline JS — login AYNAN qanday yuborilishini ko'rsatadi (eng muhim qism)
    print("\n[3b] Inline <script> login mantig'i (fetch/axios/ajax/submit):")
    forms = FORM_RE.findall(r.text)
    for fa, _fi in forms[:3]:
        print(f"    <form {fa.strip()[:160]}>")
    shown = 0
    for js in INLINE_JS_RE.findall(r.text):
        if LOGIN_JS_HINT.search(js) and ("fetch" in js.lower() or "ajax" in js.lower()
                                         or "axios" in js.lower() or "xmlhttprequest" in js.lower()
                                         or "submit" in js.lower() or ".php" in js.lower()):
            block = js.strip()
            print("    " + "-" * 60)
            print("    " + _snip(block, 900))
            shown += 1
            if shown >= 3:
                break
    if not shown:
        print("    (login'ga oid inline JS topilmadi — tashqi bundle'da bo'lishi mumkin)")

    # 4) JS'dan topilgan hint'lar
    eps, ufs, pfs, extras, pref_enc = harvest_login_hints(tgt)

    # 4b) Login so'rovi AYNAN qanday yuborilishini ko'rsatish — endpoint/loginForm atrofidagi
    #     JS kodни (fetch tanasi, headerlar, action maydoni) chop etamiz
    print("\n[4b] Login so'rovi kodi (endpoint/forma atrofidagi JS — tana/headerlarni ko'rsatadi):")
    big = r.text + "\n".join(INLINE_JS_RE.findall(r.text))
    anchors = list(dict.fromkeys([e.rsplit("/", 1)[-1] for e in (eps or [])]
                                 + ["loginForm", "FormData", "auth.php", "fetch(", "XMLHttpRequest"]))
    shown_ctx = 0
    seen_spans = []
    for anc in anchors:
        start = 0
        while shown_ctx < 4:
            idx = big.find(anc, start)
            if idx == -1:
                break
            a, b = max(0, idx - 300), min(len(big), idx + 420)
            if not any(abs(a - s) < 200 for s in seen_spans):
                seen_spans.append(a)
                print(f"    «…{anc}…»: {_snip(big[a:b], 680)}")
                shown_ctx += 1
            start = idx + len(anc)
        if shown_ctx >= 4:
            break
    if not shown_ctx:
        print("    (kontekst topilmadi)")
    print(f"\n[4] JS/HTML'dan topilgan login endpointlar: {eps or '(yo`q)'}")
    print(f"    maydon nomlari — user={ufs or '(yo`q)'}  pass={pfs or '(yo`q)'}")
    print(f"    tanadagi doimiy maydonlar (JS'dan) = {extras or '{}'}")

    # 5) Nomzod endpointlarni zondlash (dummy cred bilan)
    print("\n[5] Endpoint zondlash (noto'g'ri cred bilan — faqat mavjudligini tekshirish):")
    from .access_verify import _login_attempt
    cand = list(dict.fromkeys((eps or []) + ["/login", "/api/login", "/api/auth/login",
                                             "/api/v1/login", "/api/signin", "/auth/login"]))
    uks = list(dict.fromkeys((ufs or []) + ["login", "username", "email"]))
    pks = list(dict.fromkeys((pfs or []) + ["password", "pass", "parol"]))
    for p in cand[:12]:
        url = urljoin(tgt.base_url + "/", p.lstrip("/"))
        for enc in ("json", "form"):
            try:
                rr, _ = _login_attempt(tgt, url, "zz_probe_zz", "zz_probe_zz", uks, pks, enc, extras)
                ct = rr.headers.get("content-type", "")
                print(f"    {p:28} [{enc:4}] -> {rr.status_code}  {ct[:30]:30}  {_snip(rr.text,80)}")
            except Exception as e:  # noqa: BLE001
                print(f"    {p:28} [{enc:4}] -> XATO: {e}")

    # 6) Auto-aniqlash natijasi
    plan = discover_api_login(tgt, extra_paths=eps, user_keys=ufs, pass_keys=pfs, extras=extras,
                              preferred_enc=pref_enc)
    print(f"\n[6] Avtomatik tanlangan API login: {plan or '(topilmadi)'}")

    # 7) To'g'ri cred bilan muvaffaqiyat imzosini ko'rish (ixtiyoriy)
    if user is not None and pw is not None:
        print(f"\n[7] TO'G'RI cred bilan bitta urinish (u={user}) — muvaffaqiyat imzosini ko'rish:")
        targets = []
        if plan:
            targets.append((plan["path"], plan["enc"], plan["user_keys"], plan["pass_keys"],
                            plan.get("extras", {})))
        if has_pw:
            targets.append(("(HTML forma)", "form-html", uks, pks, {}))
        # dummy vs real javobni solishtirish
        for path, enc, u_keys, p_keys, ex in targets:
            if enc == "form-html":
                from .dynamic_scanner import attempt_login
                st = {}
                bad, _, _, _ = attempt_login(tgt, base_url + "/", "zz_x", "zz_y", st)
                good, _, _, _ = attempt_login(tgt, base_url + "/", user, pw, st)
            else:
                url = urljoin(tgt.base_url + "/", path.lstrip("/"))
                bad, _ = _login_attempt(tgt, url, "zz_x", "zz_y", u_keys, p_keys, enc, ex)
                good, _ = _login_attempt(tgt, url, user, pw, u_keys, p_keys, enc, ex)
            print(f"    --- {path} [{enc}] ---")
            print(f"      NOTO'G'RI: status={bad.status_code}  len={len(bad.text)}  {_snip(bad.text,120)}")
            print(f"      TO'G'RI  : status={good.status_code}  len={len(good.text)}  {_snip(good.text,120)}")
            gc = [c.name for c in good.cookies]
            print(f"      to'g'ri cred cookie(lar)i: {gc or '(yo`q)'}")
            if good.status_code in (301, 302, 303):
                print(f"      redirect -> {good.headers.get('Location','')}")
    else:
        print("\n[7] (To'g'ri cred bilan imzoni ko'rish uchun: --user admin --pass admin123)")
    print("\n" + "=" * 70)
    print("Bu chiqishni (maxfiy qismlarini yashirib) menga tashlang — aniq moslashtiraman.")
    print("=" * 70)

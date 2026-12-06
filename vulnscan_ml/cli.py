"""VulnScan-ML buyruq qatori interfeysi (CLI).

  python cli.py static ./demo_app --out reports/static.html
  python cli.py dynamic http://127.0.0.1:5001 --endpoints endpoints.json --authorize
"""
import argparse
import json
import os
import sys

from vulnscan.report import render_html


def _print(res):
    print(f"\n[=] {res.scan_type.upper()} skan — nishon: {res.target}")
    print(f"    statistika: {res.stats}")
    if not res.findings:
        print("    [+] zaiflik topilmadi.")
    for i, f in enumerate(res.findings, 1):
        print(f"    {i}. [{f.severity}] {f.title} ({f.cwe}) — {f.location}  ishonch={f.confidence*100:.0f}%")
        d = f.details or {}
        for key in ("PoC (curl)", "Tekshirish (sqlmap)"):
            if d.get(key):
                print(f"         {key}: {d[key]}")


def _save(res, out):
    if not out:
        return
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    if out.endswith(".html"):
        open(out, "w", encoding="utf-8").write(render_html(res.to_dict()))
    elif out.endswith(".pdf"):
        from vulnscan.report_pdf import render_pdf
        open(out, "wb").write(render_pdf(res.to_dict()))
    else:
        open(out, "w", encoding="utf-8").write(res.to_json())
    print(f"    hisobot saqlandi: {out}")


def _save_queue_html(qr, path):
    """Navbat natijasini HTML hisobot sifatida saqlaydi."""
    from vulnscan.report import render_html
    parts = [
        "<!DOCTYPE html><html><head><meta charset='utf-8'>",
        "<title>VulnScan-ML — Navbatli skan natijasi</title>",
        "<style>body{font-family:sans-serif;margin:2em;background:#f5f5f5}",
        ".card{background:#fff;border-radius:8px;padding:1.5em;margin:1em 0;box-shadow:0 1px 3px rgba(0,0,0,.1)}",
        ".ok{border-left:4px solid #2f7d32}.bad{border-left:4px solid #b3261e}",
        ".err{border-left:4px solid #999}h1{color:#333}h2{color:#555}",
        ".stat{font-size:1.2em;margin:.5em 0}.vuln{color:#b3261e;font-weight:bold}</style></head>",
        "<body><h1>📋 VulnScan-ML — Navbatli skan</h1>",
        f"<div class='card'><p class='stat'>Jami nishonlar: <b>{qr.total_targets}</b></p>",
        f"<p class='stat'>Skanerlangan: <b>{qr.scanned}</b> | Xato: <b>{qr.failed}</b></p>",
        f"<p class='stat'>Topilgan zaifliklar: <b class='vuln'>{qr.total_findings}</b></p>",
        f"<p>Boshlangan: {qr.started} — Yakunlangan: {qr.finished}</p></div>",
    ]
    for it in qr.items:
        cls = "err" if it.status == "error" else ("bad" if it.findings_count > 0 else "ok")
        parts.append(f"<div class='card {cls}'><h2>{it.target}</h2>")
        if it.status == "error":
            parts.append(f"<p>❌ Xato: {it.error}</p>")
        elif it.findings_count == 0:
            parts.append("<p>✅ Zaiflik topilmadi</p>")
        else:
            parts.append(f"<p>⚠️ <b>{it.findings_count}</b> ta zaiflik topildi:</p><ul>")
            for v in it.vulns_found:
                parts.append(f"<li>[{v['severity']}] {v['title']} — <code>{v['location']}</code></li>")
            parts.append("</ul>")
        parts.append("</div>")
    parts.append("</body></html>")
    open(path, "w", encoding="utf-8").write("\n".join(parts))


def _notify(res, args):
    from vulnscan.config import load_config, notify_settings
    from vulnscan.notifier import Notifier
    # Avtomatik: aniq bayroqlar bo'lmasa, config fayl/muhit o'zgaruvchisidan o'qiladi.
    cfg, cfg_path = load_config(getattr(args, "config", None))
    n = Notifier(webhook_url=args.notify_webhook, slack_url=args.notify_slack,
                 telegram_token=args.telegram_token, telegram_chat_id=args.telegram_chat,
                 min_severity=args.notify_min, config=notify_settings(cfg))
    if not n.configured:
        return
    src = f" (config: {cfg_path})" if cfg_path and not args.notify_webhook else ""
    print(f"    ogohlantirish yuborilmoqda (≥ {n.min_severity}){src} ...")
    for channel, ok, info in n.send(res.to_dict()):
        print(f"      [{'OK' if ok else 'XATO'}] {channel}: {info}")


def _add_notify_args(p):
    p.add_argument("--notify-webhook", help="umumiy webhook URL (POST JSON)")
    p.add_argument("--notify-slack", help="Slack Incoming Webhook URL")
    p.add_argument("--telegram-token", help="Telegram bot tokeni")
    p.add_argument("--telegram-chat", help="Telegram chat/kanal ID")
    p.add_argument("--notify-min", default=None, choices=["Critical", "High", "Medium", "Low"],
                   help="ogohlantirish uchun minimal xavf darajasi (default: High yoki config)")
    p.add_argument("--config", default=None, help="sozlamalar fayli (vulnscan.config.json)")


def main():
    ap = argparse.ArgumentParser(description="VulnScan-ML — ikki ML model asosidagi zaiflik skaneri")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("static", help="Model 1: manba kodni tahlil qilish")
    s.add_argument("path")
    s.add_argument("--threshold", type=float, default=0.6)
    s.add_argument("--out", default="")
    s.add_argument("--mask", action="store_true", help="topilgan maxfiy qiymatlarni niqoblash (default: to'liq ko'rsatiladi)")
    _add_notify_args(s)

    d = sub.add_parser("dynamic", help="Model 2: ishlab turgan ilovani tahlil qilish")
    d.add_argument("url")
    d.add_argument("--endpoints", help="endpointlar JSON fayli (bo'lmasa demo konfiguratsiyasi)")
    d.add_argument("--threshold", type=float, default=0.6)
    d.add_argument("--delay", type=float, default=0.0, help="so'rovlar orasidagi kechikish (s)")
    d.add_argument("--out", default="")
    d.add_argument("--authorize", action="store_true",
                   help="nishon tizimni skanerlashga ruxsatim borligini tasdiqlayman")
    d.add_argument("--no-verify", action="store_true",
                   help="ko'p-texnikali tasdiqlashni o'chirish (faqat ML)")
    d.add_argument("--no-sqlmap", action="store_true",
                   help="SQLi ni sqlmap bilan tasdiqlashni o'chirish (default: yoqilgan, sekinroq)")
    d.add_argument("--sqlmap-crawl", type=int, metavar="DEPTH", nargs="?", const=2, default=None,
                   help="Butun saytni sqlmap --crawl bilan kezib chuqur tekshirish (DEPTH, default 2; sekin)")
    d.add_argument("--cookie", help="sessiya cookie (login ortidagi sahifalarni crawl uchun), 'a=b; c=d'")
    d.add_argument("--login-url", help="avval login qilish uchun URL (himoyalangan sahifalarni crawl uchun)")
    d.add_argument("--login-user", help="login foydalanuvchi nomi")
    d.add_argument("--login-pass", help="login parol")
    d.add_argument("--login-user-field", default="username", help="login forma foydalanuvchi maydoni (default username)")
    d.add_argument("--login-pass-field", default="password", help="login forma parol maydoni (default password)")
    d.add_argument("--no-auto-auth", action="store_true",
                   help="avtomatik ikkinchi (autentifikatsiyali) bosqichni o'chirish "
                        "(default: 1-bosqich login'siz, so'ng topilgan/berilgan hisob bilan login ortida qayta skan)")
    d.add_argument("--brute", action="store_true",
                   help="default-cred uchun wordlist bo'yicha (cheklangan) brute-force yoqish")
    d.add_argument("--max-attempts", type=int, default=500, help="brute-force urinishlar chegarasi (default 500)")
    d.add_argument("--credlist", help="user:pass juftliklari fayli (masalan SecLists)")
    d.add_argument("--userlist", help="foydalanuvchilar wordlist fayli (brute uchun)")
    d.add_argument("--passlist", help="parollar wordlist fayli (brute uchun)")
    _add_notify_args(d)

    w = sub.add_parser("watch", help="Avtomatik kuzatuv: config'dagi nishonlarni davriy skanerlab, yangi zaifliklar haqida xabar yuboradi")
    w.add_argument("--config", default=None, help="sozlamalar fayli (vulnscan.config.json)")
    w.add_argument("--interval", type=int, default=None, help="skanlar orasidagi oraliq (soniya)")
    w.add_argument("--once", action="store_true", help="bir marta skanerlab chiqish (cron/scheduled task uchun)")

    ci = sub.add_parser("telegram-chatid", help="Telegram chat ID ni topish (avval botga biror xabar yozing)")
    ci.add_argument("--telegram-token", required=True, help="BotFather bergan token")

    nt = sub.add_parser("notify-test", help="Sinov ogohlantirish yuborish (config/bayroqlar bo'yicha)")
    _add_notify_args(nt)

    q = sub.add_parser("queue", help="Navbatli skan: IP/domen ro'yxatini ketma-ket skanerlab, zaiflik topilganda xabar yuboradi")
    q.add_argument("targets_file", nargs="?", default=None,
                   help="nishonlar fayli (har qator bitta URL/IP)")
    q.add_argument("-t", "--target", action="append", default=[],
                   help="nishon URL (bir nechta bo'lishi mumkin: -t url1 -t url2)")
    q.add_argument("--threshold", type=float, default=0.6)
    q.add_argument("--delay", type=float, default=0.0, help="so'rovlar orasidagi kechikish (s)")
    q.add_argument("--target-delay", type=float, default=2.0,
                   help="nishonlar orasidagi kutish (s, default 2)")
    q.add_argument("--out", default="", help="hisobot fayli (json/html/pdf)")
    q.add_argument("--authorize", action="store_true",
                   help="nishon tizimlarni skanerlashga ruxsatim borligini tasdiqlayman")
    q.add_argument("--no-verify", action="store_true")
    q.add_argument("--no-sqlmap", action="store_true")
    q.add_argument("--no-auto-auth", action="store_true")
    q.add_argument("--brute", action="store_true")
    q.add_argument("--max-attempts", type=int, default=500)
    q.add_argument("--credlist", help="user:pass juftliklari fayli")
    q.add_argument("--userlist", help="foydalanuvchilar wordlist fayli")
    q.add_argument("--passlist", help="parollar wordlist fayli")
    _add_notify_args(q)

    dg = sub.add_parser("diagnose", help="Login diagnostikasi: nishonda forma/endpoint/maydon/javoblarni ko'rsatadi "
                                         "(default-cred aniqlanmaganda sababni topish uchun)")
    dg.add_argument("url", help="nishon URL (masalan https://example.uz)")
    dg.add_argument("--authorize", action="store_true", help="faqat ruxsat berilgan tizim ekanini tasdiqlash")
    dg.add_argument("--user", default=None, help="to'g'ri login (muvaffaqiyat imzosini ko'rish uchun, ixtiyoriy)")
    dg.add_argument("--pass", dest="pw", default=None, help="to'g'ri parol (ixtiyoriy)")

    a = ap.parse_args()
    if a.cmd == "static":
        from vulnscan.static_scanner import scan_path
        res = scan_path(a.path, threshold=a.threshold, mask_secrets=a.mask, progress=lambda m: print("   ", m))
        _print(res)
        _save(res, a.out)
        _notify(res, a)
    elif a.cmd == "dynamic":
        if not a.authorize:
            print("[!] Dinamik skanerlash faqat SIZGA TEGISHLI yoki yozma ruxsat berilgan "
                  "tizimlarda ruxsat etiladi. Tasdiqlash uchun --authorize bayrog'ini qo'shing.")
            sys.exit(2)
        from vulnscan.dynamic_scanner import scan_target
        # endpoints fayli berilmasa — None: skaner login sahifasi va boshqa nuqtalarni o'zi topadi
        endpoints = json.load(open(a.endpoints, encoding="utf-8")) if a.endpoints else None
        login = None
        if a.login_url:
            login = {"url": a.login_url, "user": a.login_user or "", "pass": a.login_pass or "",
                     "user_field": a.login_user_field, "pass_field": a.login_pass_field}
        res = scan_target(a.url, endpoints, threshold=a.threshold, delay=a.delay,
                          verify=not a.no_verify, use_sqlmap=not a.no_sqlmap,
                          brute=a.brute, max_attempts=a.max_attempts,
                          credlist=a.credlist, userlist=a.userlist, passlist=a.passlist,
                          cookie=a.cookie, login=login, auto_auth=not a.no_auto_auth,
                          progress=lambda m: print("   ", m))
        _print(res)
        _crawl_cmd = res.stats.get("sqlmap_crawl_buyrug'i")
        if _crawl_cmd:
            print("\n    [i] Butun saytni chuqur tekshirish (sqlmap crawl):\n        " + _crawl_cmd)
        if a.sqlmap_crawl is not None:
            from vulnscan.dynamic_scanner import run_sqlmap_crawl
            print(f"\n[=] sqlmap --crawl={a.sqlmap_crawl} ishga tushirilmoqda (sekin bo'lishi mumkin) ...")
            ok, summary = run_sqlmap_crawl(a.url, a.sqlmap_crawl)
            print("    " + summary.replace("\n", "\n    "))
        _save(res, a.out)
        _notify(res, a)
    elif a.cmd == "queue":
        if not a.authorize:
            print("[!] Navbatli skanerlash faqat SIZGA TEGISHLI yoki yozma ruxsat berilgan "
                  "tizimlarda ruxsat etiladi. Tasdiqlash uchun --authorize bayrog'ini qo'shing.")
            sys.exit(2)
        from vulnscan.queue_scanner import load_targets, scan_queue, queue_summary_text
        from vulnscan.config import load_config, notify_settings
        from vulnscan.notifier import Notifier
        # Nishonlarni yig'ish
        targets = list(a.target)  # -t bilan berilganlar
        if a.targets_file:
            targets.extend(load_targets(a.targets_file))
        if not targets:
            print("[!] Nishonlar ko'rsatilmagan. Fayl yoki -t argumentlarini bering.")
            print("    Misol: python cli.py queue targets.txt --authorize")
            print("    Misol: python cli.py queue -t https://site1.uz -t https://site2.uz --authorize")
            sys.exit(2)
        # Notifier sozlash
        cfg, cfg_path = load_config(getattr(a, "config", None))
        notifier = Notifier(webhook_url=a.notify_webhook, slack_url=a.notify_slack,
                            telegram_token=a.telegram_token, telegram_chat_id=a.telegram_chat,
                            min_severity=a.notify_min, config=notify_settings(cfg))
        if notifier.configured:
            print(f"[*] Ogohlantirish kanali sozlangan" +
                  (f" (config: {cfg_path})" if cfg_path else ""))
        else:
            print("[!] Ogohlantirish kanali sozlanmagan — skan ishlaydi, lekin xabar yuborilmaydi.")
            print("    Sozlash: --notify-slack / --telegram-token / vulnscan.config.json")
        # Navbatli skanni ishga tushirish
        qr = scan_queue(
            targets,
            threshold=a.threshold,
            delay=a.delay,
            verify=not a.no_verify,
            use_sqlmap=not a.no_sqlmap,
            brute=a.brute,
            max_attempts=a.max_attempts,
            credlist=a.credlist,
            userlist=a.userlist,
            passlist=a.passlist,
            auto_auth=not a.no_auto_auth,
            notifier=notifier,
            progress=lambda m: print("   ", m),
            target_delay=a.target_delay,
        )
        # Natijani saqlash
        if a.out:
            os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
            if a.out.endswith(".html"):
                # Umumiy HTML hisobot (barcha nishonlar)
                _save_queue_html(qr, a.out)
            elif a.out.endswith(".json"):
                open(a.out, "w", encoding="utf-8").write(qr.to_json())
            else:
                open(a.out, "w", encoding="utf-8").write(qr.to_json())
            print(f"    hisobot saqlandi: {a.out}")
        # Umumiy xulosa — Telegram/Slack
        if notifier.configured and qr.total_findings > 0:
            summary = queue_summary_text(qr)
            print("\n    Umumiy xulosa yuborilmoqda ...")
            try:
                for channel, ok, info in notifier.send({
                    "scan_type": "queue",
                    "target": f"{qr.total_targets} ta nishon",
                    "findings": [],
                    "summary": {"total": qr.total_findings, "scanned": qr.scanned, "failed": qr.failed},
                }):
                    print(f"      [{'OK' if ok else 'XATO'}] {channel}: {info}")
            except Exception as e:
                print(f"      [XATO] umumiy xulosa yuborishda xato: {e}")
    elif a.cmd == "watch":
        from vulnscan.config import load_config
        from vulnscan.watcher import watch
        cfg, cfg_path = load_config(a.config)
        if not cfg:
            print("[!] Sozlamalar fayli topilmadi. vulnscan.config.json yarating "
                  "(namuna: vulnscan.config.example.json).")
            sys.exit(2)
        print(f"[*] Config: {cfg_path}")
        try:
            watch(cfg, interval=a.interval, once=a.once)
        except KeyboardInterrupt:
            print("\n[*] Kuzatuv to'xtatildi.")
    elif a.cmd == "telegram-chatid":
        import requests
        try:
            r = requests.get(f"https://api.telegram.org/bot{a.telegram_token}/getUpdates", timeout=15)
            data = r.json()
        except Exception as e:  # noqa: BLE001
            print(f"[!] So'rov xatosi: {e}")
            sys.exit(1)
        if not data.get("ok"):
            print(f"[!] Telegram xatosi: {data}")
            sys.exit(1)
        chats = {}
        for upd in data.get("result", []):
            msg = upd.get("message") or upd.get("channel_post") or {}
            chat = msg.get("chat")
            if chat:
                chats[chat["id"]] = chat.get("title") or chat.get("username") or chat.get("first_name", "")
        if not chats:
            print("[!] Chat topilmadi. Avval Telegram'da botingizga biror xabar yozing "
                  "(yoki guruhga qo'shib, guruhga xabar yuboring), so'ng qayta urinib ko'ring.")
        else:
            print("Topilgan chatlar (shulardan birini config'dagi telegram_chat_id ga qo'ying):")
            for cid, name in chats.items():
                print(f"  chat_id = {cid}   ({name})")
    elif a.cmd == "notify-test":
        from vulnscan.report import Finding, ScanResult
        res = ScanResult("static", "notify-test")
        res.findings.append(Finding("sqli", "test.py:1", "cursor.execute(\"SELECT ...\" + x)",
                                    0.99, "selfcheck"))
        res.finish()
        print("[*] Sinov ogohlantirishi yuborilmoqda ...")
        _notify(res, a)
        print("[*] Yuqorida [OK] ko'rsangiz — Telegram'ingizni tekshiring.")
    elif a.cmd == "diagnose":
        if not a.authorize:
            print("[!] Diagnostika faqat SIZGA TEGISHLI yoki yozma ruxsat berilgan tizimlarda. "
                  "Tasdiqlash uchun --authorize bayrog'ini qo'shing.")
            return
        from vulnscan.diagnose import diagnose
        diagnose(a.url.rstrip("/"), user=a.user, pw=a.pw)


if __name__ == "__main__":
    main()

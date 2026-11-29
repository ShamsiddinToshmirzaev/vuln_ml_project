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


def _save(res, out):
    if not out:
        return
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    if out.endswith(".html"):
        open(out, "w", encoding="utf-8").write(render_html(res.to_dict()))
    else:
        open(out, "w", encoding="utf-8").write(res.to_json())
    print(f"    hisobot saqlandi: {out}")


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
    _add_notify_args(s)

    d = sub.add_parser("dynamic", help="Model 2: ishlab turgan ilovani tahlil qilish")
    d.add_argument("url")
    d.add_argument("--endpoints", help="endpointlar JSON fayli (bo'lmasa demo konfiguratsiyasi)")
    d.add_argument("--threshold", type=float, default=0.6)
    d.add_argument("--delay", type=float, default=0.0, help="so'rovlar orasidagi kechikish (s)")
    d.add_argument("--out", default="")
    d.add_argument("--authorize", action="store_true",
                   help="nishon tizimni skanerlashga ruxsatim borligini tasdiqlayman")
    _add_notify_args(d)

    w = sub.add_parser("watch", help="Avtomatik kuzatuv: config'dagi nishonlarni davriy skanerlab, yangi zaifliklar haqida xabar yuboradi")
    w.add_argument("--config", default=None, help="sozlamalar fayli (vulnscan.config.json)")
    w.add_argument("--interval", type=int, default=None, help="skanlar orasidagi oraliq (soniya)")
    w.add_argument("--once", action="store_true", help="bir marta skanerlab chiqish (cron/scheduled task uchun)")

    a = ap.parse_args()
    if a.cmd == "static":
        from vulnscan.static_scanner import scan_path
        res = scan_path(a.path, threshold=a.threshold, progress=lambda m: print("   ", m))
        _print(res)
        _save(res, a.out)
        _notify(res, a)
    elif a.cmd == "dynamic":
        if not a.authorize:
            print("[!] Dinamik skanerlash faqat SIZGA TEGISHLI yoki yozma ruxsat berilgan "
                  "tizimlarda ruxsat etiladi. Tasdiqlash uchun --authorize bayrog'ini qo'shing.")
            sys.exit(2)
        from vulnscan.dynamic_scanner import scan_target
        if a.endpoints:
            endpoints = json.load(open(a.endpoints, encoding="utf-8"))
        else:
            endpoints = [
                {"type": "sqli", "path": "/search", "param": "q"},
                {"type": "auth", "path": "/login", "user": "username", "pass": "password"},
                {"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3, 4]},
            ]
        res = scan_target(a.url, endpoints, threshold=a.threshold, delay=a.delay, progress=lambda m: print("   ", m))
        _print(res)
        _save(res, a.out)
        _notify(res, a)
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


if __name__ == "__main__":
    main()

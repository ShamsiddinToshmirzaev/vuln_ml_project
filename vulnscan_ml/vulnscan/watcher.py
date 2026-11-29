"""Avtomatik kuzatuv rejimi: sozlangan nishonlarни davriy skanerlab, FAQAT yangi
zaifliklar topilsa ogohlantirish yuboradi (holat faylida saqlanadi — takror emas).

config (vulnscan.config.json) namunasi `watch` bo'limini ko'ring.
"""
import json
import os
import time

from .notifier import Notifier

STATE_DEFAULT = os.path.join(os.path.expanduser("~"), ".vulnscan_state.json")


def finding_key(f: dict) -> str:
    return f"{f.get('vuln_type')}|{f.get('location')}"


def _load_state(path):
    if path and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fp:
                return json.load(fp)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_state(path, state):
    try:
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(state, fp)
    except OSError:
        pass


def _scan_static(path, threshold):
    from .static_scanner import scan_path
    return scan_path(path, threshold=threshold)


def _scan_dynamic(url, endpoints, threshold):
    from .dynamic_scanner import scan_target
    return scan_target(url, endpoints, threshold=threshold)


def run_once(config: dict, notifier: Notifier = None, state_path=None, log=print):
    """Bir marta barcha nishonlarni skanerlab, yangi topilmalar bo'yicha xabar yuboradi.
    Natija: har bir nishon uchun (target, jami, yangi, yuborildi) ."""
    from .config import watch_settings
    w = watch_settings(config)
    notifier = notifier or Notifier(config=(config or {}).get("notify", {}))
    state_path = state_path or w.get("state_file") or STATE_DEFAULT
    threshold = float(w.get("threshold", 0.6))
    state = _load_state(state_path)
    summary = []

    targets = []
    for p in w.get("static_paths", []):
        targets.append(("static", p, lambda p=p: _scan_static(p, threshold)))
    for d in w.get("dynamic", []):
        if not d.get("authorized"):
            log(f"[!] o'tkazib yuborildi (ruxsat yo'q): {d.get('url')}  (config'da \"authorized\": true qo'ying)")
            continue
        url, eps = d["url"], d.get("endpoints", [])
        targets.append(("dynamic", url, lambda url=url, eps=eps: _scan_dynamic(url, eps, threshold)))

    for kind, name, run in targets:
        try:
            res = run()
        except Exception as e:  # noqa: BLE001
            log(f"[!] skan xatosi {name}: {e}")
            continue
        d = res.to_dict()
        seen = set(state.get(name, []))
        new = [f for f in d["findings"] if finding_key(f) not in seen]
        sent_info = []
        if new and notifier.configured:
            trimmed = dict(d)
            trimmed["findings"] = new
            sent_info = notifier.send(trimmed)
        # holatni yangilash (barcha joriy topilmalar ko'rilgan deb belgilanadi)
        state[name] = sorted(seen | {finding_key(f) for f in d["findings"]})
        summary.append((name, len(d["findings"]), len(new), sent_info))
        log(f"[=] {kind} {name}: jami {len(d['findings'])}, yangi {len(new)}"
            + (f", yuborildi → {[c for c,_,_ in sent_info]}" if sent_info else ""))

    _save_state(state_path, state)
    return summary


def watch(config: dict, interval=None, once=False, log=print):
    from .config import watch_settings
    w = watch_settings(config)
    interval = interval or int(w.get("interval_sec", 3600))
    notifier = Notifier(config=(config or {}).get("notify", {}))
    if not notifier.configured:
        log("[!] Ogohlantirish kanali sozlanmagan (config 'notify' bo'limi bo'sh). "
            "Skan ishlaydi, lekin xabar yuborilmaydi.")
    log(f"[*] Kuzatuv boshlandi. Oraliq: {interval}s. To'xtatish: Ctrl+C")
    while True:
        log(f"\n--- skan: {time.strftime('%Y-%m-%d %H:%M:%S')} ---")
        run_once(config, notifier=notifier, log=log)
        if once:
            break
        time.sleep(interval)

"""Navbatli skaner: IP/domen ro'yxatini ketma-ket skanerlab, zaiflik topilganda
darhol Telegram/Slack/Webhook orqali xabar yuboradi.

Foydalanish (CLI):
  python cli.py queue targets.txt --authorize
  python cli.py queue -t https://site1.uz -t https://site2.uz --authorize

targets.txt misoli (har bir satrda bitta nishon):
  https://example1.uz
  http://192.168.1.10:8080
  https://example2.uz

Har bir nishon uchun to'liq DAST skan bajariladi (login avtomatik topiladi,
default credential tekshiriladi). Zaiflik topilishi bilanoq ogohlantirish
yuboriladi (sozlangan bo'lsa).

Natija — umumiy JSON hisobot (barcha nishonlar bo'yicha), va ixtiyoriy
HTML/PDF chiqish.
"""
import json
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime

from .notifier import Notifier, format_text


@dataclass
class QueueItem:
    """Navbatdagi bitta nishon."""
    target: str
    status: str = "pending"       # pending | scanning | done | error
    started: str = ""
    finished: str = ""
    findings_count: int = 0
    vulns_found: list = field(default_factory=list)  # qisqacha: [{"type","severity","location"}]
    error: str = ""


@dataclass
class QueueResult:
    """Navbatli skan natijasi."""
    started: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    finished: str = ""
    items: list = field(default_factory=list)
    total_targets: int = 0
    scanned: int = 0
    failed: int = 0
    total_findings: int = 0
    per_target: list = field(default_factory=list)  # to'liq ScanResult dict'lar

    def finish(self):
        self.finished = datetime.now().isoformat(timespec="seconds")

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)


def load_targets(filepath):
    """Fayldan nishonlar ro'yxatini o'qiydi (har qator bitta URL/IP)."""
    targets = []
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                # http:// yoki https:// bo'lmasa qo'shamiz
                if not line.startswith(("http://", "https://")):
                    line = "https://" + line
                targets.append(line)
    return targets


def scan_queue(targets, threshold=0.6, delay=0.0, verify=True, use_sqlmap=False,
               brute=False, max_attempts=500, credlist=None, userlist=None,
               passlist=None, auto_auth=True, notifier=None,
               progress=None, on_target_done=None, target_delay=2.0):
    """Nishonlar ro'yxatini navbat bilan skanerlaydi.

    Args:
        targets: URL/domen ro'yxati
        notifier: Notifier instansiyasi (ogohlantirish yuborish uchun)
        progress: callback(msg) — jarayon haqida xabar
        on_target_done: callback(target, scan_result_dict, findings_count) —
                        har bir nishon tugaganda chaqiriladi
        target_delay: nishonlar orasidagi kutish (s) — serverlarni haddan
                      tashqari yuklamaslik uchun

    Returns:
        QueueResult
    """
    from .dynamic_scanner import scan_target
    from .models import DynamicModel

    # Modelni bir marta yuklaymiz (har safar qayta yuklamaslik uchun)
    try:
        model = DynamicModel.load()
    except Exception as e:
        if progress:
            progress(f"[!] Model yuklanmadi: {e}")
        model = None

    result = QueueResult(total_targets=len(targets))

    if progress:
        progress(f"\n{'='*60}")
        progress(f"  NAVBATLI SKAN: {len(targets)} ta nishon")
        progress(f"{'='*60}\n")

    for idx, target_url in enumerate(targets, 1):
        item = QueueItem(target=target_url)
        result.items.append(item)

        if progress:
            progress(f"\n[{idx}/{len(targets)}] ▶ {target_url}")
            progress(f"{'─'*50}")

        item.status = "scanning"
        item.started = datetime.now().isoformat(timespec="seconds")

        try:
            scan_res = scan_target(
                target_url,
                endpoints=None,  # avtomatik aniqlash
                threshold=threshold,
                model=model,
                delay=delay,
                verify=verify,
                use_sqlmap=use_sqlmap,
                brute=brute,
                max_attempts=max_attempts,
                credlist=credlist,
                userlist=userlist,
                passlist=passlist,
                auto_auth=auto_auth,
                progress=progress,
            )

            item.status = "done"
            item.finished = datetime.now().isoformat(timespec="seconds")
            item.findings_count = len(scan_res.findings)
            item.vulns_found = [
                {"type": f.vuln_type, "severity": f.severity,
                 "location": f.location, "title": f.title}
                for f in scan_res.findings
            ]

            result.scanned += 1
            result.total_findings += len(scan_res.findings)
            result.per_target.append(scan_res.to_dict())

            if progress:
                if scan_res.findings:
                    progress(f"  ⚠️  {len(scan_res.findings)} ta zaiflik topildi!")
                    for f in scan_res.findings:
                        progress(f"     [{f.severity}] {f.title} — {f.location}")
                else:
                    progress(f"  ✅ Zaiflik topilmadi")

            # Zaiflik topilganda darhol ogohlantirish yuboramiz
            if scan_res.findings and notifier and notifier.configured:
                if progress:
                    progress(f"  📨 Ogohlantirish yuborilmoqda ...")
                d = scan_res.to_dict()
                sent = notifier.send(d)
                for channel, ok, info in sent:
                    if progress:
                        progress(f"     [{'OK' if ok else 'XATO'}] {channel}: {info}")

            # Callback
            if on_target_done:
                on_target_done(target_url, scan_res.to_dict(), len(scan_res.findings))

        except Exception as e:  # noqa: BLE001
            item.status = "error"
            item.finished = datetime.now().isoformat(timespec="seconds")
            item.error = str(e)
            result.failed += 1
            if progress:
                progress(f"  ❌ Xato: {e}")

        # Keyingi nishonga o'tishdan oldin kutish
        if idx < len(targets) and target_delay > 0:
            if progress:
                progress(f"  ⏳ {target_delay}s kutish ...")
            time.sleep(target_delay)

    result.finish()

    if progress:
        progress(f"\n{'='*60}")
        progress(f"  NAVBAT YAKUNLANDI")
        progress(f"  Jami: {result.total_targets} ta nishon")
        progress(f"  Skanerlangan: {result.scanned}")
        progress(f"  Xato: {result.failed}")
        progress(f"  Topilgan zaifliklar: {result.total_findings}")
        progress(f"{'='*60}\n")

        # Zaiflik topilgan nishonlar jadvali
        vulns = [(it.target, it.findings_count, it.vulns_found)
                 for it in result.items if it.findings_count > 0]
        if vulns:
            progress("  ZAIF NISHONLAR:")
            for tgt, cnt, vl in vulns:
                progress(f"    ⚠️  {tgt} — {cnt} ta zaiflik:")
                for v in vl:
                    progress(f"       [{v['severity']}] {v['title']}")

    return result


def queue_summary_text(result: QueueResult) -> str:
    """Navbat natijasini tekst sifatida qaytaradi (Telegram/Slack uchun)."""
    lines = [
        f"📋 *Navbatli skan natijasi*",
        f"Jami nishonlar: {result.total_targets}",
        f"Skanerlangan: {result.scanned}  |  Xato: {result.failed}",
        f"Topilgan zaifliklar: {result.total_findings}",
        "",
    ]
    for it in result.items:
        if it.status == "done" and it.findings_count > 0:
            lines.append(f"⚠️ *{it.target}* — {it.findings_count} ta zaiflik:")
            for v in it.vulns_found:
                lines.append(f"  [{v['severity']}] {v['title']} — `{v['location']}`")
        elif it.status == "done":
            lines.append(f"✅ {it.target} — zaiflik topilmadi")
        elif it.status == "error":
            lines.append(f"❌ {it.target} — xato: {it.error}")
    return "\n".join(lines)

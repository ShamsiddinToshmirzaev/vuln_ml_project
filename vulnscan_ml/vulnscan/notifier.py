"""Ogohlantirishlarni tashqi kanallarga yuborish: umumiy Webhook, Slack, Telegram.

Skan tugagach, aniqlangan zaifliklar haqida xabar yuboriladi. Faqat belgilangan
xavf darajasidan (min_severity) yuqori topilmalar yuboriladi, shunda past-xavf
anomaliyalar shovqin yaratmaydi.

Sozlash — muhit o'zgaruvchilari orqali (CLI/web avtomatik o'qiydi):
    VULNSCAN_WEBHOOK_URL      — umumiy webhook (POST JSON)
    VULNSCAN_SLACK_WEBHOOK    — Slack Incoming Webhook URL
    VULNSCAN_TELEGRAM_TOKEN   — Telegram bot tokeni
    VULNSCAN_TELEGRAM_CHAT_ID — Telegram chat/kanal ID
    VULNSCAN_NOTIFY_MIN       — minimal xavf darajasi (Critical|High|Medium|Low)
"""
import json
import os

import requests

SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEV_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}


def _filter(findings, min_severity):
    cutoff = SEV_RANK.get(min_severity, 1)
    return [f for f in findings if SEV_RANK.get(f.get("severity", "Medium"), 2) <= cutoff]


def format_text(result: dict, min_severity="High") -> str:
    """Topilmalardan o'qiladigan ogohlantirish matni (Markdown)."""
    sent = _filter(result.get("findings", []), min_severity)
    head = (f"⚠️ *VulnScan-ML ogohlantirishi*\n"
            f"Skan turi: `{result.get('scan_type')}` · Nishon: `{result.get('target')}`\n"
            f"Topilmalar (≥ {min_severity}): *{len(sent)}*")
    if not sent:
        return head + "\n✅ Yuqori xavfli zaiflik topilmadi."
    lines = [head, ""]
    for f in sent[:20]:
        block = (f"{SEV_EMOJI.get(f['severity'], '•')} *{f['severity']}* — {f['title']} "
                 f"({f['cwe']})\n    ↳ `{f['location']}` · ishonch {f['confidence']*100:.0f}%")
        det = f.get("details") or {}
        # Topilgan zaif hisob (default-cred) — login/parolni ko'rsatish
        if det.get("topilgan login") is not None:
            block += f"\n    🔑 login/parol: `{det.get('topilgan login')}` / `{det.get('topilgan parol')}`"
        # Tasdiqlash xulosasi (SQLi/IDOR/default-cred)
        if det.get("tasdiqlash"):
            block += f"\n    {det['tasdiqlash']}"
        lines.append(block)
    if len(sent) > 20:
        lines.append(f"… va yana {len(sent) - 20} ta.")
    return "\n".join(lines)


class Notifier:
    def __init__(self, webhook_url=None, slack_url=None, telegram_token=None,
                 telegram_chat_id=None, min_severity=None, timeout=10, config=None):
        # Ustuvorlik: aniq argument → config fayl ('notify' bo'limi) → muhit o'zgaruvchisi
        cfg = config or {}

        def pick(arg, cfg_key, env_key, default=None):
            return arg if arg is not None else cfg.get(cfg_key) or os.environ.get(env_key) or default

        self.webhook_url = pick(webhook_url, "webhook", "VULNSCAN_WEBHOOK_URL")
        self.slack_url = pick(slack_url, "slack", "VULNSCAN_SLACK_WEBHOOK")
        self.telegram_token = pick(telegram_token, "telegram_token", "VULNSCAN_TELEGRAM_TOKEN")
        self.telegram_chat_id = pick(telegram_chat_id, "telegram_chat_id", "VULNSCAN_TELEGRAM_CHAT_ID")
        self.min_severity = pick(min_severity, "min_severity", "VULNSCAN_NOTIFY_MIN", "High")
        self.timeout = timeout

    @classmethod
    def from_config(cls, config=None, **overrides):
        """config fayldан (va argumentlar bilan) Notifier yaratadi."""
        from .config import load_config, notify_settings
        cfg, _ = load_config(config) if isinstance(config, (str, type(None))) else (config, None)
        return cls(config=notify_settings(cfg), **overrides)

    @property
    def configured(self) -> bool:
        return bool(self.webhook_url or self.slack_url or (self.telegram_token and self.telegram_chat_id))

    def send(self, result: dict) -> list:
        """Sozlangan barcha kanallarga yuboradi. Natija: [(kanal, ok, info), ...]."""
        results = []
        sent = _filter(result.get("findings", []), self.min_severity)
        text = format_text(result, self.min_severity)

        if self.webhook_url:
            results.append(self._send_webhook(text, result, sent))
        if self.slack_url:
            results.append(self._send_slack(text))
        if self.telegram_token and self.telegram_chat_id:
            results.append(self._send_telegram(text))
        return results

    # ---- kanallar ----
    def _send_webhook(self, text, result, sent):
        payload = {
            "source": "VulnScan-ML",
            "scan_type": result.get("scan_type"),
            "target": result.get("target"),
            "severity_min": self.min_severity,
            "count": len(sent),
            "summary": result.get("summary", {}),
            "text": text,
            "findings": sent,
        }
        return self._post("webhook", self.webhook_url, payload)

    def _send_slack(self, text):
        # Slack Incoming Webhook: {"text": "..."} (mrkdwn)
        return self._post("slack", self.slack_url, {"text": text})

    def _send_telegram(self, text):
        url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
        payload = {"chat_id": self.telegram_chat_id, "text": text, "parse_mode": "Markdown"}
        return self._post("telegram", url, payload)

    def _post(self, channel, url, payload):
        try:
            r = requests.post(url, json=payload, timeout=self.timeout,
                              headers={"Content-Type": "application/json"})
            ok = 200 <= r.status_code < 300
            return (channel, ok, f"HTTP {r.status_code}")
        except requests.RequestException as e:
            return (channel, False, str(e))

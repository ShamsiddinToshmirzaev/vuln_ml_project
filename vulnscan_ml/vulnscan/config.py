"""Sozlamalarni fayldan yuklash — ogohlantirishlarni avtomatik yuborish uchun.

Bir marta `vulnscan.config.json` faylida kanallarni va kuzatiladigan nishonlarni
yozib qo'yasiz; keyin har bir skan avtomatik ogohlantirish yuboradi, `watch` rejimi
esa nishonlarni davriy skanerlab turadi.

Qidirish tartibi: --config argumenti → VULNSCAN_CONFIG muhit o'zgaruvchisi →
joriy papkadagi vulnscan.config.json → ~/.vulnscan.json
"""
import json
import os

DEFAULT_NAMES = ["vulnscan.config.json", os.path.join(os.path.expanduser("~"), ".vulnscan.json")]


def load_config(path=None):
    """(config_dict, topilgan_yo'l) qaytaradi. Topilmasa ({}, None)."""
    candidates = []
    if path:
        candidates.append(path)
    if os.environ.get("VULNSCAN_CONFIG"):
        candidates.append(os.environ["VULNSCAN_CONFIG"])
    candidates += DEFAULT_NAMES
    for p in candidates:
        if p and os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return json.load(f), p
            except (json.JSONDecodeError, OSError):
                return {}, None
    return {}, None


def notify_settings(config: dict) -> dict:
    """config['notify'] bo'limini qaytaradi (bo'lmasa bo'sh)."""
    return (config or {}).get("notify", {}) or {}


def watch_settings(config: dict) -> dict:
    return (config or {}).get("watch", {}) or {}

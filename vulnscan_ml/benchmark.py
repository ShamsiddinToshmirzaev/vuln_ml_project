"""Skaner darajasidagi baholash: zaif va xavfsiz ilovalarга qarshi
aniqlash darajasi (detection rate) va noto'g'ri ishorat (false positive) nisbati.

Avval ikkala demo ilovani ishga tushiring:
    python demo_app/vulnerable_app.py   &   # :5001
    python demo_app/secure_app.py       &   # :5002
So'ng:  python benchmark.py
"""
import sys

from vulnscan.dynamic_scanner import scan_target

VULN = "http://127.0.0.1:5001"
SECURE = "http://127.0.0.1:5002"
ENDPOINTS = [
    {"type": "sqli", "path": "/search", "param": "q"},
    {"type": "auth", "path": "/login", "user": "username", "pass": "password"},
    {"type": "idor", "path": "/profile", "param": "id", "own": 1, "others": [2, 3]},
]


def run(url):
    try:
        res = scan_target(url, ENDPOINTS, threshold=0.6)
    except Exception as e:  # noqa: BLE001
        print(f"[!] {url} ga ulanib bo'lmadi: {e}")
        return None
    return {str(f.vuln_type) for f in res.findings}, res.findings


def main():
    print("=== Dinamik skaner baholash ===\n")
    v = run(VULN)
    s = run(SECURE)
    if v is None or s is None:
        print("Demo ilovalar ishlab turibdimi? (5001 va 5002)")
        sys.exit(1)

    expected = {"sqli", "default_credential", "idor"}
    found_v, _ = v
    found_s, _ = s

    detected = expected & found_v
    missed = expected - found_v
    print(f"ZAIF ilova ({VULN}):")
    print(f"  kutilgan zaifliklar : {sorted(expected)}")
    print(f"  aniqlangan          : {sorted(found_v)}")
    print(f"  o'tkazib yuborilgan : {sorted(missed) or '— yo‘q'}")
    print(f"  ANIQLASH DARAJASI   : {len(detected)}/{len(expected)} = {100*len(detected)/len(expected):.0f}%\n")

    print(f"XAVFSIZ ilova ({SECURE}):")
    print(f"  aniqlangan (noto'g'ri ishorat bo'lishi mumkin): {sorted(found_s) or '— yo‘q'}")
    fp = len(found_s)
    print(f"  NOTO'G'RI ISHORAT   : {fp} ta  ({'yaxshi — 0' if fp == 0 else 'tekshiring'})\n")

    print("Xulosa: ML-DAST skaneri zaif ilovadagi zaifliklarni aniqlab,")
    print("xavfsiz ilovada ularni (asosan) belgilamasligi kerak.")


if __name__ == "__main__":
    main()

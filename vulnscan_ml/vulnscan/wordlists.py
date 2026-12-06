"""Standart hisob (default credentials) wordlist'lari va nomzodlarни yig'ish.

- Ichki `wordlists/default_creds.txt` (user:pass juftliklari) doim ishlatiladi.
- `--brute` yoqilsa, `usernames.txt` × `passwords.txt` ko'paytmasidан (cheklangan) nomzodlar.
- Foydalanuvchi o'z fayllarини (masalan SecLists) berishi mumkin: credlist/userlist/passlist.
"""
import os

WL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wordlists")


def _lines(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\n").rstrip("\r")
                if line and not line.startswith("#"):
                    out.append(line)
    except OSError:
        pass
    return out


def load_pairs(path):
    """user:pass yoki user,pass ko'rinishidagi fayldan juftliklar."""
    pairs = []
    for line in _lines(path):
        sep = ":" if ":" in line else ("," if "," in line else None)
        if sep:
            u, p = line.split(sep, 1)
            pairs.append((u.strip(), p.strip()))
    return pairs


def default_pairs():
    return load_pairs(os.path.join(WL_DIR, "default_creds.txt"))


def build_candidates(extra_creds=None, credlist=None, userlist=None, passlist=None,
                     brute=False, max_attempts=500):
    """Sinaladigan (user, pass) nomzodlar ro'yxatini tuzadi (tartib: aniqdan umumiyga).
    Takrorlar olib tashlanadi, max_attempts bilan cheklanadi."""
    cands = []
    # 1) foydalanuvchi bergan aniq hisoblar (config "creds")
    for c in (extra_creds or []):
        cands.append((str(c[0]), str(c[1])))
    # 2) tashqi credlist fayli (masalan SecLists default-creds)
    if credlist:
        cands += load_pairs(credlist)
    # 3) ichki default-creds wordlist
    cands += default_pairs()
    # 4) brute: user × pass ko'paytmasi (cheklangan)
    if brute:
        users = _lines(userlist) if userlist else _lines(os.path.join(WL_DIR, "usernames.txt"))
        passwords = _lines(passlist) if passlist else _lines(os.path.join(WL_DIR, "passwords.txt"))
        for u in users:
            for p in passwords:
                cands.append((u, p))
    # takrorsiz, tartibни saqlab
    seen, uniq = set(), []
    for c in cands:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq[:max_attempts]

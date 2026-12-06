"""Model 1 asosidagi statik skaner: papka/fayllardagi manba kodni satrma-satr tahlil qiladi."""
import os
import re

from .explain import explain_static, reason_text
from .features import STRING_RE
from .models import StaticModel
from .report import Finding, ScanResult
from .secrets_scan import scan_line

EXTS = {".py", ".php", ".java", ".js", ".ts", ".jsx", ".tsx", ".cs", ".go", ".rb", ".kt", ".scala",
        ".env", ".properties", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".json", ".xml", ".sh", ".sql", ".config"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor", ".idea", "target"}
COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*|<!--)")
MAX_FILE = 1_000_000


def mask_secret(line: str) -> str:
    """Hisobotda maxfiy qiymatlarni yashirish: faqat dastlabki 3 belgi ko'rsatiladi."""
    def m(x):
        q, body = x.group(0)[0], x.group(0)[1:-1]
        return q + (body[:3] + "*" * min(len(body) - 3, 12) if len(body) > 6 else body) + q
    line = STRING_RE.sub(m, line)
    return re.sub(r"(=|:)\s*([^\s'\"${}]{6,})\s*$", lambda x: f"{x.group(1)} {x.group(2)[:3]}{'*' * 8}", line)


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            ext = os.path.splitext(fn)[1].lower()
            if ext in EXTS or fn.startswith(".env") or fn in {"Dockerfile", "docker-compose.yml"}:
                yield os.path.join(dp, fn)


def scan_path(root, threshold=0.6, model=None, progress=None, on_finding=None) -> ScanResult:
    model = model or StaticModel.load()
    res = ScanResult("static", os.path.abspath(root))
    classes = model.classes_
    n_files = n_lines = 0
    batch, meta = [], []
    sig_lines = set()

    def loc(path, ln):
        return f"{os.path.relpath(path, root) if os.path.isdir(root) else path}:{ln}"

    def flush():
        if not batch:
            return
        probs = model.predict_proba(batch)
        for (path, ln, raw), pr in zip(meta, probs):
            best = int(pr.argmax())
            lab = classes[best]
            if lab != "safe" and pr[best] >= threshold:
                location = loc(path, ln)
                # Imzo allaqachon aniq hardcoded-cred topgan satr uchun ML takrorini o'tkazib yuboramiz
                if lab == "hardcoded_credential" and location in sig_lines:
                    continue
                ev = mask_secret(raw) if lab == "hardcoded_credential" else raw
                try:
                    _, top = explain_static(model, raw)
                    reason = reason_text(top)
                except Exception:  # noqa: BLE001
                    reason = "—"
                finding = Finding(lab, location, ev[:300], pr[best], "Model 1 (Statik, LogReg)",
                                  {"sabab (eng ta'sirli belgilar)": reason,
                                   "ehtimolliklar": {c: round(float(p), 3) for c, p in zip(classes, pr)}})
                res.findings.append(finding)
                if on_finding:
                    on_finding(finding)
        batch.clear()
        meta.clear()

    def emit_signatures(path, ln, raw):
        """Imzo (signature) asosidagi aniq hardcoded-cred topilmalari."""
        for name, masked in scan_line(raw):
            location = loc(path, ln)
            sig_lines.add(location)
            finding = Finding("hardcoded_credential", location,
                              f"{name}: {masked}", 0.98, f"Signature ({name})",
                              {"tur": name, "qiymat (niqoblangan)": masked,
                               "tasdiqlash": f"✅ Imzo mosligi: {name}"})
            res.findings.append(finding)
            if on_finding:
                on_finding(finding)

    for path in iter_files(root):
        try:
            if os.path.getsize(path) > MAX_FILE:
                continue
            with open(path, encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            continue
        n_files += 1
        in_doc = None   # ochiq uchlik-qo'shtirnoqli blok belgisi (""" yoki ''')
        for i, line in enumerate(lines, 1):
            s = line.strip()
            # ko'p qatorli uchlik-qo'shtirnoqli bloklar (docstring, blok SQL sxema) ichini o'tkazib yuborish.
            # Toq sonli ajratgich blokni ochadi/yopadi (to'g'ri toggle).
            if in_doc:
                if in_doc in s:
                    in_doc = None
                continue
            opener = next((q for q in ('"""', "'''") if s.count(q) % 2 == 1), None)
            if opener:
                in_doc = opener
                continue
            if len(s) < 6 or (COMMENT_RE.match(s) and "=" not in s):
                continue
            n_lines += 1
            emit_signatures(path, i, s)   # imzo asosidagi aniq aniqlash
            batch.append(s[:400])
            meta.append((path, i, s))
            if len(batch) >= 512:
                flush()
        if progress:
            progress(f"tahlil qilindi: {path}")
    flush()
    res.stats = {"fayllar": n_files, "satrlar": n_lines, "chegara": threshold}
    res.finish()
    return res

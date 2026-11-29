"""Topilmalar (findings) modeli va JSON/HTML hisobot generatori."""
import html
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime

from . import CWE, RECOMMENDATION_UZ, SEVERITY, TITLE_UZ

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEV_COLOR = {"Critical": "#b3261e", "High": "#d9480f", "Medium": "#e6a700", "Low": "#2f7d32"}


@dataclass
class Finding:
    vuln_type: str
    location: str
    evidence: str
    confidence: float
    model: str
    details: dict = field(default_factory=dict)
    title: str = ""
    severity: str = ""
    cwe: str = ""
    recommendation: str = ""

    def __post_init__(self):
        self.title = self.title or TITLE_UZ.get(self.vuln_type, self.vuln_type)
        self.severity = self.severity or SEVERITY.get(self.vuln_type, "Medium")
        self.cwe = self.cwe or CWE.get(self.vuln_type, "")
        self.recommendation = self.recommendation or RECOMMENDATION_UZ.get(self.vuln_type, "")
        self.confidence = round(float(self.confidence), 3)


@dataclass
class ScanResult:
    scan_type: str            # static | dynamic
    target: str
    started: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    finished: str = ""
    findings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    log: list = field(default_factory=list)

    def finish(self):
        self.finished = datetime.now().isoformat(timespec="seconds")
        self.findings.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), -f.confidence))

    def summary(self):
        s = {}
        for f in self.findings:
            s[f.vuln_type] = s.get(f.vuln_type, 0) + 1
        return s

    def to_dict(self):
        d = asdict(self)
        d["summary"] = self.summary()
        return d

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)


def render_html(d: dict) -> str:
    """Mustaqil (offline ochiladigan) HTML hisobot."""
    e = html.escape
    rows = []
    for i, f in enumerate(d["findings"], 1):
        det = "".join(f"<div><b>{e(str(k))}:</b> {e(str(v))}</div>" for k, v in f.get("details", {}).items())
        rows.append(f"""<tr><td>{i}</td>
<td><span class="sev" style="background:{SEV_COLOR.get(f['severity'], '#666')}">{e(f['severity'])}</span></td>
<td><b>{e(f['title'])}</b><div class="muted">{e(f['cwe'])} · {e(f['model'])}</div></td>
<td class="mono">{e(f['location'])}</td>
<td class="mono ev">{e(f['evidence'])}{det}</td>
<td>{f['confidence'] * 100:.1f}%</td>
<td class="rec">{e(f['recommendation'])}</td></tr>""")
    summ = "".join(f"<div class='card'><div class='n'>{v}</div><div>{e(k)}</div></div>" for k, v in d.get("summary", {}).items()) \
        or "<div class='card'><div class='n'>0</div><div>zaiflik topilmadi</div></div>"
    stats = " · ".join(f"{e(str(k))}: {e(str(v))}" for k, v in d.get("stats", {}).items())
    return f"""<!DOCTYPE html><html lang="uz"><head><meta charset="utf-8"><title>VulnScan-ML hisobot</title>
<style>body{{font-family:system-ui,Segoe UI,Arial;margin:32px;color:#1d1d1f;background:#fafafa}}
h1{{margin:0 0 4px}} .muted{{color:#666;font-size:12px}} table{{border-collapse:collapse;width:100%;background:#fff}}
td,th{{border-bottom:1px solid #e3e3e3;padding:8px;vertical-align:top;font-size:13px;text-align:left}}
th{{background:#f0f2f5}} .sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}} .ev{{max-width:420px}}
.rec{{max-width:280px;font-size:12px}} .cards{{display:flex;gap:12px;margin:16px 0}}
.card{{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:12px 18px}} .n{{font-size:26px;font-weight:700}}</style></head>
<body><h1>VulnScan-ML — xavfsizlik hisoboti</h1>
<div class="muted">Turi: {e(d['scan_type'])} · Nishon: {e(d['target'])} · Boshlangan: {e(d['started'])} · Tugagan: {e(d['finished'])}</div>
<div class="muted">{stats}</div><div class="cards">{summ}</div>
<table><tr><th>#</th><th>Xavf</th><th>Zaiflik</th><th>Joylashuv</th><th>Dalil</th><th>Ishonch</th><th>Tavsiya</th></tr>
{''.join(rows)}</table></body></html>"""

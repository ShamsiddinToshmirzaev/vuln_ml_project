"""Skan natijalaridan professional PDF hisobot (reportlab bilan)."""
import io

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (HRFlowable, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

SEV_COLOR = {"Critical": colors.HexColor("#b3261e"), "High": colors.HexColor("#d9480f"),
             "Medium": colors.HexColor("#b7950b"), "Low": colors.HexColor("#2f7d32")}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
ACCENT = colors.HexColor("#1f4e8c")


def _esc(s):
    return (str(s or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_pdf(result: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title="VulnScan-ML hisobot")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, textColor=ACCENT, spaceAfter=2)
    sub = ParagraphStyle("sub", parent=ss["Normal"], fontSize=9, textColor=colors.grey)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=ACCENT, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("body", parent=ss["Normal"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=ss["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#333333"))
    mono = ParagraphStyle("mono", parent=ss["Normal"], fontName="Courier", fontSize=7.5, leading=9.5,
                          textColor=colors.HexColor("#444444"))

    el = []
    el.append(Paragraph("VulnScan-ML — Xavfsizlik hisoboti", h1))
    el.append(Paragraph(f"Skan turi: <b>{_esc(result.get('scan_type'))}</b> &nbsp;·&nbsp; "
                        f"Nishon: <b>{_esc(result.get('target'))}</b>", sub))
    el.append(Paragraph(f"Boshlangan: {_esc(result.get('started'))} &nbsp;·&nbsp; "
                        f"Tugagan: {_esc(result.get('finished'))}", sub))
    el.append(Spacer(1, 6))
    el.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cccccc")))
    el.append(Spacer(1, 8))

    findings = sorted(result.get("findings", []), key=lambda f: (SEV_ORDER.get(f.get("severity"), 9), -f.get("confidence", 0)))

    # Jamlanma
    summary = result.get("summary", {})
    el.append(Paragraph("Jamlanma", h2))
    sev_counts = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    srow = [["Jami topilma", str(len(findings))]] + [[k, str(v)] for k, v in summary.items()] + \
           [[f"{k} (xavf)", str(v)] for k, v in sev_counts.items()]
    st = Table(srow, colWidths=[90 * mm, 70 * mm])
    st.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#555555")),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica-Bold")]))
    el.append(st)

    # Topilmalar
    el.append(Paragraph("Topilmalar", h2))
    if not findings:
        el.append(Paragraph("Zaiflik topilmadi.", body))
    for i, f in enumerate(findings, 1):
        sc = SEV_COLOR.get(f.get("severity"), colors.grey)
        head = Table([[Paragraph(f"<b>{i}. {_esc(f.get('title'))}</b>", body),
                       Paragraph(f"<b>{_esc(f.get('severity'))}</b>", ParagraphStyle(
                           "sev", parent=body, textColor=colors.white, alignment=2))]],
                     colWidths=[135 * mm, 25 * mm])
        head.setStyle(TableStyle([("BACKGROUND", (1, 0), (1, 0), sc),
                                  ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#f2f4f8")),
                                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                                  ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        el.append(head)
        rows = [["CWE", _esc(f.get("cwe"))], ["Joylashuv", _esc(f.get("location"))],
                ["Ishonch", f"{f.get('confidence', 0) * 100:.0f}%"], ["Model/usul", _esc(f.get("model"))]]
        det = f.get("details", {}) or {}
        for key in ("tasdiqlash", "injektsiya nuqtasi", "DBMS (aniqlangan)", "sabab (eng ta'sirli belgilar)",
                    "topilgan login", "topilgan parol", "tur", "qiymat"):
            if det.get(key):
                rows.append([_esc(key), _esc(det[key])])
        data = [[Paragraph(f"<b>{_esc(k)}</b>", small), Paragraph(_esc(v), mono if ("Joylashuv" in k or "sabab" in k or "PoC" in k) else small)] for k, v in rows]
        if f.get("evidence"):
            data.append([Paragraph("<b>Dalil</b>", small), Paragraph(_esc(f["evidence"])[:300], mono)])
        for pk, plabel in [("PoC (curl)", "PoC (curl)"), ("Tekshirish (sqlmap)", "sqlmap"),
                           ("PoC (takrorlash)", "PoC")]:
            if det.get(pk):
                data.append([Paragraph(f"<b>{plabel}</b>", small), Paragraph(_esc(det[pk]), mono)])
        if f.get("recommendation"):
            data.append([Paragraph("<b>Tavsiya</b>", small), Paragraph(_esc(f["recommendation"]), small)])
        t = Table(data, colWidths=[32 * mm, 128 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#eeeeee")),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                               ("LEFTPADDING", (0, 0), (-1, -1), 4)]))
        el.append(t)
        el.append(Spacer(1, 8))

    el.append(Spacer(1, 6))
    el.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#dddddd")))
    el.append(Paragraph("VulnScan-ML — ikki mashinali o'qitish modeli asosidagi zaiflik skaneri. "
                        "Hisobot o'quv/test maqsadida.", sub))

    doc.build(el)
    return buf.getvalue()

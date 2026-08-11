"""Render the ShieldCheck audit report to PDF using reportlab (pure Python)."""

from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ACCENT = colors.HexColor("#59d3e8")
INK = colors.HexColor("#d8e2ee")
DIM = colors.HexColor("#8594a7")
FAINT = colors.HexColor("#55627a")
LINE = colors.HexColor("#212b37")
PANEL = colors.HexColor("#11161d")

STATUS_HEX = {
    "pass": "#3ddc97",
    "warn": "#ffb45c",
    "fail": "#ff6b6b",
    "skip": "#6d7a8c",
}
SEVERITY_HEX = {
    "critical": "#ff6b6b",
    "high": "#ffb45c",
    "medium": "#8594a7",
    "low": "#8594a7",
    "info": "#8594a7",
}

FONT = "Helvetica"
FONT_B = "Helvetica-Bold"


def esc(text):
    text = str(text)
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"),
                 ("\u2192", "->"), ("\u2265", ">="), ("\u2264", "<="),
                 ("\u00d7", "x")):
        text = text.replace(a, b)
    return text


def build(data):
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=14 * mm, bottomMargin=16 * mm,
        title="ShieldCheck Security Audit Report",
        author="ShieldCheck",
    )

    s_kicker = ParagraphStyle("kicker", fontName=FONT_B, fontSize=8, textColor=FAINT, leading=10)
    s_title = ParagraphStyle("title", fontName=FONT_B, fontSize=21, textColor=INK, leading=25)
    s_meta = ParagraphStyle("meta", fontName=FONT, fontSize=8.5, textColor=DIM, leading=13)
    s_score = ParagraphStyle("score", fontName=FONT_B, fontSize=28, leading=33)
    s_h2 = ParagraphStyle("h2", fontName=FONT_B, fontSize=11.5, textColor=ACCENT, leading=15, spaceBefore=20, spaceAfter=7)
    s_th = ParagraphStyle("th", fontName=FONT_B, fontSize=8.5, textColor=ACCENT, leading=11)
    s_cell = ParagraphStyle("cell", fontName=FONT, fontSize=8.5, textColor=INK, leading=11.5)
    s_title_cell = ParagraphStyle("titlecell", fontName=FONT_B, fontSize=9, textColor=INK, leading=12)
    s_detail = ParagraphStyle("detail", fontName=FONT, fontSize=8, textColor=DIM, leading=10.5)

    story = []
    story.append(Paragraph("SHIELDCHECK / LOCAL SECURITY AUDIT", s_kicker))
    story.append(Spacer(1, 3))
    story.append(Paragraph("Security Audit Report", s_title))
    story.append(Spacer(1, 6))

    p = data.get("platform", {})
    story.append(Paragraph(
        esc("Generated {ts} on {host} &middot; {os} {release} &middot; {machine} &middot; "
            "Python {py} &middot; scan took {elapsed} seconds").format(
            ts=esc(data.get("generated_at", "")), host=esc(p.get("hostname", "?")),
            os=esc(p.get("system", "?")), release=esc(p.get("release", "")),
            machine=esc(p.get("machine", "?")), py=esc(p.get("python", "?")),
            elapsed=esc(data.get("elapsed_seconds", "?"))),
        s_meta))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.8, color=LINE))
    story.append(Spacer(1, 14))

    score = data.get("score", 0)
    if score >= 90:
        score_hex = ACCENT.hexval().replace("0x", "#")
    elif score >= 75:
        score_hex = STATUS_HEX["pass"]
    elif score >= 60:
        score_hex = STATUS_HEX["warn"]
    else:
        score_hex = STATUS_HEX["fail"]

    s_score.textColor = colors.HexColor(score_hex)
    story.append(Paragraph(
        f"{score} / 100 &nbsp;&nbsp;<font color=\"{score_hex}\">"
        f"<font size=\"12\">{esc(str(data.get('rating', '?'))).upper()}</font></font>", s_score))
    story.append(Spacer(1, 6))

    s = data.get("summary", {})
    labels = ("Pass", "Warn", "Fail", "Skipped")
    keys = ("pass", "warn", "fail", "skip")
    parts = []
    for label, key in zip(labels, keys):
        parts.append(
            f'<font color="{STATUS_HEX[key]}"><b>{s.get(key, 0)}</b></font> {label}')
    story.append(Paragraph(" &nbsp;|&nbsp; ".join(parts), s_meta))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Findings", s_h2))
    rows = [[Paragraph("STATUS", s_th), Paragraph("SEVERITY", s_th),
             Paragraph("CATEGORY", s_th), Paragraph("FINDING", s_th)]]
    for f in data.get("findings", []):
        status = esc(f.get("status", "skip")).upper()
        sev = esc(f.get("severity", "info")).upper()
        cell = Paragraph(esc(f.get("title", "?")), s_title_cell)
        detail = f.get("detail")
        if detail:
            cell = [cell, Paragraph(esc(detail), s_detail)]
        rows.append([
            Paragraph(f'<font color="{STATUS_HEX.get(f.get("status", "skip"), "#8594a7")}"><b>{status}</b></font>', s_cell),
            Paragraph(f'<font color="{SEVERITY_HEX.get(f.get("severity", "info"), "#8594a7")}">{sev}</font>', s_cell),
            Paragraph(esc(f.get("category", "")), s_cell),
            cell,
        ])
    tbl = Table(rows, colWidths=[18 * mm, 18 * mm, 22 * mm, 116 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PANEL),
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.8, color=LINE))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "ShieldCheck is a read-only, heuristic posture check. It does not guarantee that "
        "this machine is free of compromise, and warnings may be false positives for "
        "specific setups. All data was collected locally and never left the machine.", s_meta))

    def footer(canvas, docobj):
        canvas.saveState()
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, 12 * mm, A4[0] - 18 * mm, 12 * mm)
        canvas.setFont(FONT, 7.5)
        canvas.setFillColor(FAINT)
        canvas.drawString(18 * mm, 8 * mm, "ShieldCheck - local security audit")
        canvas.drawRightString(A4[0] - 18 * mm, 8 * mm, f"Page {docobj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    buf.seek(0)
    return buf

"""Investigation report generation (PDF via ReportLab, CSV via Pandas)."""
import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

RISK_COLORS = {"High": colors.HexColor("#d7263d"), "Medium": colors.HexColor("#f4a300"),
               "Low": colors.HexColor("#2a9d8f")}


def build_pdf(case_name, filename, sha256, total, flagged_df, notes, investigator="Investigator") -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm,
                            topMargin=14 * mm, bottomMargin=14 * mm,
                            title="Digital Forensics Investigation Report")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=colors.HexColor("#0b1d3a"), fontSize=22)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0b6e8a"))
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    cell = ParagraphStyle("c", parent=ss["BodyText"], fontSize=7.5, leading=9.5)
    mono = ParagraphStyle("m", parent=body, fontName="Courier", fontSize=8)

    el = [Paragraph("DIGITAL FORENSICS INVESTIGATION REPORT", h1),
          Paragraph("AI-Assisted Digital Forensics System &mdash; Triage Report", body), Spacer(1, 6)]

    counts = flagged_df["risk"].value_counts().to_dict() if len(flagged_df) else {}
    meta = [
        ["Case", case_name, "Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Evidence file", filename, "Investigator", investigator],
        ["Total records", str(total), "Flagged records", str(len(flagged_df))],
        ["High / Medium / Low", f"{counts.get('High', 0)} / {counts.get('Medium', 0)} / {counts.get('Low', 0)}",
         "Hash algorithm", "SHA-256"],
    ]
    t = Table(meta, colWidths=[38 * mm, 90 * mm, 38 * mm, 90 * mm])
    t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5),
                           ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8f1f6")),
                           ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e8f1f6")),
                           ("GRID", (0, 0), (-1, -1), 0.4, colors.grey)]))
    el += [t, Spacer(1, 6), Paragraph("Evidence integrity (SHA-256)", h2), Paragraph(sha256, mono)]

    if notes:
        el += [Paragraph("Preprocessing notes", h2)] + [Paragraph("• " + n, body) for n in notes]

    el += [Paragraph("Flagged records", h2)]
    hdr = ["#", "Timestamp", "User", "Event", "File", "IP", "Risk", "Score", "Detection reasons"]
    data = [hdr]
    for n, (_, r) in enumerate(flagged_df.iterrows(), 1):
        data.append([str(n), str(r["timestamp"])[:19], Paragraph(str(r["user"]), cell),
                     Paragraph(str(r["event_type"]), cell), Paragraph(str(r["filename"]), cell),
                     str(r["ip_address"]), r["risk"], str(int(r["score"])),
                     Paragraph(str(r["reasons"]).replace(" | ", "<br/>"), cell)])
    ft = Table(data, repeatRows=1, colWidths=[8 * mm, 30 * mm, 18 * mm, 28 * mm, 34 * mm, 26 * mm, 14 * mm, 12 * mm, 90 * mm])
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1d3a")),
             ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 7.5),
             ("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f9fb")])]
    for i, (_, r) in enumerate(flagged_df.iterrows(), 1):
        style.append(("TEXTCOLOR", (6, i), (6, i), RISK_COLORS.get(r["risk"], colors.black)))
        style.append(("FONTNAME", (6, i), (6, i), "Helvetica-Bold"))
    ft.setStyle(TableStyle(style))
    el.append(ft)

    el += [Spacer(1, 10), Paragraph("Disclaimer", h2),
           Paragraph("Risk labels are automated triage indicators, not proof of malicious activity. "
                     "Every finding must be verified by a qualified human investigator against the original "
                     "evidence before any conclusion is drawn.", body)]
    doc.build(el)
    return buf.getvalue()


def build_csv(flagged_df) -> bytes:
    cols = ["timestamp", "user", "event_type", "filename", "ip_address", "risk", "score", "reasons"]
    return flagged_df[cols].to_csv(index=False).encode("utf-8")

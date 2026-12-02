"""PDF investigation reports built with ReportLab. All user content is XML-escaped
before it reaches ReportLab's Paragraph markup parser."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _p(text, style):
    return Paragraph(escape(str(text)), style)


def build_scan_report_pdf(detail: dict) -> bytes:
    scan = detail["scan"]
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)
    heading = styles["Heading2"]

    story = [_p("Email Threat Investigation Report", styles["Title"]), Spacer(1, 4 * mm)]

    summary = [
        ["Scan ID", scan["id"]],
        ["Sender", scan["sender"]],
        ["Subject", scan["subject"] or "(none)"],
        ["Received", scan["received_at"]],
        ["Source", scan["source"]],
        ["Classification", str(scan["classification"]).upper()],
        ["Risk score", f"{scan['risk_score']} / 100"],
    ]
    table = Table([[_p(k, body), _p(v, body)] for k, v in summary], colWidths=[40 * mm, 130 * mm])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2f7")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story += [table, Spacer(1, 5 * mm), _p("Analysis findings", heading)]

    if detail["findings"]:
        for f in detail["findings"]:
            story.append(_p(f"[{str(f['severity']).upper()}] {f['category']}: {f['message']}", body))
    else:
        story.append(_p("No findings recorded.", body))

    story.append(_p("Suspicious keywords", heading))
    story.append(_p(", ".join(detail["untrusted_terms"]) or "None detected", body))

    story.append(_p("Spoofing and lookalike matches", heading))
    if detail["spoofed"]:
        for s in detail["spoofed"]:
            story.append(_p(f"{s['mail']} resembles {s['matched_with']} ({s['method']})", body))
    else:
        story.append(_p("No spoofing detected.", body))

    story.append(_p("Attachments", heading))
    if detail.get("attachments"):
        for a in detail["attachments"]:
            story.append(_p(f"[{str(a['risk_level']).upper()}] {a['filename']} ({a['size_bytes']} bytes, "
                            f"sha256 {a['sha256']}): {a['risk_reason']}", small))
    else:
        story.append(_p("No attachments.", body))

    story.append(_p("Extracted URLs and reputation", heading))
    if detail["urls"]:
        rows = [[_p("URL", small), _p("Status", small), _p("Malicious", small),
                 _p("Suspicious", small), _p("Harmless", small)]]
        for u in detail["urls"]:
            rows.append([_p(u["url"], small), _p(u["status"], small), _p(u["malicious"], small),
                         _p(u["suspicious"], small), _p(u["harmless"], small)])
        url_table = Table(rows, colWidths=[90 * mm, 25 * mm, 20 * mm, 22 * mm, 20 * mm], repeatRows=1)
        url_table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7"))]))
        story.append(url_table)
    else:
        story.append(_p("No URLs found in this message.", body))

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title=f"Scan report #{scan['id']}",
                            leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=18 * mm)
    doc.build(story)
    return buffer.getvalue()

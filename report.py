from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from datetime import datetime
from pathlib import Path


def generate_pdf(result):

    output_file = Path(__file__).with_name(
        "PhishGuard_Security_Report.pdf"
    )

    doc = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#1D4ED8"),
        fontSize=24
    )

    elements.append(
        Paragraph("PhishGuard Security Report", title_style)
    )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "URL Security Analysis Report",
            styles["Heading2"]
        )
    )

    elements.append(Spacer(1, 15))

    data = [
        ["Report Date", datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )],
        ["Scanned URL", result.get("url", "")],
        ["Domain", result.get("domain", "")],
        ["Protocol", result.get("protocol", "")],
        ["Risk Score", f"{result.get('score', 0)}/100"],
        ["Risk Level", result.get("risk", "Unknown")]
    ]

    table = Table(data, colWidths=[130, 350])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#DBEAFE")),
        ("TEXTCOLOR", (0, 0), (-1, -1),
         colors.HexColor("#172554")),
        ("GRID", (0, 0), (-1, -1), 0.5,
         colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    elements.append(table)
    elements.append(Spacer(1, 25))

    elements.append(
        Paragraph("Detection Details", styles["Heading2"])
    )

    elements.append(Spacer(1, 10))

    reasons = result.get("reasons", [])

    for reason in reasons:
        elements.append(
            Paragraph("• " + reason, styles["Normal"])
        )
        elements.append(Spacer(1, 6))

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "Disclaimer: This report is based on "
            "heuristic URL indicators. A low-risk result "
            "does not guarantee that a website is safe.",
            styles["Italic"]
        )
    )

    doc.build(elements)

    return str(output_file)
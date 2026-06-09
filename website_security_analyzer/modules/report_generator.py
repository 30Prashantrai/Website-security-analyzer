"""PDF, CSV, and JSON report generation."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .models import Finding


def findings_to_dataframe(findings: list[Finding]) -> pd.DataFrame:
    return pd.DataFrame([finding.to_dict() for finding in findings])


def generate_json_report(target_url: str, findings: list[Finding], risk: dict[str, Any], metrics: dict[str, Any], ai_report: str) -> str:
    payload = {
        "target_url": target_url,
        "scan_completed_at": datetime.now(timezone.utc).isoformat(),
        "passive_only": True,
        "risk": risk,
        "metrics": metrics,
        "findings": [finding.to_dict() for finding in findings],
        "ai_report": ai_report,
    }
    return json.dumps(payload, indent=2)


def generate_csv_report(findings: list[Finding]) -> bytes:
    dataframe = findings_to_dataframe(findings)
    return dataframe.to_csv(index=False).encode("utf-8")


def generate_pdf_report(target_url: str, findings: list[Finding], risk: dict[str, Any], metrics: dict[str, Any], ai_report: str) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=0.5 * inch, leftMargin=0.5 * inch, topMargin=0.5 * inch, bottomMargin=0.5 * inch)
    styles = getSampleStyleSheet()
    story: list[Any] = []
    story.append(Paragraph("Website Security Analyzer AI", styles["Title"]))
    story.append(Paragraph(f"Target: {target_url}", styles["Normal"]))
    story.append(Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", styles["Normal"]))
    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph(f"Overall Risk Score: {risk['score']}/100 ({risk['rating']})", styles["Heading2"]))
    story.append(Paragraph("This report is based only on passive, public-content analysis. No exploit attempts or credential validation were performed.", styles["Normal"]))
    story.append(Spacer(1, 0.2 * inch))

    metric_rows = [["Metric", "Value"]] + [[str(key), str(value)] for key, value in metrics.items()]
    story.append(_table(metric_rows, [2.2 * inch, 4.5 * inch]))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Findings", styles["Heading2"]))
    finding_rows = [["Severity", "Category", "Title", "Recommendation"]]
    for finding in findings[:80]:
        finding_rows.append([finding.severity, finding.category, finding.title, finding.recommendation])
    story.append(_table(finding_rows, [0.85 * inch, 1.25 * inch, 2.0 * inch, 2.8 * inch]))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("AI Security Analyst Summary", styles["Heading2"]))
    for block in ai_report.split("\n\n")[:20]:
        story.append(Paragraph(block.replace("\n", "<br/>"), styles["BodyText"]))
        story.append(Spacer(1, 0.08 * inch))

    doc.build(story)
    return buffer.getvalue()


def _table(rows: list[list[str]], widths: list[float]) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17202a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d5d8dc")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8f9f9")]),
            ]
        )
    )
    return table


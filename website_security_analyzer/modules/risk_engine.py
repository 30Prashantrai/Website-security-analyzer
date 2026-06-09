"""Risk scoring and dashboard-ready aggregation."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .models import Finding, SEVERITIES


SEVERITY_MULTIPLIER = {
    "Critical": 1.4,
    "High": 1.0,
    "Medium": 0.55,
    "Low": 0.25,
    "Informational": 0.05,
}


def calculate_risk(findings: list[Finding]) -> dict[str, Any]:
    raw_score = sum(max(0, finding.weight) * SEVERITY_MULTIPLIER.get(finding.severity, 0.1) for finding in findings)
    score = min(100, round(raw_score))
    if score >= 85:
        rating = "Critical"
    elif score >= 60:
        rating = "High"
    elif score >= 35:
        rating = "Medium"
    elif score >= 10:
        rating = "Low"
    else:
        rating = "Informational"

    severity_counts = Counter(finding.severity for finding in findings)
    category_counts = Counter(finding.category for finding in findings)
    category_score: dict[str, float] = defaultdict(float)
    for finding in findings:
        category_score[finding.category] += finding.weight * SEVERITY_MULTIPLIER.get(finding.severity, 0.1)

    return {
        "score": score,
        "rating": rating,
        "severity_counts": {severity: severity_counts.get(severity, 0) for severity in SEVERITIES},
        "category_counts": dict(category_counts),
        "category_scores": {category: round(value, 1) for category, value in sorted(category_score.items())},
        "trend": {"timestamp_field": "scan_completed_at", "score": score, "rating": rating},
    }


def top_findings(findings: list[Finding], limit: int = 10) -> list[Finding]:
    severity_rank = {severity: index for index, severity in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda item: (severity_rank.get(item.severity, 99), -item.weight, item.title))[:limit]


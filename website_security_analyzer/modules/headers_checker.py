"""Passive HTTP response header checks."""

from __future__ import annotations

from .models import Finding


HEADER_RULES: dict[str, dict[str, str | int]] = {
    "Content-Security-Policy": {
        "severity": "High",
        "weight": 10,
        "description": "A Content Security Policy reduces the impact of injected or untrusted frontend content.",
        "recommendation": "Deploy a restrictive CSP with explicit script, style, connect, frame, and object directives.",
    },
    "Strict-Transport-Security": {
        "severity": "High",
        "weight": 10,
        "description": "HSTS tells browsers to use HTTPS for future visits.",
        "recommendation": "Add Strict-Transport-Security with an appropriate max-age and includeSubDomains after validation.",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "weight": 5,
        "description": "Missing clickjacking protection may allow the site to be framed by another origin.",
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    },
    "X-Content-Type-Options": {
        "severity": "Medium",
        "weight": 5,
        "description": "Browsers may MIME-sniff content when this header is absent.",
        "recommendation": "Set X-Content-Type-Options: nosniff.",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "weight": 3,
        "description": "Referrer data may leak paths or query strings to third-party destinations.",
        "recommendation": "Use a privacy-preserving policy such as strict-origin-when-cross-origin.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "weight": 3,
        "description": "Browser features are not explicitly constrained.",
        "recommendation": "Define a Permissions-Policy that disables features the application does not need.",
    },
    "Cross-Origin-Opener-Policy": {
        "severity": "Low",
        "weight": 2,
        "description": "COOP helps isolate browsing contexts from untrusted origins.",
        "recommendation": "Consider Cross-Origin-Opener-Policy: same-origin for compatible applications.",
    },
    "Cross-Origin-Resource-Policy": {
        "severity": "Low",
        "weight": 2,
        "description": "CORP is not configured for public resources.",
        "recommendation": "Set Cross-Origin-Resource-Policy to same-site or same-origin where appropriate.",
    },
}


def analyze_security_headers(headers: dict[str, str], url: str) -> tuple[list[Finding], list[dict[str, str]]]:
    normalized = {k.lower(): v for k, v in headers.items()}
    findings: list[Finding] = []
    status_rows: list[dict[str, str]] = []

    for header_name, rule in HEADER_RULES.items():
        value = normalized.get(header_name.lower())
        present = bool(value)
        status_rows.append(
            {
                "Header": header_name,
                "Status": "Present" if present else "Missing",
                "Severity": str(rule["severity"]) if not present else "Informational",
                "Value": value or "",
                "Recommendation": str(rule["recommendation"]),
            }
        )
        if not present:
            findings.append(
                Finding(
                    title=f"Missing {header_name}",
                    severity=str(rule["severity"]),
                    category="Security Headers",
                    description=str(rule["description"]),
                    recommendation=str(rule["recommendation"]),
                    evidence="Header was not present in the final HTTP response.",
                    location=url,
                    weight=int(rule["weight"]),
                )
            )

    csp = normalized.get("content-security-policy", "")
    if csp and ("unsafe-inline" in csp or "*" in csp):
        findings.append(
            Finding(
                title="Content Security Policy contains broad allowances",
                severity="Medium",
                category="Security Headers",
                description="The CSP is present but includes broad sources or unsafe inline execution.",
                recommendation="Tighten CSP sources, remove wildcards where possible, and replace unsafe-inline with nonces or hashes.",
                evidence=csp[:300],
                location=url,
                weight=6,
            )
        )

    return findings, status_rows


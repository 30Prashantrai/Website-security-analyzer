"""Passive HTML form security checks."""

from __future__ import annotations

from urllib.parse import urlparse

from .models import Finding, PageResult


def analyze_forms(pages: list[PageResult]) -> tuple[list[Finding], list[dict[str, str]]]:
    findings: list[Finding] = []
    rows: list[dict[str, str]] = []

    for page in pages:
        for form in page.forms:
            action = form.get("action", page.final_url)
            inputs = form.get("inputs", [])
            has_password = any(field.get("type") == "password" for field in inputs)
            password_autocomplete = [field.get("autocomplete", "") for field in inputs if field.get("type") == "password"]
            rows.append(
                {
                    "Page": page.url,
                    "Action": action,
                    "Method": form.get("method", "GET"),
                    "Password Field": "Yes" if has_password else "No",
                    "Input Count": str(len(inputs)),
                }
            )
            if urlparse(action).scheme == "http":
                findings.append(
                    Finding(
                        title="Form submits over insecure HTTP",
                        severity="High" if has_password else "Medium",
                        category="HTML Form Analysis",
                        description="A form action points to plaintext HTTP.",
                        recommendation="Submit all forms over HTTPS.",
                        location=page.url,
                        evidence=action,
                        weight=20 if has_password else 8,
                    )
                )
            if has_password and urlparse(page.final_url).scheme != "https":
                findings.append(
                    Finding(
                        title="Password form displayed over HTTP",
                        severity="High",
                        category="HTML Form Analysis",
                        description="A password field is present on a page not loaded with HTTPS.",
                        recommendation="Serve login and registration pages only over HTTPS.",
                        location=page.url,
                        weight=20,
                    )
                )
            if has_password and not any(value in {"current-password", "new-password"} for value in password_autocomplete):
                findings.append(
                    Finding(
                        title="Password field missing explicit autocomplete policy",
                        severity="Low",
                        category="HTML Form Analysis",
                        description="A password field does not provide a recommended autocomplete value.",
                        recommendation="Use autocomplete=current-password for login or new-password for registration/reset flows.",
                        location=page.url,
                        weight=2,
                    )
                )
            if form.get("method", "GET").upper() == "GET" and has_password:
                findings.append(
                    Finding(
                        title="Password form uses GET method",
                        severity="High",
                        category="HTML Form Analysis",
                        description="Password values may be exposed in URLs, logs, browser history, and referrers.",
                        recommendation="Use POST for credential forms.",
                        location=page.url,
                        weight=25,
                    )
                )

    return findings, rows


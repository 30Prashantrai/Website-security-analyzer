"""JavaScript-specific passive checks."""

from __future__ import annotations

import re

import requests

from .models import Finding, PageResult
from .secret_scanner import scan_text_for_secrets
from .utils import build_session, safe_get, trim


ENDPOINT_PATTERN = re.compile(r"['\"]((?:/api/|/graphql|https?://[^'\"]+/api/)[^'\"]*)['\"]", re.I)
CONSOLE_PATTERN = re.compile(r"\bconsole\.(log|debug|trace|warn)\s*\(", re.I)
DEBUG_PATTERN = re.compile(r"\b(debugger|development mode|react-devtools|__REDUX_DEVTOOLS_EXTENSION__)\b", re.I)
SOURCEMAP_PATTERN = re.compile(r"sourceMappingURL=([^\s*]+)")


def analyze_javascript(pages: list[PageResult], timeout: int = 10, progress_callback=None) -> tuple[list[Finding], list[dict[str, str]]]:
    session = build_session(timeout=timeout)
    script_urls = sorted({script for page in pages for script in page.scripts})[:100]
    findings: list[Finding] = []
    rows: list[dict[str, str]] = []

    for page in pages:
        findings.extend(_analyze_script_text(page.html, page.url, inline=True))

    for script_url in script_urls:
        try:
            response = safe_get(session, script_url)
            content_type = response.headers.get("Content-Type", "")
            text = response.text[:2_000_000]
            rows.append({"URL": script_url, "Status": str(response.status_code), "Bytes": str(len(response.content)), "Content-Type": content_type})
            if progress_callback:
                progress_callback(f"Analyzed JavaScript {script_url} ({response.status_code})")
            if response.status_code == 200:
                findings.extend(scan_text_for_secrets(text, script_url))
                findings.extend(_analyze_script_text(text, script_url, inline=False))
                if script_url.endswith(".map") or SOURCEMAP_PATTERN.search(text):
                    findings.append(
                        Finding(
                            title="Source map reference exposed",
                            severity="Low",
                            category="JavaScript Analysis",
                            description="A JavaScript asset references a source map, which may expose original source paths or comments.",
                            recommendation="Avoid publishing source maps for sensitive production applications, or restrict access.",
                            location=script_url,
                            weight=3,
                        )
                    )
        except requests.RequestException as exc:
            rows.append({"URL": script_url, "Status": "Error", "Bytes": "0", "Content-Type": str(exc)})

    return findings, rows


def _analyze_script_text(text: str, source_url: str, *, inline: bool) -> list[Finding]:
    findings: list[Finding] = []
    target = text[:2_000_000]
    findings.extend(scan_text_for_secrets(target, source_url))

    for match in ENDPOINT_PATTERN.finditer(target):
        endpoint = match.group(1)
        severity = "Medium" if "internal" in endpoint.lower() or "admin" in endpoint.lower() else "Informational"
        findings.append(
            Finding(
                title="Frontend endpoint reference discovered",
                severity=severity,
                category="JavaScript Analysis",
                description="A frontend script references an API or service endpoint.",
                recommendation="Ensure endpoint authorization is enforced server-side and avoid exposing internal-only routes.",
                evidence=trim(endpoint),
                location=source_url,
                confidence=0.65,
                weight=4 if severity == "Medium" else 1,
            )
        )
    if CONSOLE_PATTERN.search(target):
        findings.append(
            Finding(
                title="Console logging present in frontend JavaScript",
                severity="Low",
                category="JavaScript Analysis",
                description="Debug logging is present in public JavaScript.",
                recommendation="Remove verbose logs from production builds, especially logs containing user or system data.",
                location=source_url,
                weight=2,
            )
        )
    if DEBUG_PATTERN.search(target):
        findings.append(
            Finding(
                title="Debug or development marker detected",
                severity="Medium",
                category="JavaScript Analysis",
                description="Development or debugging markers were found in public JavaScript.",
                recommendation="Deploy production builds and remove debug-only code paths.",
                location=source_url,
                weight=6,
            )
        )
    if inline and re.search(r"<script(?![^>]+src=)[^>]*>[^<]{200,}</script>", target, re.I | re.S):
        findings.append(
            Finding(
                title="Large inline script block detected",
                severity="Low",
                category="JavaScript Analysis",
                description="The page contains a sizeable inline script block.",
                recommendation="Move scripts to external bundled assets and use CSP nonces or hashes when inline scripts are required.",
                location=source_url,
                weight=2,
            )
        )
    return findings


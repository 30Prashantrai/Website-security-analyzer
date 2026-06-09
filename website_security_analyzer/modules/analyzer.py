"""End-to-end passive website security analysis orchestration."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

import requests

from .ai_analyzer import generate_ai_report
from .cookie_checker import analyze_cookies
from .crawler import PassiveCrawler
from .disclosure_checker import analyze_disclosures
from .form_analyzer import analyze_forms
from .headers_checker import analyze_security_headers
from .health_checker import analyze_site_health
from .js_analyzer import analyze_javascript
from .models import Finding
from .risk_engine import calculate_risk
from .ssl_checker import analyze_ssl
from .utils import is_valid_url, normalize_url


ProgressCallback = Callable[[str], None]


def run_passive_analysis(
    raw_url: str,
    *,
    max_pages: int = 50,
    timeout: int = 10,
    ai_provider: str = "none",
    progress_callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    def log(message: str) -> None:
        if progress_callback:
            progress_callback(message)

    target_url = normalize_url(raw_url)
    if not is_valid_url(target_url):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")

    log(f"Normalized target URL: {target_url}")
    crawler = PassiveCrawler(target_url, max_pages=max_pages, timeout=timeout)
    reachable, reachability_message = crawler.validate_reachability()
    log(reachability_message)
    if not reachable:
        raise ValueError(reachability_message)

    log("Starting bounded passive crawl.")
    pages, crawler_findings, crawl_metrics = crawler.crawl(progress_callback=log)
    if not pages:
        raise ValueError("No pages could be fetched from the target.")

    homepage = pages[0]
    findings: list[Finding] = []
    findings.extend(crawler_findings)

    log("Inspecting security headers.")
    header_findings, header_rows = analyze_security_headers(homepage.headers, homepage.final_url)
    findings.extend(header_findings)

    log("Inspecting TLS certificate metadata.")
    ssl_findings, ssl_result = analyze_ssl(homepage.final_url, timeout=timeout)
    findings.extend(ssl_findings)

    log("Checking cookie security attributes.")
    set_cookie_headers = _collect_set_cookie_headers(homepage.headers)
    cookie_findings, cookie_rows = analyze_cookies(set_cookie_headers, homepage.final_url, homepage.final_url.startswith("https://"))
    findings.extend(cookie_findings)

    log("Checking public disclosure indicators.")
    findings.extend(analyze_disclosures(pages))

    log("Analyzing HTML forms.")
    form_findings, form_rows = analyze_forms(pages)
    findings.extend(form_findings)

    log("Checking SEO and public health signals.")
    health_findings, health_metrics = analyze_site_health(homepage.final_url, pages, timeout=timeout)
    findings.extend(health_findings)

    log("Analyzing JavaScript and frontend content for exposed secrets.")
    js_findings, js_rows = analyze_javascript(pages, timeout=timeout, progress_callback=log)
    findings.extend(js_findings)

    risk = calculate_risk(findings)
    metrics = {
        **crawl_metrics,
        **health_metrics,
        "target_url": target_url,
        "final_url": homepage.final_url,
        "scan_completed_at": datetime.now(timezone.utc).isoformat(),
        "passive_only": True,
    }

    log("Generating analyst summary.")
    try:
        ai_report = generate_ai_report(ai_provider, homepage.final_url, findings, risk, metrics)
    except requests.RequestException as exc:
        ai_report = f"AI provider request failed: {exc}"

    log("Analysis complete.")
    return {
        "target_url": target_url,
        "final_url": homepage.final_url,
        "pages": pages,
        "findings": findings,
        "risk": risk,
        "metrics": metrics,
        "header_rows": header_rows,
        "cookie_rows": cookie_rows,
        "form_rows": form_rows,
        "js_rows": js_rows,
        "ssl": ssl_result,
        "ai_report": ai_report,
    }


def _collect_set_cookie_headers(headers: dict[str, str]) -> list[str]:
    values: list[str] = []
    for key, value in headers.items():
        if key.lower() == "set-cookie":
            # requests combines repeated Set-Cookie headers in many contexts.
            values.extend(part.strip() for part in value.split(", ") if "=" in part)
    return values


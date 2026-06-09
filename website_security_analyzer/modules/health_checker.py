"""SEO and website health checks for public resources."""

from __future__ import annotations

import requests

from .models import Finding, PageResult
from .utils import absolute_url, build_session, safe_get


def analyze_site_health(base_url: str, pages: list[PageResult], timeout: int = 10) -> tuple[list[Finding], dict[str, str | int]]:
    session = build_session(timeout=timeout)
    findings: list[Finding] = []
    homepage = pages[0] if pages else None
    asset_count = len({asset for page in pages for asset in [*page.scripts, *page.stylesheets]})
    metrics: dict[str, str | int] = {
        "page_title": homepage.title if homepage else "",
        "meta_description": homepage.meta_description if homepage else "",
        "response_time_ms": homepage.elapsed_ms if homepage else 0,
        "redirect_count": max((len(page.redirect_chain) - 1 for page in pages), default=0),
        "page_size_bytes": len(homepage.html.encode("utf-8")) if homepage else 0,
        "asset_count": asset_count,
        "robots_txt": "Not checked",
        "sitemap_xml": "Not checked",
    }

    for path, label in (("/robots.txt", "robots_txt"), ("/sitemap.xml", "sitemap_xml")):
        target = absolute_url(base_url, path)
        if not target:
            continue
        try:
            response = safe_get(session, target)
            metrics[label] = f"HTTP {response.status_code}"
            if response.status_code == 404:
                findings.append(
                    Finding(
                        title=f"{path} not found",
                        severity="Informational",
                        category="SEO and Health",
                        description=f"{path} was not found.",
                        recommendation=f"Publish {path} if search indexing policy or sitemap discovery is needed.",
                        location=target,
                        weight=1,
                    )
                )
        except requests.RequestException as exc:
            metrics[label] = f"Error: {exc}"

    if homepage:
        if homepage.elapsed_ms > 3000:
            findings.append(
                Finding(
                    title="Slow homepage response",
                    severity="Low",
                    category="SEO and Health",
                    description="The homepage response time exceeded three seconds from the analyzer.",
                    recommendation="Review hosting, caching, compression, and backend latency.",
                    evidence=f"{homepage.elapsed_ms} ms",
                    location=homepage.url,
                    weight=3,
                )
            )
        if metrics["page_size_bytes"] and int(metrics["page_size_bytes"]) > 2_000_000:
            findings.append(
                Finding(
                    title="Large homepage HTML payload",
                    severity="Low",
                    category="SEO and Health",
                    description="The homepage HTML is large and may affect performance.",
                    recommendation="Reduce server-rendered payload size and defer non-critical content.",
                    evidence=f"{metrics['page_size_bytes']} bytes",
                    location=homepage.url,
                    weight=2,
                )
            )
    return findings, metrics


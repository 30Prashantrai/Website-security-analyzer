"""Bounded passive crawler for public website content."""

from __future__ import annotations

import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from .models import Finding, PageResult
from .utils import absolute_url, build_session, resolve_hostname, safe_get, same_site


class PassiveCrawler:
    def __init__(self, base_url: str, max_pages: int = 50, timeout: int = 10) -> None:
        self.base_url = base_url
        self.max_pages = max(1, min(max_pages, 50))
        self.session = build_session(timeout=timeout)
        self.timeout = timeout

    def validate_reachability(self) -> tuple[bool, str]:
        ok, message = resolve_hostname(self.base_url)
        if not ok:
            return False, message
        try:
            response = safe_get(self.session, self.base_url, stream=True)
            response.close()
            if response.status_code >= 500:
                return False, f"Server returned HTTP {response.status_code}"
            return True, f"Reachable with HTTP {response.status_code}"
        except requests.exceptions.SSLError as exc:
            return False, f"SSL error: {exc}"
        except requests.exceptions.Timeout:
            return False, "Request timed out"
        except requests.RequestException as exc:
            return False, f"Request failed: {exc}"

    def fetch_page(self, url: str) -> PageResult:
        started = time.perf_counter()
        try:
            response = safe_get(self.session, url)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            content_type = response.headers.get("Content-Type", "")
            html = response.text if "text/html" in content_type.lower() else ""
            soup = BeautifulSoup(html, "html.parser") if html else BeautifulSoup("", "html.parser")
            title = soup.title.get_text(strip=True) if soup.title else ""
            meta = soup.find("meta", attrs={"name": "description"})
            canonical = soup.find("link", rel=lambda value: value and "canonical" in value)
            final_url = response.url
            result = PageResult(
                url=url,
                status_code=response.status_code,
                final_url=final_url,
                content_type=content_type,
                elapsed_ms=elapsed_ms,
                title=title,
                meta_description=meta.get("content", "").strip() if meta else "",
                canonical=canonical.get("href", "").strip() if canonical else "",
                html=html,
                headers=dict(response.headers),
                redirect_chain=[r.url for r in response.history] + [response.url],
            )
            for tag in soup.find_all("a", href=True):
                found = absolute_url(final_url, tag.get("href"))
                if found:
                    result.links.append(found)
            for tag in soup.find_all("script", src=True):
                found = absolute_url(final_url, tag.get("src"))
                if found:
                    result.scripts.append(found)
            for tag in soup.find_all("link", href=True):
                rel = " ".join(tag.get("rel", [])).lower() if tag.get("rel") else ""
                if "stylesheet" in rel:
                    found = absolute_url(final_url, tag.get("href"))
                    if found:
                        result.stylesheets.append(found)
            for form in soup.find_all("form"):
                result.forms.append(
                    {
                        "action": absolute_url(final_url, form.get("action")) or final_url,
                        "method": (form.get("method") or "get").upper(),
                        "inputs": [
                            {
                                "type": (field.get("type") or "text").lower(),
                                "name": field.get("name") or "",
                                "autocomplete": field.get("autocomplete") or "",
                            }
                            for field in form.find_all(["input", "textarea", "select"])
                        ],
                    }
                )
            return result
        except requests.exceptions.Timeout:
            return PageResult(url=url, status_code=None, final_url=url, content_type="", elapsed_ms=0, error="Timeout")
        except requests.RequestException as exc:
            return PageResult(url=url, status_code=None, final_url=url, content_type="", elapsed_ms=0, error=str(exc))

    def crawl(self, progress_callback=None) -> tuple[list[PageResult], list[Finding], dict[str, int]]:
        visited: set[str] = set()
        queued: set[str] = {self.base_url}
        queue: deque[str] = deque([self.base_url])
        results: list[PageResult] = []
        findings: list[Finding] = []

        while queue and len(visited) < self.max_pages:
            batch: list[str] = []
            while queue and len(batch) < 8 and len(visited) + len(batch) < self.max_pages:
                url = queue.popleft()
                if url not in visited:
                    batch.append(url)
                    visited.add(url)
            with ThreadPoolExecutor(max_workers=min(8, len(batch) or 1)) as executor:
                futures = {executor.submit(self.fetch_page, url): url for url in batch}
                for future in as_completed(futures):
                    page = future.result()
                    results.append(page)
                    if progress_callback:
                        progress_callback(f"Fetched {page.url} ({page.status_code or page.error})")
                    if page.error:
                        findings.append(
                            Finding(
                                title="Page fetch failed",
                                severity="Low",
                                category="Website Health",
                                description="A public page could not be fetched during passive crawling.",
                                recommendation="Review availability, redirects, and bot filtering for public pages.",
                                evidence=page.error,
                                location=page.url,
                                weight=2,
                            )
                        )
                    for link in page.links:
                        if same_site(self.base_url, link) and link not in visited and link not in queued:
                            queued.add(link)
                            queue.append(link)

        findings.extend(self._health_findings(results))
        metrics = {
            "pages_crawled": len(results),
            "unique_links": len({link for page in results for link in page.links}),
            "scripts": len({script for page in results for script in page.scripts}),
            "stylesheets": len({css for page in results for css in page.stylesheets}),
            "forms": sum(len(page.forms) for page in results),
        }
        return results, findings, metrics

    def _health_findings(self, pages: list[PageResult]) -> list[Finding]:
        findings: list[Finding] = []
        title_counter = Counter(page.title for page in pages if page.title)
        for page in pages:
            if page.status_code == 404:
                findings.append(
                    Finding(
                        title="Broken internal page detected",
                        severity="Medium",
                        category="Website Health",
                        description="An internal URL returned HTTP 404.",
                        recommendation="Fix or remove broken internal links.",
                        location=page.url,
                        weight=5,
                    )
                )
            if len(page.redirect_chain) > 4:
                findings.append(
                    Finding(
                        title="Long redirect chain detected",
                        severity="Low",
                        category="Website Health",
                        description="The page required multiple redirects before reaching the final URL.",
                        recommendation="Reduce redirects to improve reliability and performance.",
                        evidence=" -> ".join(page.redirect_chain[:6]),
                        location=page.url,
                        weight=2,
                    )
                )
            if not page.title and page.status_code and page.status_code < 400:
                findings.append(
                    Finding(
                        title="Missing page title",
                        severity="Low",
                        category="SEO and Health",
                        description="A crawled HTML page does not define a title.",
                        recommendation="Add a concise, unique title to each important page.",
                        location=page.url,
                        weight=2,
                    )
                )
            if not page.meta_description and "text/html" in page.content_type.lower():
                findings.append(
                    Finding(
                        title="Missing meta description",
                        severity="Informational",
                        category="SEO and Health",
                        description="A crawled page lacks a meta description.",
                        recommendation="Add a helpful meta description for search and sharing previews.",
                        location=page.url,
                        weight=1,
                    )
                )
            if not page.canonical and "text/html" in page.content_type.lower():
                findings.append(
                    Finding(
                        title="Missing canonical tag",
                        severity="Informational",
                        category="SEO and Health",
                        description="A crawled page lacks a canonical link tag.",
                        recommendation="Add canonical URLs to reduce duplicate content ambiguity.",
                        location=page.url,
                        weight=1,
                    )
                )
            if page.title and title_counter[page.title] > 1:
                findings.append(
                    Finding(
                        title="Duplicate page title",
                        severity="Informational",
                        category="SEO and Health",
                        description="Multiple crawled pages share the same title.",
                        recommendation="Use unique titles for important pages.",
                        evidence=page.title,
                        location=page.url,
                        weight=1,
                    )
                )
        return findings


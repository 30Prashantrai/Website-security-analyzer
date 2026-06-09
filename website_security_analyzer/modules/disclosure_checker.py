"""Information disclosure checks for public responses."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment

from .models import Finding, PageResult
from .utils import trim


VERSION_PATTERN = re.compile(r"\b(?:Apache|nginx|OpenResty|PHP|Laravel|Express|Django|Flask|React|Vue|Angular|jQuery)[/\s-]v?(\d+(?:\.\d+){0,3})", re.I)
DIRECTORY_LISTING_PATTERN = re.compile(r"<title>Index of /|Parent Directory|Directory Listing For", re.I)
FRAMEWORK_HEADERS = ("x-powered-by", "x-aspnet-version", "x-generator", "server", "via")


def analyze_disclosures(pages: list[PageResult]) -> list[Finding]:
    findings: list[Finding] = []
    for page in pages:
        lower_headers = {k.lower(): v for k, v in page.headers.items()}
        for header in FRAMEWORK_HEADERS:
            value = lower_headers.get(header)
            if value:
                severity = "Medium" if VERSION_PATTERN.search(value) else "Low"
                findings.append(
                    Finding(
                        title=f"{header} header discloses technology",
                        severity=severity,
                        category="Information Disclosure",
                        description="A response header reveals server, framework, or intermediary technology.",
                        recommendation="Remove or minimize technology-identifying headers where practical.",
                        evidence=f"{header}: {value}",
                        location=page.url,
                        weight=6 if severity == "Medium" else 3,
                    )
                )
        if DIRECTORY_LISTING_PATTERN.search(page.html):
            findings.append(
                Finding(
                    title="Directory listing indicator detected",
                    severity="High",
                    category="Information Disclosure",
                    description="The page appears to expose a directory index.",
                    recommendation="Disable directory listing and publish only intended files.",
                    location=page.url,
                    weight=18,
                )
            )
        if VERSION_PATTERN.search(page.html):
            findings.append(
                Finding(
                    title="Version disclosure found in page content",
                    severity="Medium",
                    category="Information Disclosure",
                    description="Public HTML contains software/version identifiers.",
                    recommendation="Avoid exposing precise framework or server versions in public pages.",
                    evidence=trim(VERSION_PATTERN.search(page.html).group(0)),  # type: ignore[union-attr]
                    location=page.url,
                    weight=5,
                )
            )
        if page.html:
            soup = BeautifulSoup(page.html, "html.parser")
            for comment in soup.find_all(string=lambda text: isinstance(text, Comment))[:10]:
                text = trim(str(comment), 180)
                if any(word in text.lower() for word in ("todo", "fixme", "password", "secret", "internal", "debug")):
                    findings.append(
                        Finding(
                            title="Sensitive-looking HTML comment found",
                            severity="Medium",
                            category="Information Disclosure",
                            description="An HTML comment includes development or sensitive keywords.",
                            recommendation="Remove internal comments from production HTML.",
                            evidence=text,
                            location=page.url,
                            confidence=0.7,
                            weight=6,
                        )
                    )
    return findings


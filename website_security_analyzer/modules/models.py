"""Shared data structures for passive website security analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


@dataclass(slots=True)
class Finding:
    title: str
    severity: str
    category: str
    description: str
    recommendation: str
    evidence: str = ""
    location: str = ""
    confidence: float = 1.0
    weight: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["confidence"] = round(max(0.0, min(1.0, self.confidence)), 2)
        return data


@dataclass(slots=True)
class PageResult:
    url: str
    status_code: int | None
    final_url: str
    content_type: str
    elapsed_ms: int
    title: str = ""
    meta_description: str = ""
    canonical: str = ""
    html: str = ""
    error: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("html", None)
        return data


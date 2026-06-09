"""Utility helpers used by the passive analyzer."""

from __future__ import annotations

import hashlib
import logging
import socket
from collections.abc import Iterable
from urllib.parse import urljoin, urlparse, urlunparse

import requests
import validators
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

LOGGER_NAME = "website_security_analyzer"


def get_logger(name: str = LOGGER_NAME) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s - %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


def normalize_url(raw_url: str) -> str:
    raw_url = raw_url.strip()
    if not raw_url:
        return raw_url
    if not raw_url.startswith(("http://", "https://")):
        raw_url = f"https://{raw_url}"
    parsed = urlparse(raw_url)
    path = parsed.path or "/"
    return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), path, "", parsed.query, ""))


def is_valid_url(url: str) -> bool:
    return bool(validators.url(url)) and urlparse(url).scheme in {"http", "https"}


def resolve_hostname(url: str) -> tuple[bool, str]:
    host = urlparse(url).hostname
    if not host:
        return False, "Missing hostname"
    try:
        socket.gethostbyname(host)
        return True, "DNS resolved"
    except socket.gaierror as exc:
        return False, f"DNS resolution failed: {exc}"


def same_site(url: str, candidate: str) -> bool:
    return urlparse(url).hostname == urlparse(candidate).hostname


def absolute_url(base_url: str, href: str | None) -> str | None:
    if not href:
        return None
    href = href.strip()
    if href.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
        return None
    joined = urljoin(base_url, href)
    parsed = urlparse(joined)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, ""))


def build_session(timeout: int = 10) -> requests.Session:
    session = requests.Session()
    retries = Retry(
        total=2,
        connect=2,
        read=2,
        redirect=3,
        backoff_factor=0.4,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET", "HEAD"),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retries, pool_connections=20, pool_maxsize=20)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update(
        {
            "User-Agent": "WebsiteSecurityAnalyzerAI/1.0 passive-security-audit",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
    )
    session.request_timeout = timeout  # type: ignore[attr-defined]
    return session


def safe_get(session: requests.Session, url: str, *, stream: bool = False) -> requests.Response:
    timeout = getattr(session, "request_timeout", 10)
    return session.get(url, timeout=timeout, allow_redirects=True, verify=True, stream=stream)


def stable_id(parts: Iterable[str]) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:16]


def trim(value: str, limit: int = 240) -> str:
    clean = " ".join(value.split())
    return clean if len(clean) <= limit else f"{clean[: limit - 3]}..."


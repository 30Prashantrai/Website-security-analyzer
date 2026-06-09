"""Passive frontend secret exposure detection.

The scanner identifies likely sensitive values in public content. It never
validates, authenticates with, or otherwise uses discovered credentials.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .models import Finding
from .utils import trim


@dataclass(frozen=True, slots=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: str
    confidence: float
    weight: int
    recommendation: str


PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "High", 0.95, 25, "Rotate the key and remove it from frontend code."),
    SecretPattern("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Medium", 0.85, 12, "Restrict the key by HTTP referrer, API scope, and quota; move sensitive use server-side."),
    SecretPattern("Firebase Config", re.compile(r"firebaseConfig\s*=\s*\{[^}]{20,}\}", re.I | re.S), "Low", 0.65, 4, "Review Firebase rules and ensure public configuration cannot access private data."),
    SecretPattern("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "High", 0.9, 25, "Revoke exposed tokens and ensure tokens are not embedded in public assets."),
    SecretPattern("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I), "Critical", 0.98, 35, "Immediately revoke and replace the private key."),
    SecretPattern("Database Connection String", re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\\s'\"<>]+", re.I), "High", 0.9, 30, "Rotate credentials and keep database connection strings server-side only."),
    SecretPattern("SMTP Credentials", re.compile(r"\b(?:smtp_pass|smtp_password|mail_password)\s*[:=]\s*['\"][^'\"]{6,}['\"]", re.I), "High", 0.85, 25, "Rotate SMTP credentials and remove them from public code."),
    SecretPattern("Hardcoded Password", re.compile(r"\b(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", re.I), "High", 0.8, 30, "Remove hardcoded passwords, rotate them, and use server-side secret management."),
    SecretPattern("Generic API Token", re.compile(r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*['\"]([^'\"]{16,})['\"]", re.I), "High", 0.78, 22, "Rotate the value if sensitive and move it to server-side configuration."),
    SecretPattern("Azure Storage Key", re.compile(r"\bDefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}", re.I), "High", 0.9, 30, "Rotate the storage key and move storage access behind a backend service."),
    SecretPattern("Environment Variable", re.compile(r"\b(?:NEXT_PUBLIC_|REACT_APP_|VITE_)[A-Z0-9_]{4,}\s*[:=]\s*['\"]?[^'\"\s,;]{8,}", re.I), "Low", 0.55, 3, "Review public environment variables and ensure they contain no secrets."),
    SecretPattern("Internal Endpoint", re.compile(r"\bhttps?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[0-1])\.\d+\.\d+)[^\\s'\"<>]*", re.I), "Medium", 0.75, 8, "Remove internal endpoint references from public frontend assets."),
)

SENSITIVE_WORDS = re.compile(r"(secret|token|password|passwd|private|credential|connection|string|apikey|api_key)", re.I)
HIGH_ENTROPY_VALUE = re.compile(r"['\"]([A-Za-z0-9_\-+/=]{24,})['\"]")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())


def scan_text_for_secrets(content: str, source_url: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for line_no, line in enumerate(lines, start=1):
        if len(line) > 5000:
            line = line[:5000]
        for pattern in PATTERNS:
            for match in pattern.regex.finditer(line):
                evidence = trim(match.group(0), 180)
                findings.append(
                    Finding(
                        title=f"{pattern.name} exposed in public content",
                        severity=pattern.severity,
                        category="Frontend Secret Exposure",
                        description=f"A value matching {pattern.name} was found in publicly accessible frontend content.",
                        recommendation=pattern.recommendation,
                        evidence=evidence,
                        location=f"{source_url}:L{line_no}",
                        confidence=pattern.confidence,
                        weight=pattern.weight,
                    )
                )
        if SENSITIVE_WORDS.search(line):
            for match in HIGH_ENTROPY_VALUE.finditer(line):
                value = match.group(1)
                entropy = shannon_entropy(value)
                if entropy >= 4.1:
                    findings.append(
                        Finding(
                            title="High-entropy value near sensitive keyword",
                            severity="Medium",
                            category="Frontend Secret Exposure",
                            description="A high-entropy string appears near a sensitive variable name.",
                            recommendation="Review whether this value is sensitive. Rotate and remove it if it grants access.",
                            evidence=trim(line, 180),
                            location=f"{source_url}:L{line_no}",
                            confidence=min(0.95, entropy / 6),
                            weight=10,
                        )
                    )
    return findings


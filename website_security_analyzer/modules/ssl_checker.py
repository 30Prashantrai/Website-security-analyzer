"""TLS certificate inspection without active attack testing."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from .models import Finding


def _name_matches(hostname: str, cert: dict) -> bool:
    try:
        ssl.match_hostname(cert, hostname)
        return True
    except Exception:
        return False


def analyze_ssl(url: str, timeout: int = 8) -> tuple[list[Finding], dict[str, str | int | bool]]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    result: dict[str, str | int | bool] = {
        "https_enabled": parsed.scheme == "https",
        "host": host,
        "status": "Not checked",
    }
    findings: list[Finding] = []

    if parsed.scheme != "https":
        result["status"] = "HTTP only"
        findings.append(
            Finding(
                title="HTTPS is not enabled for the submitted URL",
                severity="High",
                category="SSL/TLS",
                description="The analyzed URL uses plaintext HTTP.",
                recommendation="Redirect all traffic to HTTPS and deploy a valid TLS certificate.",
                location=url,
                weight=15,
            )
        )
        return findings, result

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
    except ssl.SSLCertVerificationError as exc:
        result["status"] = f"Certificate verification failed: {exc}"
        findings.append(
            Finding(
                title="TLS certificate verification failed",
                severity="High",
                category="SSL/TLS",
                description="The certificate could not be verified by the default trust store.",
                recommendation="Install a certificate from a trusted CA and verify hostname coverage.",
                evidence=str(exc),
                location=url,
                weight=20,
            )
        )
        return findings, result
    except Exception as exc:
        result["status"] = f"TLS inspection failed: {exc}"
        findings.append(
            Finding(
                title="TLS certificate inspection failed",
                severity="Medium",
                category="SSL/TLS",
                description="The analyzer could not complete a TLS handshake inspection.",
                recommendation="Confirm that HTTPS is reachable and certificate chains are correctly configured.",
                evidence=str(exc),
                location=url,
                weight=8,
            )
        )
        return findings, result

    not_after = cert.get("notAfter", "")
    not_before = cert.get("notBefore", "")
    issuer = ", ".join("=".join(attr) for rdn in cert.get("issuer", []) for attr in rdn)
    subject = ", ".join("=".join(attr) for rdn in cert.get("subject", []) for attr in rdn)
    expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    remaining_days = (expires_at - datetime.now(timezone.utc)).days
    domain_match = _name_matches(host, cert)

    result.update(
        {
            "status": "Valid",
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before,
            "expiration_date": expires_at.isoformat(),
            "remaining_days": remaining_days,
            "domain_match": domain_match,
            "cipher": str(cipher),
            "self_signed": issuer == subject,
        }
    )

    if remaining_days < 0:
        findings.append(
            Finding(
                title="TLS certificate is expired",
                severity="High",
                category="SSL/TLS",
                description="The certificate expiration date is in the past.",
                recommendation="Renew and deploy a valid certificate immediately.",
                evidence=f"Expired {abs(remaining_days)} days ago",
                location=url,
                weight=20,
            )
        )
    elif remaining_days <= 30:
        findings.append(
            Finding(
                title="TLS certificate expires soon",
                severity="Medium",
                category="SSL/TLS",
                description="The certificate is nearing expiration.",
                recommendation="Renew the certificate before it expires.",
                evidence=f"{remaining_days} days remaining",
                location=url,
                weight=8,
            )
        )
    if not domain_match:
        findings.append(
            Finding(
                title="TLS certificate hostname mismatch",
                severity="High",
                category="SSL/TLS",
                description="The certificate does not match the requested hostname.",
                recommendation="Issue a certificate that includes the analyzed hostname in SAN entries.",
                location=url,
                weight=20,
            )
        )
    if result["self_signed"]:
        findings.append(
            Finding(
                title="TLS certificate appears self-signed",
                severity="High",
                category="SSL/TLS",
                description="Issuer and subject are identical.",
                recommendation="Use a trusted public certificate authority for production websites.",
                location=url,
                weight=20,
            )
        )

    return findings, result


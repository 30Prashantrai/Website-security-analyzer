"""Cookie attribute checks from public HTTP responses."""

from __future__ import annotations

from http.cookies import SimpleCookie

from .models import Finding


def analyze_cookies(set_cookie_headers: list[str], url: str, is_https: bool) -> tuple[list[Finding], list[dict[str, str]]]:
    findings: list[Finding] = []
    rows: list[dict[str, str]] = []

    for header in set_cookie_headers:
        cookie = SimpleCookie()
        try:
            cookie.load(header)
        except Exception:
            continue
        for name, morsel in cookie.items():
            secure = bool(morsel["secure"])
            httponly = bool(morsel["httponly"])
            samesite = morsel["samesite"] or ""
            rows.append(
                {
                    "Cookie": name,
                    "Secure": "Yes" if secure else "No",
                    "HttpOnly": "Yes" if httponly else "No",
                    "SameSite": samesite or "Missing",
                }
            )
            if is_https and not secure:
                findings.append(
                    Finding(
                        title=f"Cookie '{name}' missing Secure flag",
                        severity="Medium",
                        category="Cookie Security",
                        description="A cookie delivered over HTTPS lacks the Secure attribute.",
                        recommendation="Set the Secure flag on cookies that should only be sent over HTTPS.",
                        evidence=header[:240],
                        location=url,
                        weight=5,
                    )
                )
            if not httponly:
                findings.append(
                    Finding(
                        title=f"Cookie '{name}' missing HttpOnly flag",
                        severity="Medium",
                        category="Cookie Security",
                        description="JavaScript can read this cookie if client-side script execution is compromised.",
                        recommendation="Set HttpOnly on session and sensitive cookies.",
                        evidence=header[:240],
                        location=url,
                        weight=5,
                    )
                )
            if not samesite:
                findings.append(
                    Finding(
                        title=f"Cookie '{name}' missing SameSite attribute",
                        severity="Low",
                        category="Cookie Security",
                        description="SameSite is not explicitly configured.",
                        recommendation="Set SameSite=Lax or SameSite=Strict unless cross-site use is required.",
                        evidence=header[:240],
                        location=url,
                        weight=3,
                    )
                )

    return findings, rows


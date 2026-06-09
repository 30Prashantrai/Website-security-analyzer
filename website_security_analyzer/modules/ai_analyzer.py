"""Optional AI-powered security analyst summaries."""

from __future__ import annotations

import json
import os
from typing import Any

import requests

from .models import Finding
from .risk_engine import top_findings


SYSTEM_PROMPT = """You are a defensive website security analyst. Summarize only passive findings from public content. Do not suggest exploitation, credential validation, brute force, SQL injection, XSS testing, port scanning, or unauthorized access. Provide practical remediation guidance for website owners."""


def build_ai_context(target_url: str, findings: list[Finding], risk: dict[str, Any], metrics: dict[str, Any]) -> str:
    compact_findings = [finding.to_dict() for finding in top_findings(findings, limit=20)]
    return json.dumps(
        {
            "target_url": target_url,
            "risk": risk,
            "metrics": metrics,
            "top_findings": compact_findings,
            "required_sections": [
                "Executive Summary",
                "Technical Findings",
                "Business Impact",
                "Attack Surface Summary",
                "Remediation Plan",
                "Priority Ranking",
                "Security Improvement Roadmap",
                "Technical and non-technical explanation",
            ],
        },
        indent=2,
    )


def generate_ai_report(provider: str, target_url: str, findings: list[Finding], risk: dict[str, Any], metrics: dict[str, Any]) -> str:
    provider = provider.lower().strip()
    context = build_ai_context(target_url, findings, risk, metrics)
    prompt = f"{SYSTEM_PROMPT}\n\nAnalyze this passive scan result and produce a structured report:\n{context}"
    if provider in {"none", ""}:
        return offline_summary(target_url, findings, risk)
    if provider == "openai":
        return _openai(prompt)
    if provider == "gemini":
        return _gemini(prompt)
    if provider == "openrouter":
        return _openrouter(prompt)
    if provider == "ollama":
        return _ollama(prompt)
    return offline_summary(target_url, findings, risk)


def offline_summary(target_url: str, findings: list[Finding], risk: dict[str, Any]) -> str:
    priority = top_findings(findings, limit=7)
    lines = [
        "### Executive Summary",
        f"{target_url} currently has an overall passive risk score of {risk['score']}/100 ({risk['rating']}). The most important work is to address high-impact exposure, transport, and browser-hardening findings first.",
        "### Technical Findings",
        *(f"- {item.severity}: {item.title} ({item.category})" for item in priority),
        "### Business Impact",
        "Unresolved findings may increase the chance of data exposure, session compromise, brand trust issues, or operational reliability problems.",
        "### Remediation Plan",
        "Prioritize exposed secrets and TLS issues, then deploy missing security headers, harden cookies and forms, and clean up disclosure or debug artifacts.",
        "### Priority Ranking",
        *(f"{index + 1}. {item.title} - {item.recommendation}" for index, item in enumerate(priority[:5])),
        "### Security Improvement Roadmap",
        "Week 1: fix critical/high findings and rotate exposed values. Week 2: implement security headers and cookie hardening. Month 1: add continuous passive checks to release workflows.",
    ]
    return "\n\n".join(lines)


def _openai(prompt: str) -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return "OpenAI API key is not configured. Set OPENAI_API_KEY or use the offline summary."
    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={"model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"), "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
        timeout=45,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


def _gemini(prompt: str) -> str:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "Gemini API key is not configured. Set GEMINI_API_KEY or use the offline summary."
    model = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
    response = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}",
        json={"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0.2}},
        timeout=45,
    )
    response.raise_for_status()
    return response.json()["candidates"][0]["content"]["parts"][0]["text"]


def _openrouter(prompt: str) -> str:
    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        return "OpenRouter API key is not configured. Set OPENROUTER_API_KEY or use the offline summary."
    response = requests.post(
        "https://openrouter.ai/api/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={"model": os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini"), "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
        timeout=45,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


def _ollama(prompt: str) -> str:
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434")
    model = os.getenv("OLLAMA_MODEL", "llama3.1")
    response = requests.post(f"{host.rstrip('/')}/api/generate", json={"model": model, "prompt": prompt, "stream": False}, timeout=90)
    response.raise_for_status()
    return response.json().get("response", "")


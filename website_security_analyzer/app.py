from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from modules.analyzer import run_passive_analysis
from modules.models import Finding, SEVERITIES
from modules.report_generator import (
    findings_to_dataframe,
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)
from modules.risk_engine import top_findings

load_dotenv()

st.set_page_config(page_title="Website Security Analyzer AI", page_icon="shield", layout="wide")


def main() -> None:
    _inject_styles()
    st.title("Website Security Analyzer AI")
    st.caption("Passive website security assessment for public headers, TLS, cookies, frontend exposure, health, and configuration risks.")

    with st.sidebar:
        st.header("Scan Settings")
        url = st.text_input("Website URL", placeholder="https://example.com")
        max_pages = st.slider("Maximum pages", min_value=1, max_value=50, value=20, step=1)
        timeout = st.slider("Request timeout seconds", min_value=3, max_value=30, value=10, step=1)
        ai_provider = st.selectbox("AI provider", ["none", "openai", "gemini", "openrouter", "ollama"], index=0)
        st.info("Passive-only mode: no exploitation, brute forcing, port scanning, credential validation, or destructive testing.")
        analyze = st.button("Analyze Website", type="primary", use_container_width=True)

    _safety_banner()

    if "scan_logs" not in st.session_state:
        st.session_state.scan_logs = []
    if analyze:
        if not url.strip():
            st.error("Enter a website URL to analyze.")
            return
        run_scan(url, max_pages=max_pages, timeout=timeout, ai_provider=ai_provider)

    if "analysis_result" in st.session_state:
        render_dashboard(st.session_state.analysis_result)
    else:
        render_empty_state()


def run_scan(url: str, *, max_pages: int, timeout: int, ai_provider: str) -> None:
    st.session_state.scan_logs = []
    progress = st.progress(0)
    log_box = st.empty()

    def log(message: str) -> None:
        st.session_state.scan_logs.append(message)
        progress.progress(min(95, len(st.session_state.scan_logs) * 5))
        log_box.code("\n".join(st.session_state.scan_logs[-12:]), language="text")

    try:
        with st.spinner("Running passive analysis..."):
            result = run_passive_analysis(
                url,
                max_pages=max_pages,
                timeout=timeout,
                ai_provider=ai_provider,
                progress_callback=log,
            )
            st.session_state.analysis_result = result
            progress.progress(100)
    except ValueError as exc:
        st.error(str(exc))
    except Exception as exc:  # pragma: no cover - Streamlit safety net
        st.exception(exc)


def render_dashboard(result: dict[str, Any]) -> None:
    findings: list[Finding] = result["findings"]
    risk = result["risk"]
    metrics = result["metrics"]

    st.subheader("Findings Summary")
    c1, c2, c3, c4, c5 = st.columns(5)
    counts = risk["severity_counts"]
    c1.metric("Risk Score", f"{risk['score']}/100", risk["rating"])
    c2.metric("Critical", counts.get("Critical", 0))
    c3.metric("High", counts.get("High", 0))
    c4.metric("Medium", counts.get("Medium", 0))
    c5.metric("Pages Crawled", metrics.get("pages_crawled", 0))

    chart_col, pie_col, bar_col = st.columns([1.15, 1, 1])
    with chart_col:
        st.plotly_chart(_risk_gauge(risk["score"], risk["rating"]), use_container_width=True)
    with pie_col:
        st.plotly_chart(_severity_pie(counts), use_container_width=True)
    with bar_col:
        st.plotly_chart(_category_bar(risk["category_counts"]), use_container_width=True)

    st.plotly_chart(_exposure_heatmap(risk["category_scores"], counts), use_container_width=True)

    tab_findings, tab_ai, tab_details, tab_exports = st.tabs(["Findings", "AI Recommendations", "Technical Details", "Exports"])
    with tab_findings:
        render_findings(findings)
    with tab_ai:
        st.markdown(result["ai_report"])
    with tab_details:
        render_details(result)
    with tab_exports:
        render_exports(result)


def render_findings(findings: list[Finding]) -> None:
    if not findings:
        st.success("No findings were detected by the passive checks.")
        return
    priority = top_findings(findings, limit=5)
    cols = st.columns(min(5, len(priority)))
    for col, finding in zip(cols, priority):
        col.markdown(
            f"""
            <div class="finding-card">
                <strong>{finding.severity}</strong>
                <h4>{finding.title}</h4>
                <p>{finding.category}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    dataframe = findings_to_dataframe(findings)
    severity_order = {severity: index for index, severity in enumerate(SEVERITIES)}
    dataframe["_severity_order"] = dataframe["severity"].map(severity_order).fillna(99)
    dataframe = dataframe.sort_values(["_severity_order", "weight"], ascending=[True, False]).drop(columns=["_severity_order"])
    st.dataframe(dataframe, use_container_width=True, hide_index=True)


def render_details(result: dict[str, Any]) -> None:
    d1, d2 = st.columns(2)
    with d1:
        st.markdown("#### SSL/TLS")
        st.json(result["ssl"])
        st.markdown("#### Site Metrics")
        st.json(result["metrics"])
    with d2:
        st.markdown("#### Security Headers")
        st.dataframe(pd.DataFrame(result["header_rows"]), use_container_width=True, hide_index=True)
        st.markdown("#### Cookies")
        st.dataframe(pd.DataFrame(result["cookie_rows"]), use_container_width=True, hide_index=True)

    st.markdown("#### Forms")
    st.dataframe(pd.DataFrame(result["form_rows"]), use_container_width=True, hide_index=True)
    st.markdown("#### JavaScript Assets")
    st.dataframe(pd.DataFrame(result["js_rows"]), use_container_width=True, hide_index=True)
    st.markdown("#### Crawled Pages")
    pages = [page.to_public_dict() for page in result["pages"]]
    st.dataframe(pd.DataFrame(pages), use_container_width=True, hide_index=True)
    st.markdown("#### Scan Logs")
    st.code("\n".join(st.session_state.get("scan_logs", [])), language="text")


def render_exports(result: dict[str, Any]) -> None:
    findings: list[Finding] = result["findings"]
    json_report = generate_json_report(result["final_url"], findings, result["risk"], result["metrics"], result["ai_report"])
    csv_report = generate_csv_report(findings)
    pdf_report = generate_pdf_report(result["final_url"], findings, result["risk"], result["metrics"], result["ai_report"])

    e1, e2, e3 = st.columns(3)
    e1.download_button("Download PDF Report", pdf_report, file_name="website_security_report.pdf", mime="application/pdf", use_container_width=True)
    e2.download_button("Download CSV Findings", csv_report, file_name="website_security_findings.csv", mime="text/csv", use_container_width=True)
    e3.download_button("Download JSON Report", json_report, file_name="website_security_report.json", mime="application/json", use_container_width=True)


def render_empty_state() -> None:
    st.markdown(
        """
        <div class="empty-state">
            <h3>Start a passive website assessment</h3>
            <p>Enter a public HTTP or HTTPS URL in the sidebar. The analyzer will inspect public responses, frontend assets, metadata, and configuration signals without performing offensive tests.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _risk_gauge(score: int, rating: str) -> go.Figure:
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number+delta",
            value=score,
            title={"text": f"Risk Rating: {rating}"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#ef4444" if score >= 60 else "#f59e0b" if score >= 35 else "#10b981"},
                "steps": [
                    {"range": [0, 20], "color": "#dcfce7"},
                    {"range": [20, 50], "color": "#fef3c7"},
                    {"range": [50, 80], "color": "#fee2e2"},
                    {"range": [80, 100], "color": "#fecaca"},
                ],
            },
        )
    )
    fig.update_layout(height=280, margin=dict(l=20, r=20, t=50, b=10))
    return fig


def _severity_pie(counts: dict[str, int]) -> go.Figure:
    dataframe = pd.DataFrame({"Severity": list(counts.keys()), "Count": list(counts.values())})
    fig = px.pie(dataframe, names="Severity", values="Count", title="Severity Breakdown", hole=0.45)
    fig.update_layout(height=280, margin=dict(l=10, r=10, t=50, b=10))
    return fig


def _category_bar(counts: dict[str, int]) -> go.Figure:
    dataframe = pd.DataFrame({"Category": list(counts.keys()), "Count": list(counts.values())})
    if dataframe.empty:
        dataframe = pd.DataFrame({"Category": ["No findings"], "Count": [0]})
    fig = px.bar(dataframe.sort_values("Count"), x="Count", y="Category", orientation="h", title="Findings by Category")
    fig.update_layout(height=280, margin=dict(l=10, r=10, t=50, b=10))
    return fig


def _exposure_heatmap(category_scores: dict[str, float], severity_counts: dict[str, int]) -> go.Figure:
    categories = list(category_scores.keys()) or ["No findings"]
    severities = list(SEVERITIES)
    z = []
    for severity in severities:
        factor = max(1, severity_counts.get(severity, 0))
        z.append([round(category_scores.get(category, 0) * factor / 10, 1) for category in categories])
    fig = go.Figure(data=go.Heatmap(z=z, x=categories, y=severities, colorscale="Reds", colorbar={"title": "Exposure"}))
    fig.update_layout(title="Exposure Heatmap", height=320, margin=dict(l=10, r=10, t=50, b=80))
    return fig


def _safety_banner() -> None:
    st.markdown(
        """
        <div class="safety-banner">
            <strong>Passive analysis only.</strong>
            This tool inspects public website content and configuration. It does not exploit vulnerabilities, test injections, brute force credentials, scan ports, or attempt unauthorized access.
        </div>
        """,
        unsafe_allow_html=True,
    )


def _inject_styles() -> None:
    st.markdown(
        """
        <style>
        .block-container { padding-top: 1.4rem; }
        .safety-banner {
            border: 1px solid #dbeafe;
            background: #eff6ff;
            color: #1e3a8a;
            padding: 0.85rem 1rem;
            border-radius: 8px;
            margin: 0.75rem 0 1.2rem 0;
        }
        .finding-card {
            border: 1px solid #e5e7eb;
            border-radius: 8px;
            padding: 0.9rem;
            min-height: 132px;
            background: #ffffff;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
        }
        .finding-card h4 {
            margin: 0.35rem 0;
            font-size: 0.95rem;
            line-height: 1.25;
        }
        .finding-card p { color: #475569; margin: 0; font-size: 0.82rem; }
        .empty-state {
            border: 1px dashed #cbd5e1;
            border-radius: 8px;
            padding: 2rem;
            background: #f8fafc;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()

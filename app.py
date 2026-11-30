"""Cloud IAM Permission Analyzer — Streamlit dashboard."""

from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

from backend.analyzer import analyze_policy, load_policy_json
from backend.database import get_report, init_db, list_reports, save_report


ROOT = Path(__file__).parent
SAMPLES = {
    "Overly permissive demo": ROOT / "samples" / "overly_permissive_policy.json",
    "Privilege escalation demo": ROOT / "samples" / "privilege_escalation.json",
    "Least-privilege baseline": ROOT / "samples" / "least_privilege_policy.json",
}

st.set_page_config(
    page_title="Cloud IAM Permission Analyzer",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Space+Grotesk:wght@400;500;600;700&display=swap');
    :root { --ink:#101828; --muted:#667085; --teal:#13b8a6; --navy:#11233f; --canvas:#f6f8fb; }
    html, body, [class*="css"] { font-family: 'Space Grotesk', sans-serif; }
    .stApp { background: var(--canvas); }
    [data-testid="stSidebar"] { background: #101c32; border-right: 1px solid #203455; }
    [data-testid="stSidebar"] * { color: #e7eef9; }
    [data-testid="stSidebar"] .stButton > button { width:100%; background:#163152; border:1px solid #2d4f76; color:#fff; }
    [data-testid="stSidebar"] .stButton > button:hover { border-color:#13b8a6; color:#fff; }
    .hero { background: linear-gradient(120deg, #11233f 0%, #1a3859 60%, #147d78 140%); padding: 2.3rem 2.6rem; border-radius: 22px; margin: .3rem 0 1.5rem; color: #fff; box-shadow: 0 12px 30px rgba(16,24,40,.12); }
    .hero h1 { font-size: clamp(2rem, 4vw, 3.5rem); letter-spacing:-.06em; margin: 0; line-height:1.05; }
    .hero p { margin:.8rem 0 0; max-width:760px; color:#cbd8e9; font-size:1.03rem; }
    .eyebrow { font-family:'DM Mono', monospace; text-transform:uppercase; letter-spacing:.16em; font-size:.72rem; color:#70e3d6; margin-bottom:.7rem; }
    .card { background:#fff; border:1px solid #e6eaf0; border-radius:16px; padding:1.1rem 1.2rem; box-shadow:0 4px 14px rgba(16,24,40,.04); }
    .section-label { color:#667085; font-family:'DM Mono', monospace; text-transform:uppercase; letter-spacing:.1em; font-size:.72rem; margin:1.3rem 0 .6rem; }
    .finding { background:#fff; border:1px solid #e6eaf0; border-left:5px solid #98a2b3; border-radius:13px; padding:1rem 1.1rem; margin:.65rem 0; }
    .finding-critical { border-left-color:#d92d20; } .finding-high { border-left-color:#f79009; } .finding-medium { border-left-color:#eaaa08; } .finding-low { border-left-color:#12b76a; }
    .finding-title { color:#101828; font-weight:700; font-size:1rem; margin-bottom:.3rem; }
    .finding-meta { font-size:.78rem; color:#667085; margin-top:.65rem; }
    .pill { display:inline-block; font-size:.7rem; font-family:'DM Mono', monospace; border-radius:99px; padding:.18rem .5rem; margin-right:.35rem; background:#eef2f6; color:#475467; }
    .pill-critical { color:#b42318; background:#fef3f2; } .pill-high { color:#b54708; background:#fffaeb; } .pill-medium { color:#8a6116; background:#fff8e1; } .pill-low { color:#027a48; background:#ecfdf3; }
    .mono { font-family:'DM Mono', monospace; }
    div[data-testid="stMetric"] { background:#fff; border:1px solid #e6eaf0; padding:1rem; border-radius:14px; box-shadow:0 4px 14px rgba(16,24,40,.04); }
    .small-note { color:#667085; font-size:.83rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


def _read_sample(name: str) -> str:
    return SAMPLES[name].read_text(encoding="utf-8")


def _risk_color(level: str) -> str:
    return {"Critical": "#d92d20", "High": "#f79009", "Moderate": "#eaaa08", "Low": "#12b76a"}.get(level, "#98a2b3")


def _risk_gauge(score: int, level: str) -> go.Figure:
    figure = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"font": {"size": 40, "color": _risk_color(level)}, "suffix": "/100"},
        title={"text": f"<b>{level.upper()}</b><br><span style='font-size:12px;color:#667085'>permission blast-radius score</span>"},
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#d0d5dd"},
            "bar": {"color": _risk_color(level), "thickness": .28},
            "bgcolor": "#f2f4f7",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 25], "color": "#ecfdf3"},
                {"range": [25, 50], "color": "#fff8e1"},
                {"range": [50, 75], "color": "#fffaeb"},
                {"range": [75, 100], "color": "#fef3f2"},
            ],
        },
    ))
    figure.update_layout(height=270, margin={"t": 55, "b": 10, "l": 20, "r": 20}, paper_bgcolor="rgba(0,0,0,0)")
    return figure


def _policy_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# IAM Permission Analysis — {report['source_name']}",
        "",
        f"- **Risk level:** {report['risk_level']}",
        f"- **Risk score:** {report['risk_score']}/100",
        f"- **Policy SHA-256:** `{report['policy_hash']}`",
        f"- **Analyzed at:** {report['analyzed_at']}",
        "",
        "## Findings",
        "",
    ]
    for finding in report["findings"]:
        lines.extend([
            f"### [{finding['severity']}] {finding['title']}",
            finding["description"],
            f"**Why it matters:** {finding['guidance']}",
            "",
        ])
    lines.extend(["## Recommended next actions", ""])
    lines.extend([f"- {item}" for item in report["remediation"]])
    return "\n".join(lines)


def _findings_csv(report: dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["severity", "category", "title", "score", "statement_index", "actions", "resources", "guidance"])
    writer.writeheader()
    for finding in report["findings"]:
        writer.writerow({
            "severity": finding["severity"],
            "category": finding["category"],
            "title": finding["title"],
            "score": finding["score"],
            "statement_index": finding["statement_index"] or "Policy-wide",
            "actions": ", ".join(finding["actions"]),
            "resources": ", ".join(finding["resources"]),
            "guidance": finding["guidance"],
        })
    return output.getvalue()


def _api_base_url() -> str:
    url = os.getenv("API_BASE_URL", "").strip().rstrip("/")
    if url and not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    return url


def _analyze_and_persist(policy: dict[str, Any], source_name: str) -> dict[str, Any]:
    """Use the FastAPI service when configured; fall back to the local engine."""

    api_url = _api_base_url()
    if api_url:
        try:
            response = requests.post(
                f"{api_url}/api/v1/analyze",
                json={"policy": policy, "source_name": source_name},
                timeout=20,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            st.warning(f"API unavailable ({exc}). Used the local read-only engine instead.")
    return save_report(analyze_policy(policy, source_name))


def _report_history(limit: int = 15) -> list[dict[str, Any]]:
    api_url = _api_base_url()
    if api_url:
        try:
            response = requests.get(f"{api_url}/api/v1/reports", params={"limit": limit}, timeout=10)
            response.raise_for_status()
            return response.json()
        except requests.RequestException:
            pass
    return list_reports(limit)


def _load_saved_report(report_id: str) -> dict[str, Any] | None:
    api_url = _api_base_url()
    if api_url:
        try:
            response = requests.get(f"{api_url}/api/v1/reports/{report_id}", timeout=10)
            response.raise_for_status()
            return response.json()
        except requests.RequestException:
            pass
    return get_report(report_id)


def _render_finding(finding: dict[str, Any]) -> None:
    severity_class = finding["severity"].lower()
    statement_label = f"Statement {finding['statement_index']}" if finding["statement_index"] else "Policy-wide rule"
    st.markdown(
        f"""
        <div class="finding finding-{severity_class}">
          <div><span class="pill pill-{severity_class}">{finding['severity']}</span><span class="pill">{finding['category']}</span><span class="pill">+{finding['score']} pts</span></div>
          <div class="finding-title">{finding['title']}</div>
          <div>{finding['description']}</div>
          <div class="finding-meta"><b>Remediation:</b> {finding['guidance']}</div>
          <div class="finding-meta"><span class="mono">{statement_label}</span> · {', '.join(finding['actions']) or 'n/a'} · resources: {', '.join(finding['resources']) or 'n/a'}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _initialise_state() -> None:
    init_db()
    if "policy_text" not in st.session_state:
        st.session_state.policy_text = _read_sample("Overly permissive demo")
    if "report" not in st.session_state:
        st.session_state.report = analyze_policy(load_policy_json(st.session_state.policy_text), "Overly permissive demo")


_initialise_state()

with st.sidebar:
    st.markdown("<div class='eyebrow'>Cloud security / PBL build</div>", unsafe_allow_html=True)
    st.markdown("## ◈ IAM Analyzer")
    st.caption("Read-only policy intelligence for AWS IAM JSON")
    st.markdown("---")
    st.markdown("**1 · Choose an input**")
    sample_name = st.selectbox("Demo policy", list(SAMPLES), label_visibility="collapsed")
    if st.button("Load selected sample"):
        st.session_state.policy_text = _read_sample(sample_name)
        st.session_state.source_name = sample_name
        st.rerun()

    uploaded = st.file_uploader("Or upload IAM JSON", type=["json"])
    if uploaded is not None:
        st.session_state.policy_text = uploaded.getvalue().decode("utf-8")
        st.session_state.source_name = uploaded.name

    st.markdown("**2 · Review policy**")
    st.caption("Paste an identity policy or use one of the demo examples. The analyzer never modifies AWS.")
    st.markdown("---")
    st.markdown("**Deployment modes**")
    st.caption("Local engine: instant demo and Streamlit Cloud ready. FastAPI: integrate with CI/CD or internal portals.")
    st.markdown("---")
    st.caption("v1.0 · analysis is heuristic guidance, not an AWS authorization simulator")

st.markdown(
    """
    <div class="hero">
      <div class="eyebrow">Cloud IAM Permission Analyzer</div>
      <h1>See the blast radius<br>before access spreads.</h1>
      <p>Parse IAM policies, surface wildcard permissions and privilege combinations, and turn findings into least-privilege actions your team can review.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

left, right = st.columns([1.18, .82], gap="large")
with left:
    st.markdown("<div class='section-label'>Policy input</div>", unsafe_allow_html=True)
    source_name = st.text_input("Source name", value=st.session_state.get("source_name", "Overly permissive demo"))
    policy_text = st.text_area("IAM policy JSON", key="policy_text", height=345, label_visibility="collapsed")
    analyze_clicked = st.button("Analyze policy  →", type="primary", use_container_width=True)
    if analyze_clicked:
        try:
            policy = load_policy_json(policy_text)
            st.session_state.report = _analyze_and_persist(policy, source_name.strip() or "Imported policy")
            st.success("Analysis complete. The dashboard has been refreshed.")
        except ValueError as exc:
            st.error(str(exc))

with right:
    st.markdown("<div class='section-label'>At a glance</div>", unsafe_allow_html=True)
    report = st.session_state.report
    st.plotly_chart(_risk_gauge(report["risk_score"], report["risk_level"]), use_container_width=True, config={"displayModeBar": False})
    st.markdown(
        f"<div class='card'><b>{report['source_name']}</b><br><span class='small-note'>SHA-256: <span class='mono'>{report['policy_hash'][:20]}…</span><br>Analyzed: {report['analyzed_at'].replace('T', ' ').split('.')[0]} UTC</span></div>",
        unsafe_allow_html=True,
    )

st.markdown("<div class='section-label'>Executive summary</div>", unsafe_allow_html=True)
summary = report["summary"]
metric_columns = st.columns(5)
metric_columns[0].metric("Risk score", f"{report['risk_score']}/100", report["risk_level"])
metric_columns[1].metric("Findings", summary["finding_count"], f"{summary['combination_count']} combinations")
metric_columns[2].metric("Wildcard actions", summary["wildcard_action_count"], "review required" if summary["wildcard_action_count"] else "none detected")
metric_columns[3].metric("Wildcard resources", summary["wildcard_resource_count"], "blast radius" if summary["wildcard_resource_count"] else "none detected")
metric_columns[4].metric("Sensitive actions", summary["sensitive_action_count"], f"{summary['condition_count']} conditioned statements")

overview, findings_tab, explorer, exports = st.tabs(["Overview", "Findings", "Policy explorer", "Export & history"])

with overview:
    chart_col, actions_col = st.columns([1.05, .95], gap="large")
    with chart_col:
        st.markdown("<div class='section-label'>Finding mix</div>", unsafe_allow_html=True)
        severity_data = pd.DataFrame({"severity": ["Critical", "High", "Medium", "Low"], "count": [report["severity_counts"][key] for key in ["Critical", "High", "Medium", "Low"]]})
        figure = px.bar(severity_data, x="severity", y="count", color="severity", color_discrete_map={"Critical": "#d92d20", "High": "#f79009", "Medium": "#eaaa08", "Low": "#12b76a"}, text="count")
        figure.update_layout(height=315, showlegend=False, margin={"t": 10, "b": 20, "l": 10, "r": 10}, plot_bgcolor="white", paper_bgcolor="rgba(0,0,0,0)", xaxis_title=None, yaxis_title=None)
        figure.update_traces(textposition="outside")
        st.plotly_chart(figure, use_container_width=True, config={"displayModeBar": False})
    with actions_col:
        st.markdown("<div class='section-label'>Most repeated actions</div>", unsafe_allow_html=True)
        if report["top_actions"]:
            action_df = pd.DataFrame(report["top_actions"])
            action_df["action"] = action_df["action"].str.replace("*", "✱", regex=False)
            action_df = action_df.rename(columns={"action": "Action", "count": "Occurrences"})
            st.dataframe(action_df, hide_index=True, use_container_width=True, height=300)
        else:
            st.info("No Allow actions were found.")
    st.markdown("<div class='section-label'>Recommended next actions</div>", unsafe_allow_html=True)
    for number, recommendation in enumerate(report["remediation"], start=1):
        st.markdown(f"**{number:02d}** &nbsp; {recommendation}")

with findings_tab:
    st.markdown("<div class='section-label'>Actionable findings</div>", unsafe_allow_html=True)
    filter_col, category_col = st.columns(2)
    severity_filter = filter_col.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
    category_filter = category_col.multiselect("Category", sorted({finding["category"] for finding in report["findings"]}), default=sorted({finding["category"] for finding in report["findings"]}))
    filtered_findings = [finding for finding in report["findings"] if finding["severity"] in severity_filter and finding["category"] in category_filter]
    st.caption(f"Showing {len(filtered_findings)} of {len(report['findings'])} findings. Conditioned statements are scored slightly lower because they include an explicit constraint.")
    for finding in filtered_findings:
        _render_finding(finding)
    if not filtered_findings:
        st.info("No findings match the current filters.")

with explorer:
    st.markdown("<div class='section-label'>Normalized statement inventory</div>", unsafe_allow_html=True)
    statements_df = pd.DataFrame(report["statements"])
    if not statements_df.empty:
        statements_df["actions"] = statements_df["actions"].apply(lambda values: ", ".join(values))
        statements_df["resources"] = statements_df["resources"].apply(lambda values: ", ".join(values))
        st.dataframe(statements_df[["index", "sid", "effect", "actions", "resources", "action_scope", "resource_scope", "condition_present"]], hide_index=True, use_container_width=True)
    st.markdown("<div class='section-label'>Original JSON</div>", unsafe_allow_html=True)
    st.code(json.dumps(report["policy"], indent=2), language="json")

with exports:
    st.markdown("<div class='section-label'>Portable outputs</div>", unsafe_allow_html=True)
    download_col1, download_col2, download_col3 = st.columns(3)
    download_col1.download_button("Download JSON report", json.dumps(report, indent=2), file_name="iam-analysis-report.json", mime="application/json", use_container_width=True)
    download_col2.download_button("Download CSV findings", _findings_csv(report), file_name="iam-findings.csv", mime="text/csv", use_container_width=True)
    download_col3.download_button("Download Markdown", _policy_markdown(report), file_name="iam-analysis-report.md", mime="text/markdown", use_container_width=True)
    st.markdown("<div class='section-label'>Recent local report history</div>", unsafe_allow_html=True)
    history = _report_history(15)
    if history:
        history_df = pd.DataFrame(history).rename(columns={"source_name": "Source", "analyzed_at": "Analyzed", "risk_score": "Score", "risk_level": "Level", "finding_count": "Findings"})
        st.dataframe(history_df[["Source", "Analyzed", "Score", "Level", "Findings", "id"]], hide_index=True, use_container_width=True)
        report_id = st.selectbox("Load a saved report", [item["id"] for item in history], format_func=lambda value: next(item["source_name"] for item in history if item["id"] == value))
        if st.button("Load selected report"):
            loaded = _load_saved_report(report_id)
            if loaded:
                st.session_state.report = loaded
                st.session_state.policy_text = json.dumps(loaded["policy"], indent=2)
                st.rerun()
    else:
        st.info("Run an analysis to start a local report history.")


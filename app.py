import os
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from src.ingestion.windows import ingest_windows
from src.ingestion.linux import ingest_linux
from src.ingestion.normalizer import normalize_json
from src.detection.engine import detect_threats
from src.database.storage import (
    initialize_db, save_data, get_events, get_alerts, update_alert
)
from src.analytics.metrics import calculate_metrics
from src.intelligence.ai_analyst import analyze_alert
from src.reports.exporter import alerts_to_csv, alerts_to_html


# ===================== APP CONFIG =====================
st.set_page_config(
    page_title="SentinelSOC | Unified Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ===================== DESIGN SYSTEM =====================
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
  --bg:#090e18; --surface:#111a29; --surface2:#151f30;
  --surface3:#1a2639; --line:#28364a; --text:#edf3fb;
  --muted:#91a0b5; --blue:#5aa9ff; --cyan:#55d6c2;
}
html, body, [class*="css"] {font-family:'DM Sans',sans-serif;}
.stApp {
  background:
    radial-gradient(ellipse at 15% -10%,rgba(44,105,171,.19),transparent 34%),
    radial-gradient(ellipse at 95% 5%,rgba(30,130,126,.10),transparent 28%),
    var(--bg);
  color:var(--text);
}
.block-container {max-width:1600px;padding-top:1.15rem;padding-bottom:2.5rem;}
[data-testid="stSidebar"] {background:#0c1421;border-right:1px solid #243248;}
[data-testid="stSidebar"] .block-container {padding-top:1.2rem;}
h1,h2,h3,h4 {font-family:'Space Grotesk',sans-serif!important;letter-spacing:-.025em;color:#f2f6fc;}
h1 {font-size:1.9rem!important;} h2 {font-size:1.35rem!important;} h3 {font-size:1.05rem!important;}
p,label,.stCaption {color:#aab8ca;}
hr {border-color:#263449;}
div[data-testid="stMetric"] {
  background:linear-gradient(145deg,#172337,#111b2b);
  border:1px solid #2b3b52;border-radius:13px;padding:15px 17px;
  min-height:112px;box-shadow:0 8px 22px rgba(0,0,0,.15);
}
div[data-testid="stMetricLabel"] {color:#aab9cc!important;font-weight:600;font-size:.78rem;}
div[data-testid="stMetricValue"] {color:#f4f7fc!important;font-family:'Space Grotesk',sans-serif;}
div[data-testid="stMetricDelta"] {font-size:.75rem;}
.stButton>button,.stDownloadButton>button {
  border-radius:9px;border:1px solid #367fc1;background:#1762a4;color:white;
  font-weight:700;min-height:40px;
}
.stButton>button:hover,.stDownloadButton>button:hover {background:#2078bd;color:white;border-color:#70baff;}
.stTextInput input,.stTextArea textarea,.stSelectbox div[data-baseweb="select"],
.stMultiSelect div[data-baseweb="select"] {
  background:#111c2c;border-color:#30435d;border-radius:9px;color:#eef4fc;
}
[data-testid="stFileUploader"] {
  background:#121e30;border:1px dashed #4b8fc5;border-radius:13px;padding:12px;
}
[data-testid="stDataFrame"] {border:1px solid #2b3a50;border-radius:11px;overflow:hidden;}
div[data-testid="stTabs"] button {color:#9eafc4;font-weight:600;}
div[data-testid="stTabs"] button[aria-selected="true"] {color:#74bdff;border-bottom-color:#58aaff;}
.soc-topbar {display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:10px 14px;margin-bottom:17px;background:rgba(17,26,41,.88);
  border:1px solid #29384e;border-radius:12px;}
.brand {font-family:'Space Grotesk';font-size:1.13rem;font-weight:700;color:#f5f8ff;}
.brand span {color:#65b7ff;}
.top-meta {font-size:.75rem;color:#9cacc0;}
.hero {padding:18px 21px;border:1px solid #2c4867;border-radius:15px;margin:5px 0 18px;
  background:linear-gradient(110deg,rgba(25,63,101,.88),rgba(16,40,57,.9));}
.hero-kicker {font-size:.68rem;letter-spacing:.16em;text-transform:uppercase;color:#83c7ff;font-weight:700;}
.hero-title {font-family:'Space Grotesk';font-size:1.55rem;font-weight:700;color:#f4f8ff;margin-top:4px;}
.hero-sub {font-size:.86rem;color:#bfd0e1;margin-top:3px;}
.panel {background:linear-gradient(145deg,#131e2e,#101927);border:1px solid #29384e;
  border-radius:13px;padding:14px 16px;margin-bottom:12px;}
.panel-head {display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;}
.panel-title {font-family:'Space Grotesk';font-size:.95rem;font-weight:600;color:#e9f1fb;}
.kicker {font-size:.66rem;letter-spacing:.14em;text-transform:uppercase;color:#7fa9ce;font-weight:700;margin:12px 0 8px;}
.status {display:inline-block;padding:4px 9px;border-radius:30px;font-size:.68rem;font-weight:700;}
.status-live {color:#76e0be;background:#10372e;border:1px solid #276b59;}
.status-muted {color:#a8bad0;background:#1a293b;border:1px solid #34475f;}
.sev-critical {color:#ff8491;background:#3b1c27;border:1px solid #8d3948;}
.sev-high {color:#ffc078;background:#3a2a19;border:1px solid #88602e;}
.sev-medium {color:#f3d77e;background:#3a321b;border:1px solid #79672b;}
.sev-low {color:#78dcbc;background:#12352e;border:1px solid #286a59;}
.mini-note {color:#8295ac;font-size:.74rem;}
div[data-testid="stAlert"] {border-radius:10px;}
</style>
""", unsafe_allow_html=True)


# ===================== HELPERS =====================
def hero(kicker, title, subtitle):
    st.markdown(
        f'<div class="hero"><div class="hero-kicker">{kicker}</div>'
        f'<div class="hero-title">{title}</div><div class="hero-sub">{subtitle}</div></div>',
        unsafe_allow_html=True,
    )


def panel_title(title, right=""):
    st.markdown(
        f'<div class="panel-head"><div class="panel-title">{title}</div>'
        f'<div class="mini-note">{right}</div></div>',
        unsafe_allow_html=True,
    )


def severity_class(severity):
    return {
        "CRITICAL": "sev-critical", "HIGH": "sev-high",
        "MEDIUM": "sev-medium", "LOW": "sev-low",
    }.get(str(severity).upper(), "status-muted")


def chart_layout(fig, height=280):
    fig.update_layout(
        height=height, paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)", font_color="#c6d2e1",
        margin=dict(l=12, r=12, t=18, b=12),
        legend=dict(font=dict(color="#b9c8d9")),
    )
    fig.update_xaxes(gridcolor="#26364a", zerolinecolor="#26364a")
    fig.update_yaxes(gridcolor="#26364a", zerolinecolor="#26364a")
    return fig


# ===================== DATA =====================
initialize_db()
events = get_events()
alerts = get_alerts()
metrics = calculate_metrics(events, alerts)

# ===================== SIDEBAR =====================
with st.sidebar:
    st.markdown(
        '<div style="padding:5px 2px 17px">'
        '<div style="font-size:1.8rem">🛡️</div>'
        '<div class="brand" style="font-size:1.35rem">Sentinel<span>SOC</span></div>'
        '<div class="top-meta" style="letter-spacing:.13em">SECURITY OPERATIONS</div></div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="kicker">Workspace</div>', unsafe_allow_html=True)
    page = st.radio(
        "Navigation",
        ["Dashboard", "Logs & Events", "Threats", "AI Analyst", "Incidents", "Reports", "Settings"],
        label_visibility="collapsed",
    )
    st.divider()
    st.markdown(
        '<span class="status status-live">● LOCAL ENGINE READY</span>',
        unsafe_allow_html=True,
    )
    st.markdown(
        f'<p class="mini-note" style="margin-top:10px">{len(events):,} events stored<br>{len(alerts):,} alerts indexed</p>',
        unsafe_allow_html=True,
    )
    st.caption("Defensive analytics • Validate alerts before response")


# ===================== TOP BAR =====================
st.markdown(
    '<div class="soc-topbar"><div class="brand">◈ &nbsp; SENTINEL<span>SOC</span></div>'
    '<div class="top-meta">UNIFIED THREAT VISIBILITY &nbsp; / &nbsp; ANALYST CONSOLE</div>'
    '<span class="status status-live">● SYSTEM READY</span></div>',
    unsafe_allow_html=True,
)


# ===================== DASHBOARD =====================
if page == "Dashboard":
    hero("Security information & event management", "Security operations dashboard",
         "Monitor telemetry, review detection activity and prioritize security incidents.")

    # KPI row styled like the supplied SOC reference
    cols = st.columns(4)
    kpis = [
        ("CRITICAL ALERTS", metrics["critical"], "🔴", "sev-critical"),
        ("HIGH ALERTS", metrics["high"], "🟠", "sev-high"),
        ("MEDIUM ALERTS", metrics["medium"], "🟡", "sev-medium"),
        ("LOW ALERTS", metrics["low"], "🟢", "sev-low"),
    ]
    for col, (label, value, icon, cls) in zip(cols, kpis):
        with col:
            st.markdown(f'<div class="panel" style="min-height:105px">'
                        f'<div class="mini-note">{icon} &nbsp; {label}</div>'
                        f'<div style="font:700 2rem Space Grotesk;color:#f4f7fc;margin-top:8px">{value:,}</div>'
                        f'<div class="mini-note">Current indexed detections</div></div>',
                        unsafe_allow_html=True)

    left, right = st.columns([2.05, 1], gap="medium")
    with left:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Active alerts", f"{len(alerts)} total")
        if alerts:
            df = pd.DataFrame(alerts[:12])
            keep = [c for c in ["timestamp", "title", "severity", "src_ip", "status"] if c in df.columns]
            st.dataframe(df[keep], use_container_width=True, hide_index=True, height=330)
        else:
            st.info("No active alerts. Import the bundled sample logs to populate this panel.")
        st.markdown('</div>', unsafe_allow_html=True)

        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Detection activity", "Severity trend · imported event batches")
        if alerts:
            trend = pd.DataFrame(alerts)
            trend["timestamp"] = pd.to_datetime(trend["timestamp"], errors="coerce", utc=True)
            trend = trend.dropna(subset=["timestamp"])
            if not trend.empty:
                trend["date"] = trend["timestamp"].dt.strftime("%d %b")
                grouped = trend.groupby(["date", "severity"]).size().reset_index(name="alerts")
                fig = px.line(grouped, x="date", y="alerts", color="severity", markers=True,
                              color_discrete_map={"CRITICAL":"#f05b70","HIGH":"#f49b4e",
                                                  "MEDIUM":"#e6c45e","LOW":"#54c9a7"})
                st.plotly_chart(chart_layout(fig, 245), use_container_width=True)
            else:
                st.caption("No valid timestamps available for the trend.")
        else:
            st.caption("Trend visualization will appear after log ingestion.")
        st.markdown('</div>', unsafe_allow_html=True)

    with right:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Alert severity distribution")
        severity_df = pd.DataFrame([
            {"Severity": name, "Count": metrics[name.lower()]}
            for name in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        ])
        if severity_df["Count"].sum():
            fig = px.pie(severity_df, names="Severity", values="Count", hole=.62,
                         color="Severity",
                         color_discrete_map={"CRITICAL":"#e64d5c","HIGH":"#f18a3d",
                                             "MEDIUM":"#e5bd45","LOW":"#55b98c"})
            fig.update_traces(textinfo="percent", textfont_color="#f4f7fc")
            st.plotly_chart(chart_layout(fig, 260), use_container_width=True)
        else:
            st.info("No severity data yet.")
        st.markdown('</div>', unsafe_allow_html=True)

        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Telemetry sources")
        source_df = pd.DataFrame(list(metrics["sources"].items()), columns=["Source", "Events"])
        if not source_df.empty:
            fig = px.bar(source_df, x="Events", y="Source", orientation="h",
                         color="Events", color_continuous_scale=["#245078", "#58b5ff"])
            fig.update_layout(coloraxis_showscale=False)
            st.plotly_chart(chart_layout(fig, 190), use_container_width=True)
        else:
            st.caption("Windows and Linux sources will appear here after ingestion.")
        st.markdown('</div>', unsafe_allow_html=True)

    a, b = st.columns([1, 1.5], gap="medium")
    with a:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Top detection rules")
        if alerts:
            counts = pd.Series([x["rule"] for x in alerts]).value_counts().head(5)
            for rule, count in counts.items():
                st.markdown(f'<div style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #26364a">'
                            f'<span style="color:#cbd8e7">{rule.replace("_"," ").title()}</span>'
                            f'<b style="color:#76bfff">{count}</b></div>', unsafe_allow_html=True)
        else:
            st.caption("No detection rules have fired.")
        st.markdown('</div>', unsafe_allow_html=True)
    with b:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Recent event timeline", "Latest normalized records")
        if events:
            event_df = pd.DataFrame(events[:7])
            cols = [c for c in ["timestamp", "source", "action", "username", "src_ip", "status"] if c in event_df.columns]
            st.dataframe(event_df[cols], use_container_width=True, hide_index=True, height=250)
        else:
            st.caption("No event records yet.")
        st.markdown('</div>', unsafe_allow_html=True)


# ===================== LOGS & EVENTS =====================
elif page == "Logs & Events":
    hero("Telemetry pipeline", "Logs & events", "Import Windows and Linux telemetry, normalize events and run detection rules.")
    st.markdown('<div class="panel"><span class="status status-muted">WINDOWS · EVTX / CSV</span> '
                '<span class="status status-muted">LINUX · LOG / TXT / CSV</span> '
                '<span class="status status-muted">JSON · EVENT RECORDS</span></div>', unsafe_allow_html=True)
    source = st.selectbox("Log source", ["Windows", "Linux", "JSON"])
    allowed = ["evtx", "csv"] if source == "Windows" else (["log", "txt", "csv"] if source == "Linux" else ["json"])
    uploads = st.file_uploader("Drag and drop log files", type=allowed, accept_multiple_files=True)
    if uploads and st.button("⚡ Ingest logs & run detection", type="primary"):
        collected, errors = [], []
        for uploaded in uploads:
            try:
                suffix = uploaded.name.lower().rsplit(".", 1)[-1]
                if suffix == "json":
                    from io import StringIO
                    parsed = normalize_json(StringIO(uploaded.getvalue().decode("utf-8", errors="replace")), "json")
                elif source == "Windows":
                    parsed = ingest_windows(uploaded)
                else:
                    parsed = ingest_linux(uploaded)
                collected.extend(parsed)
            except Exception as exc:
                errors.append(f"{uploaded.name}: {exc}")
        if collected:
            generated = detect_threats(collected)
            save_data(collected, generated)
            st.success(f"Processed {len(collected)} events and generated {len(generated)} alerts.")
            st.rerun()
        for error in errors:
            st.error(error)
    st.markdown('<div class="kicker">Stored telemetry</div>', unsafe_allow_html=True)
    if events:
        st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True, height=420)
    else:
        st.info("No events stored yet. Try sample_logs/linux_auth.log or sample_logs/windows_sample.csv.")


# ===================== THREATS =====================
elif page == "Threats":
    hero("Detection queue", "Threats & security alerts", "Filter, search and inspect detections from the rule engine.")
    if alerts:
        c1, c2 = st.columns([1, 2])
        with c1:
            severity_filter = st.multiselect("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                                             default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with c2:
            query = st.text_input("Search detections", placeholder="Rule, title, user or source IP")
        filtered = [a for a in alerts if a["severity"] in severity_filter and
                    query.lower() in " ".join(str(a.get(k, "")) for k in ["title", "username", "src_ip", "rule"]).lower()]
        st.caption(f"{len(filtered)} matching detections · {len(alerts)} total")
        if filtered:
            st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True, height=460)
        else:
            st.info("No alerts match your filters.")
    else:
        st.info("No detections yet. Import sample logs to generate alerts.")


# ===================== AI ANALYST =====================
elif page == "AI Analyst":
    hero(
        "Next-generation security intelligence",
        "AI SOC analyst",
        "An intelligent investigation layer is planned for a future release.",
    )

    st.markdown(
        """
        <div style="
            background:linear-gradient(145deg,#14263d,#101b2c);
            border:1px solid #315274;
            border-radius:18px;
            padding:34px 26px;
            text-align:center;
            margin:12px 0 18px 0;
        ">
            <div style="font-size:3rem;margin-bottom:10px">🧠</div>
            <div style="
                color:#83c7ff;
                font-size:.7rem;
                font-weight:800;
                letter-spacing:.18em;
                text-transform:uppercase;
                margin-bottom:10px;
            ">Coming Soon</div>
            <div style="
                color:#f2f7ff;
                font-family:'Space Grotesk',sans-serif;
                font-size:1.7rem;
                font-weight:700;
                margin-bottom:9px;
            ">AI Intelligence Layer</div>
            <div style="
                color:#aebfd3;
                max-width:650px;
                margin:0 auto;
                line-height:1.65;
                font-size:.9rem;
            ">
                AI-powered alert investigation, threat explanations and
                analyst recommendations are planned for a future release.
                No API key or AI service is required in this version.
            </div>
            <div style="margin-top:20px">
                <span style="
                    display:inline-block;
                    border:1px solid #286b59;
                    background:#10372e;
                    color:#79dfbd;
                    padding:7px 13px;
                    border-radius:30px;
                    font-size:.72rem;
                    font-weight:700;
                ">● CORE SOC DETECTION ACTIVE</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### Planned capabilities")
    feature_cols = st.columns(2)
    planned = [
        ("🔎", "AI threat investigation", "Context-aware analysis of selected security alerts."),
        ("📝", "Automated alert explanation", "Plain-language summaries of detection evidence."),
        ("📋", "Intelligent incident summaries", "Investigation notes and incident timelines."),
        ("🛡️", "Security recommendations", "Defensive next steps for analyst review."),
    ]
    for index, (symbol, title, description) in enumerate(planned):
        with feature_cols[index % 2]:
            st.markdown(
                f"""
                <div style="
                    background:#111d2e;
                    border:1px solid #293c55;
                    border-radius:12px;
                    padding:16px;
                    min-height:125px;
                    margin-bottom:12px;
                ">
                    <div style="font-size:1.25rem">{symbol}</div>
                    <div style="color:#eaf2fc;font-weight:700;margin:7px 0 4px">{title}</div>
                    <div style="color:#91a5bd;font-size:.8rem;line-height:1.5">{description}</div>
                    <div style="color:#76bfff;font-size:.65rem;font-weight:800;letter-spacing:.1em;margin-top:10px">PLANNED</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.info(
        "For now, use Threats and Incidents to review detections and record "
        "analyst decisions. Rule-based detection works without an AI API key."
    )


# ===================== INCIDENTS =====================
elif page == "Incidents":
    hero("Case workflow", "Incident management", "Track triage state and preserve analyst notes for each alert.")
    if not alerts:
        st.info("No incidents available.")
    else:
        choices = {f'{a["title"]} · {a["alert_id"]}': a for a in alerts}
        selected = st.selectbox("Select incident", list(choices))
        incident = choices[selected]
        st.markdown(f'<div class="panel"><span class="status {severity_class(incident["severity"])}">{incident["severity"]}</span>'
                    f'<h3 style="margin:10px 0 4px">{incident["title"]}</h3>'
                    f'<div class="mini-note">Source: {incident["src_ip"] or "Unknown"} · Account: {incident["username"] or "Unknown"}</div>'
                    f'<p>{incident["description"]}</p></div>', unsafe_allow_html=True)
        statuses = ["OPEN", "INVESTIGATING", "RESOLVED"]
        current = incident["status"] if incident["status"] in statuses else "OPEN"
        status = st.selectbox("Workflow status", statuses, index=statuses.index(current))
        notes = st.text_area("Analyst notes", value=incident.get("notes", ""), placeholder="Evidence reviewed, validation steps and outcome...")
        if st.button("Save incident update", type="primary"):
            update_alert(incident["alert_id"], status, notes)
            st.success("Incident updated.")
            st.rerun()


# ===================== REPORTS =====================
elif page == "Reports":
    hero("Export center", "Security reports", "Export alerts and normalized telemetry for offline review.")
    if alerts:
        c1, c2 = st.columns(2)
        c1.download_button("⬇ Download alerts CSV", alerts_to_csv(alerts), "sentinelsoc-alerts.csv", "text/csv", use_container_width=True)
        c2.download_button("⬇ Download HTML report", alerts_to_html(alerts), "sentinelsoc-report.html", "text/html", use_container_width=True)
    else:
        st.info("No alerts available for reporting.")
    if events:
        st.download_button("Download normalized events", pd.DataFrame(events).to_csv(index=False),
                           "sentinelsoc-events.csv", "text/csv")


# ===================== SETTINGS =====================
elif page == "Settings":
    hero("Platform configuration", "Settings", "Review local runtime configuration and integration readiness.")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("Runtime")
        st.write("**Application:** SentinelSOC")
        st.write("**Storage:** SQLite local database")
        st.write("**Telemetry:** Windows / Linux / JSON")
        st.write("**Detection:** Rule-based heuristic engine")
        st.markdown('</div>', unsafe_allow_html=True)
    with c2:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_title("AI integration")
        configured = bool(os.getenv("OPENAI_API_KEY"))
        try:
            configured = configured or bool(st.secrets.get("OPENAI_API_KEY", ""))
        except Exception:
            pass
        st.markdown(f'<span class="status {"status-live" if configured else "status-muted"}">{"● API KEY CONFIGURED" if configured else "○ API KEY NOT CONFIGURED"}</span>', unsafe_allow_html=True)
        st.caption("Configure OPENAI_API_KEY through an environment variable or Streamlit secrets.")
        st.markdown('</div>', unsafe_allow_html=True)
    st.warning("Prototype notice: local SQLite and uploaded files are not a durable production SIEM storage layer.")

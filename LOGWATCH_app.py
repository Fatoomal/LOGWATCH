import io
import re
from datetime import datetime
from collections import Counter

import pandas as pd
import streamlit as st

st.set_page_config(page_title="LOGWATCH | Security Operations", page_icon="🛡️", layout="wide")

# -------------------- Theme --------------------
st.markdown("""
<style>
:root { --bg:#0b1220; --panel:#111c2e; --line:#24344d; --muted:#9aabc2; --cyan:#38bdf8; }
.stApp { background: radial-gradient(circle at 15% 0%, #14243a 0, #0b1220 42%, #080e19 100%); color:#e8eef7; }
.block-container { padding-top: 1.7rem; padding-bottom: 2rem; max-width: 1500px; }
section[data-testid="stSidebar"] { background:#0d1727; border-right:1px solid #24344d; }
section[data-testid="stSidebar"] * { color:#dce7f5; }
.hero { padding:1.4rem 1.6rem; border:1px solid #29415f; border-radius:18px; background:linear-gradient(115deg,rgba(20,43,69,.98),rgba(13,26,44,.92)); margin-bottom:1.2rem; }
.hero h1 { margin:0; font-size:2.25rem; letter-spacing:.08em; color:#f4f8ff; }
.hero p { color:#a9bdd4; margin:.35rem 0 0 0; }
.kicker { color:#38bdf8; font-weight:700; letter-spacing:.16em; font-size:.72rem; }
.panel { border:1px solid #263a55; border-radius:14px; padding:1rem 1.1rem; background:rgba(17,28,46,.78); }
.small-muted { color:#9aabc2; font-size:.88rem; }
div[data-testid="stMetric"] { background:rgba(17,28,46,.82); border:1px solid #263a55; padding:14px 16px; border-radius:13px; }
div[data-testid="stMetricLabel"] { color:#9aabc2; }
div[data-testid="stMetricValue"] { color:#f4f8ff; }
.stButton button, .stDownloadButton button { border-radius:9px; font-weight:650; }
h2, h3 { color:#eaf3ff; }
</style>
""", unsafe_allow_html=True)

# -------------------- Log parsing --------------------
IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
FAILED_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP),
    re.compile(r"authentication failure;.*?rhost=" + IP + r".*?user=(?P<user>\S+)")
]
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from " + IP)
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from " + IP)
SUDO_RE = re.compile(r"sudo:.*?\bUSER=(?P<target>\S+).*?COMMAND=(?P<command>.*)")
SESSION_RE = re.compile(r"session opened for user (?P<user>\S+)")
MONTHS = {m: i for i, m in enumerate(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1)}


def parse_timestamp(line):
    m = re.match(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", line)
    if not m:
        return ""
    month, day, clock = m.groups()
    return f"{month} {int(day)} {clock}"


def parse_logs(text):
    rows = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        event = {"line": line_no, "timestamp": parse_timestamp(line), "event_type": "Other",
                 "username": "", "source_ip": "", "severity": "Info", "details": line}
        found = False
        for pattern in FAILED_PATTERNS:
            m = pattern.search(line)
            if m:
                event.update(event_type="Failed Login", username=m.group("user"), source_ip=m.group("ip"), severity="Medium")
                found = True
                break
        if not found:
            m = INVALID_RE.search(line)
            if m:
                event.update(event_type="Invalid User", username=m.group("user"), source_ip=m.group("ip"), severity="Medium")
                found = True
        if not found:
            m = ACCEPTED_RE.search(line)
            if m:
                event.update(event_type="Successful Login", username=m.group("user"), source_ip=m.group("ip"), severity="Info")
                found = True
        if not found:
            m = SUDO_RE.search(line)
            if m:
                event.update(event_type="Sudo Activity", username=m.group("target"), severity="Review",
                             details=f"{line} | Command: {m.group('command')}")
                found = True
        if not found:
            m = SESSION_RE.search(line)
            if m:
                event.update(event_type="Session Activity", username=m.group("user"), severity="Info")
        rows.append(event)
    return pd.DataFrame(rows)


def analyze_events(df, threshold):
    failed = df[df.event_type.isin(["Failed Login", "Invalid User"]) & (df.source_ip != "")]
    by_ip = failed.groupby("source_ip").size().reset_index(name="failed_attempts") if not failed.empty else pd.DataFrame(columns=["source_ip", "failed_attempts"])
    if not by_ip.empty:
        by_ip["severity"] = by_ip.failed_attempts.apply(lambda n: "High" if n >= threshold * 2 else "Medium" if n >= threshold else "Low")
        by_ip["alert"] = by_ip.failed_attempts.apply(lambda n: "Possible brute-force pattern" if n >= threshold else "Below configured threshold")
        by_ip = by_ip.sort_values("failed_attempts", ascending=False)

    # Correlate failed attempts followed by a successful login from the same source IP.
    successful_ips = set(df.loc[df.event_type == "Successful Login", "source_ip"].dropna())
    follow_up = by_ip[by_ip.source_ip.isin(successful_ips)].copy() if not by_ip.empty else by_ip.copy()
    return by_ip, follow_up


def build_report(filename, df, by_ip, threshold):
    failed_count = int(df.event_type.isin(["Failed Login", "Invalid User"]).sum())
    success_count = int((df.event_type == "Successful Login").sum())
    sudo_count = int((df.event_type == "Sudo Activity").sum())
    suspicious = by_ip[by_ip.failed_attempts >= threshold]
    out = io.StringIO()
    out.write("LOGWATCH | SECURITY ANALYSIS REPORT\n")
    out.write("=" * 44 + "\n\n")
    out.write(f"Source file: {filename}\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    out.write(f"Events analyzed: {len(df)}\nFailed/invalid logins: {failed_count}\nSuccessful logins: {success_count}\nSudo events: {sudo_count}\nDetection threshold: {threshold}\n\n")
    out.write("POSSIBLE BRUTE-FORCE SOURCES\n" + "-" * 30 + "\n")
    out.write(suspicious.to_string(index=False) if not suspicious.empty else "No source reached the configured threshold.")
    out.write("\n\nASSESSMENT LIMITATION\n")
    out.write("Alerts identify suspicious log patterns and require analyst validation. They are not proof of compromise.\n")
    out.write("This prototype analyzes uploaded authentication logs; it does not perform live monitoring or block traffic.\n")
    return out.getvalue()

# -------------------- Header --------------------
st.markdown("""
<div class="hero">
  <div class="kicker">SECURITY OPERATIONS • LINUX AUTHENTICATION MONITORING</div>
  <h1>🛡️ LOGWATCH</h1>
  <p>Linux Log Analysis &amp; Intrusion Detection Dashboard</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## ⚙️ Detection configuration")
    threshold = st.slider("Failed-login threshold", 3, 15, 5)
    st.caption("Raise a possible brute-force alert when one source IP reaches this number of failed or invalid login events.")
    st.divider()
    st.markdown("### Supported input")
    st.write("Linux authentication logs in plain-text `.log` or `.txt` format, such as `/var/log/auth.log`.")
    st.divider()
    st.markdown("### Detection scope")
    st.caption("Failed logins • Invalid users • Successful logins • Sudo activity • Session activity")

left, right = st.columns([3, 1])
with left:
    st.markdown("### Analysis workspace")
    st.markdown('<div class="small-muted">Upload an authentication log to parse events, identify suspicious login concentrations, and prepare an incident review.</div>', unsafe_allow_html=True)
with right:
    st.markdown('<div class="panel"><span class="kicker">PROTOTYPE STATUS</span><br><b>RULE-BASED ANALYSIS</b><br><span class="small-muted">Uploaded-file processing</span></div>', unsafe_allow_html=True)

uploaded = st.file_uploader("Choose Linux authentication log", type=["log", "txt"], help="Upload a plain-text Linux auth.log file.")

if uploaded is None:
    st.info("No log file uploaded yet. Upload a Linux authentication log to start the analysis.")
    a, b, c = st.columns(3)
    a.metric("Event parsing", "Ready")
    b.metric("Brute-force rules", "Ready")
    c.metric("Incident reporting", "Ready")
    st.markdown("#### What the prototype examines")
    x, y, z = st.columns(3)
    with x:
        st.markdown('<div class="panel"><b>Authentication events</b><p class="small-muted">Failed and successful SSH login attempts, including invalid usernames.</p></div>', unsafe_allow_html=True)
    with y:
        st.markdown('<div class="panel"><b>Source-IP patterns</b><p class="small-muted">Repeated failed attempts grouped by source IP and compared with a configurable threshold.</p></div>', unsafe_allow_html=True)
    with z:
        st.markdown('<div class="panel"><b>Privilege activity</b><p class="small-muted">Sudo-related log entries highlighted for analyst review.</p></div>', unsafe_allow_html=True)
else:
    try:
        raw_content = uploaded.getvalue().decode("utf-8", errors="replace")
        df = parse_logs(raw_content)
        if df.empty:
            st.warning("The uploaded file contains no readable log entries.")
        else:
            by_ip, follow_up = analyze_events(df, threshold)
            failed_count = int(df.event_type.isin(["Failed Login", "Invalid User"]).sum())
            success_count = int((df.event_type == "Successful Login").sum())
            sudo_count = int((df.event_type == "Sudo Activity").sum())
            suspicious = by_ip[by_ip.failed_attempts >= threshold] if not by_ip.empty else by_ip

            st.success(f"Analysis completed — {len(df):,} log entries processed from {uploaded.name}.")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Events analyzed", f"{len(df):,}")
            m2.metric("Failed / invalid logins", f"{failed_count:,}")
            m3.metric("Possible brute-force IPs", f"{len(suspicious):,}")
            m4.metric("Sudo events", f"{sudo_count:,}")

            st.markdown("### 🚨 Security alerts")
            if suspicious.empty:
                st.success("No source IP reached the configured failed-login threshold in this file.")
            else:
                for _, row in suspicious.iterrows():
                    st.error(f"{row.severity} severity  |  {row.source_ip}  |  {int(row.failed_attempts)} failed/invalid login events — possible brute-force pattern.")

            if not follow_up.empty:
                st.warning("Analyst review recommended: at least one IP with repeated failed attempts also appears in successful-login events. This correlation is a suspicious indicator, not proof of account compromise.")
                st.dataframe(follow_up, use_container_width=True, hide_index=True)

            st.markdown("### 📊 Activity overview")
            chart1, chart2 = st.columns(2)
            with chart1:
                st.markdown("**Events by category**")
                counts = df.event_type.value_counts().rename_axis("Event type").reset_index(name="Count")
                st.bar_chart(counts.set_index("Event type"))
            with chart2:
                st.markdown("**Failed attempts by source IP**")
                if not by_ip.empty:
                    st.bar_chart(by_ip.set_index("source_ip")["failed_attempts"])
                else:
                    st.caption("No source-IP failed-login events were identified.")

            st.markdown("### 🔎 Incident review")
            if suspicious.empty:
                st.caption("There are currently no brute-force threshold incidents to review.")
            else:
                st.dataframe(suspicious, use_container_width=True, hide_index=True)

            st.markdown("### 📋 Parsed security events")
            event_types = sorted(df.event_type.unique().tolist())
            selected_types = st.multiselect("Filter by event type", event_types, default=event_types)
            filtered = df[df.event_type.isin(selected_types)]
            st.dataframe(filtered, use_container_width=True, hide_index=True, height=360)

            report = build_report(uploaded.name, df, by_ip, threshold)
            d1, d2 = st.columns(2)
            with d1:
                st.download_button("⬇️ Download security report", report, file_name="LOGWATCH_security_report.txt", mime="text/plain", use_container_width=True)
            with d2:
                st.download_button("⬇️ Export parsed events (CSV)", df.to_csv(index=False).encode("utf-8-sig"), file_name="LOGWATCH_parsed_events.csv", mime="text/csv", use_container_width=True)

            with st.expander("ℹ️ Detection methodology & limitations"):
                st.write("LOGWATCH uses rule-based parsing of uploaded Linux authentication logs. Repeated failed or invalid login events are grouped by source IP and compared with the configured threshold. Sudo entries are surfaced for manual review. If the same IP appears in both failed and successful login events, the dashboard flags the correlation for analyst attention.")
                st.write("The prototype does not establish malicious intent, confirm compromise, monitor systems continuously, or block IP addresses. Findings must be validated by a security analyst.")
    except Exception as exc:
        st.error(f"Unable to analyze the uploaded file: {exc}")
        st.exception(exc)

st.divider()
st.caption("LOGWATCH • Academic security analytics prototype | Rule-based analysis of uploaded Linux authentication logs")

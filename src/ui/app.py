"""
CyberCoPilot — Main Streamlit Dashboard
AI-Powered SOC Assistant built on Snowflake Cortex
"""

import os
import streamlit as st
import pandas as pd
import snowflake.connector
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CyberCoPilot — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Snowflake connection (cached) ─────────────────────────────────────────────
@st.cache_resource
def get_conn():
    return snowflake.connector.connect(
        account=os.environ["SNOWFLAKE_ACCOUNT"],
        user=os.environ["SNOWFLAKE_USER"],
        password=os.environ["SNOWFLAKE_PASSWORD"],
        warehouse=os.environ.get("SNOWFLAKE_WAREHOUSE", "COMPUTE_WH"),
        database="CYBERCOPILOT_DB",
        schema="SOC",
        role=os.environ.get("SNOWFLAKE_ROLE", "SYSADMIN"),
    )


def query(sql: str, params=None) -> pd.DataFrame:
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute(sql, params or ())
        cols = [d[0] for d in cur.description]
        return pd.DataFrame(cur.fetchall(), columns=cols)


def run_sql(sql: str):
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall()


# ── Sidebar ───────────────────────────────────────────────────────────────────
st.sidebar.image("https://upload.wikimedia.org/wikipedia/commons/f/ff/Snowflake_Logo.svg", width=150)
st.sidebar.title("🛡️ CyberCoPilot")
st.sidebar.caption("AI-Powered SOC Assistant")
page = st.sidebar.radio("Navigation", [
    "🏠 Dashboard",
    "🚨 Active Threats",
    "🔍 Log Explorer",
    "💬 AI Analyst (CoCo)",
    "📄 Incident Reports",
])
st.sidebar.divider()
if st.sidebar.button("🔄 Refresh Data"):
    st.cache_data.clear()
    st.rerun()

st.sidebar.caption(f"Last updated: {datetime.now().strftime('%H:%M:%S')}")

# ── DASHBOARD PAGE ────────────────────────────────────────────────────────────
if page == "🏠 Dashboard":
    st.title("🛡️ CyberCoPilot — SOC Dashboard")
    st.caption("Real-time threat monitoring powered by Snowflake Cortex AI")

    # KPI row
    col1, col2, col3, col4 = st.columns(4)
    try:
        total_logs = query("SELECT COUNT(*) AS C FROM RAW_LOGS").iloc[0, 0]
        open_alerts = query("SELECT COUNT(*) AS C FROM THREAT_ALERTS WHERE STATUS != 'RESOLVED'").iloc[0, 0]
        critical = query("SELECT COUNT(*) AS C FROM THREAT_ALERTS WHERE SEVERITY='CRITICAL' AND STATUS!='RESOLVED'").iloc[0, 0]
        logs_24h = query("SELECT COUNT(*) AS C FROM RAW_LOGS WHERE TIMESTAMP >= DATEADD('hour',-24,CURRENT_TIMESTAMP())").iloc[0, 0]

        col1.metric("Total Logs", f"{total_logs:,}")
        col2.metric("Open Alerts", open_alerts, delta=None)
        col3.metric("🔴 Critical", critical)
        col4.metric("Events (24h)", f"{logs_24h:,}")
    except Exception as e:
        st.error(f"Could not load metrics: {e}")

    st.divider()

    # Charts
    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("📊 Events by Hour (Last 24h)")
        try:
            df = query("""
                SELECT DATE_TRUNC('hour', TIMESTAMP) AS HOUR,
                       COUNT(*) AS EVENTS
                FROM RAW_LOGS
                WHERE TIMESTAMP >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
                GROUP BY 1 ORDER BY 1
            """)
            if not df.empty:
                st.line_chart(df.set_index("HOUR")["EVENTS"])
            else:
                st.info("No data yet.")
        except Exception as e:
            st.warning(f"Chart error: {e}")

    with col_right:
        st.subheader("🥧 Alerts by Severity")
        try:
            df = query("""
                SELECT SEVERITY, COUNT(*) AS CNT
                FROM THREAT_ALERTS
                GROUP BY SEVERITY
            """)
            if not df.empty:
                st.bar_chart(df.set_index("SEVERITY")["CNT"])
            else:
                st.info("No alerts yet.")
        except Exception as e:
            st.warning(f"Chart error: {e}")

    # Recent alerts table
    st.subheader("🚨 Recent Alerts")
    try:
        df = query("""
            SELECT DETECTED_AT, THREAT_TYPE, SEVERITY, SOURCE_IP,
                   TARGET, STATUS, LEFT(AI_EXPLANATION, 120) AS SUMMARY
            FROM THREAT_ALERTS
            ORDER BY DETECTED_AT DESC
            LIMIT 10
        """)
        if not df.empty:
            def color_severity(val):
                colors = {"CRITICAL": "background-color: #ff4444; color: white",
                          "HIGH": "background-color: #ff8800; color: white",
                          "MEDIUM": "background-color: #ffcc00",
                          "LOW": "background-color: #88cc00"}
                return colors.get(val, "")
            st.dataframe(df.style.applymap(color_severity, subset=["SEVERITY"]),
                         use_container_width=True)
        else:
            st.info("No alerts yet. Run setup/init_schema.py to load sample data.")
    except Exception as e:
        st.warning(f"Table error: {e}")


# ── ACTIVE THREATS PAGE ───────────────────────────────────────────────────────
elif page == "🚨 Active Threats":
    st.title("🚨 Active Threats")

    try:
        df = query("SELECT * FROM ACTIVE_THREATS")
        if df.empty:
            st.success("✅ No active threats detected!")
        else:
            for _, row in df.iterrows():
                severity_emoji = {"CRITICAL": "🔴", "HIGH": "🟠",
                                  "MEDIUM": "🟡", "LOW": "🟢"}.get(row.get("SEVERITY", ""), "⚪")
                with st.expander(
                    f"{severity_emoji} [{row.get('SEVERITY','')}] {row.get('THREAT_TYPE','').replace('_',' ').title()} — {row.get('SOURCE_IP','')}",
                    expanded=row.get("SEVERITY") in ("CRITICAL", "HIGH")
                ):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Source IP", row.get("SOURCE_IP", "—"))
                    c2.metric("Target", row.get("TARGET", "—"))
                    c3.metric("Minutes Open", row.get("MINUTES_OPEN", "—"))

                    st.info(f"**AI Explanation:** {row.get('AI_EXPLANATION', '—')}")
                    st.warning(f"**Recommended Action:** {row.get('RECOMMENDED_ACTION', '—')}")

                    col_a, col_b = st.columns(2)
                    if col_a.button("✅ Mark Resolved", key=f"resolve_{row.get('ALERT_ID','')}"):
                        run_sql(f"UPDATE THREAT_ALERTS SET STATUS='RESOLVED' WHERE ALERT_ID='{row.get('ALERT_ID')}'")
                        st.success("Marked as resolved.")
                        st.rerun()
                    if col_b.button("🔄 Mark In Progress", key=f"inprog_{row.get('ALERT_ID','')}"):
                        run_sql(f"UPDATE THREAT_ALERTS SET STATUS='IN_PROGRESS' WHERE ALERT_ID='{row.get('ALERT_ID')}'")
                        st.info("Status updated.")
                        st.rerun()
    except Exception as e:
        st.error(f"Error loading threats: {e}")

    st.divider()
    if st.button("🔍 Run Brute Force Detection Now"):
        try:
            run_sql("CALL DETECT_BRUTE_FORCE()")
            st.success("Detection complete! Refresh to see new alerts.")
        except Exception as e:
            st.error(f"Detection error: {e}")


# ── LOG EXPLORER PAGE ─────────────────────────────────────────────────────────
elif page == "🔍 Log Explorer":
    st.title("🔍 Log Explorer")

    col1, col2, col3 = st.columns(3)
    log_type = col1.selectbox("Log Type", ["All", "firewall", "auth", "network", "ids"])
    action = col2.selectbox("Action", ["All", "ALLOW", "DENY", "DROP"])
    hours = col3.slider("Last N hours", 1, 48, 24)

    filters = [f"TIMESTAMP >= DATEADD('hour', -{hours}, CURRENT_TIMESTAMP())"]
    if log_type != "All":
        filters.append(f"LOG_TYPE = '{log_type}'")
    if action != "All":
        filters.append(f"ACTION = '{action}'")

    where = " AND ".join(filters)

    ip_filter = st.text_input("Filter by Source IP (optional)", "")
    if ip_filter:
        where += f" AND SOURCE_IP = '{ip_filter}'"

    try:
        df = query(f"""
            SELECT TIMESTAMP, SOURCE_IP, DEST_IP, DEST_PORT,
                   PROTOCOL, BYTES_SENT, ACTION, LOG_TYPE, USERNAME, RAW_MESSAGE
            FROM RAW_LOGS
            WHERE {where}
            ORDER BY TIMESTAMP DESC
            LIMIT 500
        """)
        st.caption(f"Showing {len(df)} rows (max 500)")
        st.dataframe(df, use_container_width=True)
    except Exception as e:
        st.error(f"Query error: {e}")


# ── AI ANALYST PAGE ───────────────────────────────────────────────────────────
elif page == "💬 AI Analyst (CoCo)":
    st.title("💬 AI Analyst")
    st.caption("Ask questions about your security data in natural language — powered by Snowflake Cortex AI")

    if "messages" not in st.session_state:
        st.session_state.messages = [
            {"role": "assistant", "content":
             "👋 Hi! I'm your AI SOC analyst. Ask me anything about your security logs.\n\n"
             "**Example questions:**\n"
             "- How many failed logins in the last hour?\n"
             "- Which IPs have the most denied connections?\n"
             "- Are there any brute force attempts?\n"
             "- Show me suspicious large data transfers"}
        ]

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    QUESTION_TO_SQL = {
        "failed login": """
            SELECT SOURCE_IP, USERNAME, COUNT(*) AS FAILED_ATTEMPTS
            FROM RAW_LOGS
            WHERE LOG_TYPE='auth' AND ACTION='DENY'
            AND TIMESTAMP >= DATEADD('hour', -1, CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP, USERNAME
            ORDER BY FAILED_ATTEMPTS DESC LIMIT 10
        """,
        "brute force": "SELECT * FROM BRUTE_FORCE_CANDIDATES LIMIT 10",
        "denied": """
            SELECT SOURCE_IP, COUNT(*) AS DENIED_COUNT
            FROM RAW_LOGS WHERE ACTION='DENY'
            AND TIMESTAMP >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP ORDER BY DENIED_COUNT DESC LIMIT 10
        """,
        "large transfer": """
            SELECT SOURCE_IP, DEST_IP, BYTES_SENT, TIMESTAMP
            FROM RAW_LOGS
            WHERE BYTES_SENT > 1000000 AND LOG_TYPE='network'
            ORDER BY BYTES_SENT DESC LIMIT 10
        """,
        "port scan": """
            SELECT SOURCE_IP, COUNT(DISTINCT DEST_PORT) AS PORTS_SCANNED
            FROM RAW_LOGS
            WHERE TIMESTAMP >= DATEADD('hour', -1, CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP HAVING PORTS_SCANNED > 20
            ORDER BY PORTS_SCANNED DESC
        """,
        "alert": "SELECT * FROM ACTIVE_THREATS LIMIT 10",
        "threat": "SELECT * FROM ACTIVE_THREATS LIMIT 10",
        "top ip": """
            SELECT SOURCE_IP, COUNT(*) AS EVENTS
            FROM RAW_LOGS
            WHERE TIMESTAMP >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP ORDER BY EVENTS DESC LIMIT 10
        """,
    }

    if prompt := st.chat_input("Ask your security question..."):
        st.session_state.messages.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("Analyzing..."):
                # Match keyword to SQL
                sql = None
                prompt_lower = prompt.lower()
                for keyword, mapped_sql in QUESTION_TO_SQL.items():
                    if keyword in prompt_lower:
                        sql = mapped_sql
                        break

                if sql:
                    try:
                        df = query(sql)
                        response = f"Here's what I found:\n\n"
                        st.markdown(response)
                        st.dataframe(df, use_container_width=True)

                        # Cortex AI natural language summary
                        try:
                            summary_sql = f"""
                                SELECT SNOWFLAKE.CORTEX.COMPLETE(
                                    'mistral-large2',
                                    'You are a SOC analyst. Summarize these security findings in 2-3 sentences 
                                     and state the risk level (Low/Medium/High/Critical).
                                     Data: {df.head(5).to_string()}
                                     Question asked: {prompt}'
                                ) AS ANALYSIS
                            """
                            ai_df = query(summary_sql)
                            analysis = ai_df.iloc[0, 0] if not ai_df.empty else ""
                            if analysis:
                                st.info(f"🤖 **AI Analysis:** {analysis}")
                                response += f"\n\n🤖 **AI Analysis:** {analysis}"
                        except Exception:
                            pass  # Cortex not available, skip

                        st.session_state.messages.append({"role": "assistant", "content": response})
                    except Exception as e:
                        err = f"❌ Query error: {e}"
                        st.error(err)
                        st.session_state.messages.append({"role": "assistant", "content": err})
                else:
                    fallback = (
                        "I understand you're asking about: **" + prompt + "**\n\n"
                        "Try asking about:\n"
                        "- failed logins\n- brute force\n- denied connections\n"
                        "- large transfers\n- port scans\n- active threats"
                    )
                    st.markdown(fallback)
                    st.session_state.messages.append({"role": "assistant", "content": fallback})


# ── INCIDENT REPORTS PAGE ─────────────────────────────────────────────────────
elif page == "📄 Incident Reports":
    st.title("📄 Incident Reports")

    # Generate report for an alert
    st.subheader("Generate New Report")
    try:
        alerts_df = query("""
            SELECT ALERT_ID, THREAT_TYPE, SEVERITY, SOURCE_IP, DETECTED_AT
            FROM THREAT_ALERTS WHERE STATUS != 'RESOLVED'
            ORDER BY DETECTED_AT DESC LIMIT 20
        """)
        if not alerts_df.empty:
            alert_options = {
                f"[{r.SEVERITY}] {r.THREAT_TYPE} — {r.SOURCE_IP}": r.ALERT_ID
                for r in alerts_df.itertuples()
            }
            selected = st.selectbox("Select Alert", list(alert_options.keys()))

            if st.button("📝 Generate AI Incident Report"):
                alert_id = alert_options[selected]
                alert = query(f"SELECT * FROM THREAT_ALERTS WHERE ALERT_ID='{alert_id}'").iloc[0]
                with st.spinner("Generating report with Cortex AI..."):
                    try:
                        report_sql = f"""
                            SELECT SNOWFLAKE.CORTEX.COMPLETE(
                                'mistral-large2',
                                'You are a senior SOC analyst. Write a formal incident report.
                                Include: Executive Summary, Timeline, Impact Assessment, 
                                Response Actions Taken, Recommendations.
                                Incident data:
                                - Type: {alert.get("THREAT_TYPE", "")}
                                - Severity: {alert.get("SEVERITY", "")}
                                - Source IP: {alert.get("SOURCE_IP", "")}
                                - Target: {alert.get("TARGET", "")}
                                - Detected: {alert.get("DETECTED_AT", "")}
                                - Details: {alert.get("AI_EXPLANATION", "")}'
                            ) AS REPORT
                        """
                        report_df = query(report_sql)
                        report_text = report_df.iloc[0, 0] if not report_df.empty else "Report generation failed."
                        st.markdown("---")
                        st.subheader(f"Incident Report — {alert.get('THREAT_TYPE', '').replace('_', ' ').title()}")
                        st.markdown(report_text)

                        # Save to DB
                        run_sql(f"""
                            INSERT INTO INCIDENT_REPORTS (ALERT_ID, TITLE, SUMMARY)
                            VALUES ('{alert_id}',
                                    '{alert.get("THREAT_TYPE","")}: {alert.get("SOURCE_IP","")}',
                                    $${report_text[:3900]}$$)
                        """)
                        st.success("Report saved to database.")
                    except Exception as e:
                        st.warning(f"Cortex AI not available ({e}). Showing basic report.")
                        st.markdown(f"""
                        **INCIDENT REPORT**

                        **Type:** {alert.get("THREAT_TYPE", "").replace("_", " ").title()}
                        **Severity:** {alert.get("SEVERITY", "")}
                        **Source IP:** {alert.get("SOURCE_IP", "")}
                        **Target:** {alert.get("TARGET", "")}
                        **Detected:** {alert.get("DETECTED_AT", "")}

                        **Summary:** {alert.get("AI_EXPLANATION", "")}

                        **Recommended Action:** {alert.get("RECOMMENDED_ACTION", "")}
                        """)
        else:
            st.info("No open alerts to report on.")
    except Exception as e:
        st.error(f"Error: {e}")

    # Existing reports
    st.divider()
    st.subheader("Existing Reports")
    try:
        reports = query("""
            SELECT r.REPORT_ID, r.GENERATED_AT, r.TITLE,
                   LEFT(r.SUMMARY, 200) AS PREVIEW
            FROM INCIDENT_REPORTS r
            ORDER BY r.GENERATED_AT DESC LIMIT 20
        """)
        if reports.empty:
            st.info("No reports generated yet.")
        else:
            st.dataframe(reports, use_container_width=True)
    except Exception as e:
        st.warning(f"Could not load reports: {e}")

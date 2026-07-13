"""
CyberCoPilot — Main Streamlit Dashboard
AI-Powered SOC Assistant built on Snowflake + Groq AI
"""

import os
import streamlit as st
import pandas as pd
import snowflake.connector
from groq import Groq
from datetime import datetime

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CyberCoPilot — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Load env ──────────────────────────────────────────────────────────────────
def load_env():
    env = {}
    env_path = os.path.join(os.path.dirname(__file__), '../../.env')
    try:
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    env[k] = v
    except Exception:
        pass
    # Also check os.environ
    for key in ["SNOWFLAKE_ACCOUNT","SNOWFLAKE_USER","SNOWFLAKE_PASSWORD",
                "SNOWFLAKE_WAREHOUSE","SNOWFLAKE_ROLE","GROQ_API_KEY"]:
        if key in os.environ:
            env[key] = os.environ[key]
    return env

ENV = load_env()

# ── Snowflake connection (cached) ─────────────────────────────────────────────
@st.cache_resource
def get_conn():
    return snowflake.connector.connect(
        account=ENV["SNOWFLAKE_ACCOUNT"],
        user=ENV["SNOWFLAKE_USER"],
        password=ENV["SNOWFLAKE_PASSWORD"],
        warehouse=ENV.get("SNOWFLAKE_WAREHOUSE", "COMPUTE_WH"),
        database="CYBERCOPILOT_DB",
        schema="SOC",
        role=ENV.get("SNOWFLAKE_ROLE", "SYSADMIN"),
    )

# ── Groq AI client ────────────────────────────────────────────────────────────
@st.cache_resource
def get_groq():
    api_key = ENV.get("GROQ_API_KEY", "")
    if not api_key:
        return None
    return Groq(api_key=api_key)

def ai_complete(prompt: str, system: str = "You are a senior cybersecurity SOC analyst.") -> str:
    """Call Groq LLaMA for AI analysis. Falls back to rule-based if no key."""
    client = get_groq()
    if client is None:
        return None
    try:
        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system},
                {"role": "user",   "content": prompt},
            ],
            max_tokens=512,
            temperature=0.3,
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        return f"AI error: {e}"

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
with st.sidebar:
    st.image("https://upload.wikimedia.org/wikipedia/commons/f/ff/Snowflake_Logo.svg", width=140)
    st.title("🛡️ CyberCoPilot")
    st.caption("AI-Powered SOC Assistant")

    page = st.radio("Navigation", [
        "🏠 Dashboard",
        "🚨 Active Threats",
        "🔍 Log Explorer",
        "💬 AI Analyst",
        "📄 Incident Reports",
    ])

    st.divider()

    # Groq API key input
    groq_key = ENV.get("GROQ_API_KEY", "")
    if not groq_key:
        st.warning("⚠️ Groq API key not set")
        groq_input = st.text_input("Enter Groq API Key", type="password",
                                   placeholder="gsk_...")
        if groq_input:
            ENV["GROQ_API_KEY"] = groq_input
            st.cache_resource.clear()
            st.success("✅ API key set!")
    else:
        st.success("✅ AI Engine: Groq LLaMA3")

    st.divider()
    if st.button("🔄 Refresh"):
        st.cache_data.clear()
        st.rerun()
    st.caption(f"Updated: {datetime.now().strftime('%H:%M:%S')}")

# ── DASHBOARD ─────────────────────────────────────────────────────────────────
if page == "🏠 Dashboard":
    st.title("🛡️ CyberCoPilot — SOC Dashboard")
    st.caption("Real-time threat monitoring | Snowflake + Groq LLaMA3 AI")

    col1, col2, col3, col4 = st.columns(4)
    try:
        total_logs  = query("SELECT COUNT(*) AS C FROM RAW_LOGS").iloc[0,0]
        open_alerts = query("SELECT COUNT(*) AS C FROM THREAT_ALERTS WHERE STATUS!='RESOLVED'").iloc[0,0]
        critical    = query("SELECT COUNT(*) AS C FROM THREAT_ALERTS WHERE SEVERITY='CRITICAL' AND STATUS!='RESOLVED'").iloc[0,0]
        logs_24h    = query("SELECT COUNT(*) AS C FROM RAW_LOGS WHERE TIMESTAMP>=DATEADD('hour',-24,CURRENT_TIMESTAMP())").iloc[0,0]
        col1.metric("📋 Total Logs",    f"{total_logs:,}")
        col2.metric("🚨 Open Alerts",   open_alerts)
        col3.metric("🔴 Critical",      critical)
        col4.metric("⚡ Events (24h)",  f"{logs_24h:,}")
    except Exception as e:
        st.error(f"Metrics error: {e}")

    st.divider()
    col_l, col_r = st.columns(2)

    with col_l:
        st.subheader("📊 Events by Hour (Last 24h)")
        try:
            df = query("""
                SELECT DATE_TRUNC('hour',TIMESTAMP) AS HOUR, COUNT(*) AS EVENTS
                FROM RAW_LOGS WHERE TIMESTAMP>=DATEADD('hour',-24,CURRENT_TIMESTAMP())
                GROUP BY 1 ORDER BY 1
            """)
            if not df.empty:
                df.columns = [c.upper() for c in df.columns]
                st.line_chart(df.set_index("HOUR")["EVENTS"])
            else:
                st.info("No data yet.")
        except Exception as e:
            st.warning(str(e))

    with col_r:
        st.subheader("📊 Alerts by Severity")
        try:
            df = query("SELECT SEVERITY, COUNT(*) AS CNT FROM THREAT_ALERTS GROUP BY SEVERITY")
            if not df.empty:
                df.columns = [c.upper() for c in df.columns]
                st.bar_chart(df.set_index("SEVERITY")["CNT"])
            else:
                st.info("No alerts yet.")
        except Exception as e:
            st.warning(str(e))

    st.subheader("🚨 Recent Alerts")
    try:
        df = query("""
            SELECT DETECTED_AT, THREAT_TYPE, SEVERITY, SOURCE_IP, TARGET,
                   STATUS, LEFT(AI_EXPLANATION,100) AS SUMMARY
            FROM THREAT_ALERTS ORDER BY DETECTED_AT DESC LIMIT 10
        """)
        if not df.empty:
            df.columns = [c.upper() for c in df.columns]
            def color_sev(val):
                c = {"CRITICAL":"background-color:#ff4444;color:white",
                     "HIGH":"background-color:#ff8800;color:white",
                     "MEDIUM":"background-color:#ffcc00",
                     "LOW":"background-color:#88cc00"}
                return c.get(str(val),"")
            st.dataframe(
                df.style.map(color_sev, subset=["SEVERITY"]),
                use_container_width=True
            )
        else:
            st.info("No alerts yet.")
    except Exception as e:
        st.warning(str(e))

# ── ACTIVE THREATS ────────────────────────────────────────────────────────────
elif page == "🚨 Active Threats":
    st.title("🚨 Active Threats")

    try:
        df = query("SELECT * FROM ACTIVE_THREATS")
        if df.empty:
            st.success("✅ No active threats!")
        else:
            df.columns = [c.upper() for c in df.columns]
            for _, row in df.iterrows():
                sev = row.get("SEVERITY","")
                emoji = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}.get(sev,"⚪")
                with st.expander(
                    f"{emoji} [{sev}] {str(row.get('THREAT_TYPE','')).replace('_',' ').title()} — {row.get('SOURCE_IP','')}",
                    expanded=sev in ("CRITICAL","HIGH")
                ):
                    c1,c2,c3 = st.columns(3)
                    c1.metric("Source IP",    row.get("SOURCE_IP","—"))
                    c2.metric("Target",       row.get("TARGET","—"))
                    c3.metric("Minutes Open", row.get("MINUTES_OPEN","—"))

                    st.info(f"**Explanation:** {row.get('AI_EXPLANATION','—')}")
                    st.warning(f"**Recommended Action:** {row.get('RECOMMENDED_ACTION','—')}")

                    # AI deep analysis button
                    if st.button(f"🤖 AI Deep Analysis", key=f"ai_{row.get('ALERT_ID','')}"):
                        with st.spinner("Analyzing with Groq LLaMA3..."):
                            analysis = ai_complete(
                                f"""Analyze this cybersecurity threat in detail:
Type: {row.get('THREAT_TYPE','')}
Severity: {sev}
Source IP: {row.get('SOURCE_IP','')}
Target: {row.get('TARGET','')}
Details: {row.get('AI_EXPLANATION','')}

Provide:
1. Attack vector explanation (2 sentences)
2. Potential damage if not stopped
3. Step-by-step response actions (numbered list)
4. Prevention recommendations for future
Keep response concise and actionable."""
                            )
                            if analysis:
                                st.markdown(f"**🤖 AI Deep Analysis:**\n\n{analysis}")
                            else:
                                st.warning("Set Groq API key in sidebar to enable AI analysis.")

                    ca, cb = st.columns(2)
                    if ca.button("✅ Resolve", key=f"res_{row.get('ALERT_ID','')}"):
                        run_sql(f"UPDATE THREAT_ALERTS SET STATUS='RESOLVED' WHERE ALERT_ID='{row.get('ALERT_ID')}'")
                        st.success("Resolved.")
                        st.rerun()
                    if cb.button("🔄 In Progress", key=f"inp_{row.get('ALERT_ID','')}"):
                        run_sql(f"UPDATE THREAT_ALERTS SET STATUS='IN_PROGRESS' WHERE ALERT_ID='{row.get('ALERT_ID')}'")
                        st.rerun()
    except Exception as e:
        st.error(str(e))

    st.divider()
    if st.button("🔍 Run Brute Force Detection"):
        try:
            run_sql("CALL DETECT_BRUTE_FORCE()")
            st.success("Detection complete! Refresh to see new alerts.")
        except Exception as e:
            st.error(str(e))

# ── LOG EXPLORER ──────────────────────────────────────────────────────────────
elif page == "🔍 Log Explorer":
    st.title("🔍 Log Explorer")

    c1,c2,c3 = st.columns(3)
    log_type = c1.selectbox("Log Type", ["All","firewall","auth","network","ids"])
    action   = c2.selectbox("Action",   ["All","ALLOW","DENY","DROP"])
    hours    = c3.slider("Last N hours", 1, 48, 24)

    filters = [f"TIMESTAMP >= DATEADD('hour',{-hours},CURRENT_TIMESTAMP())"]
    if log_type != "All": filters.append(f"LOG_TYPE='{log_type}'")
    if action   != "All": filters.append(f"ACTION='{action}'")

    ip = st.text_input("Filter by Source IP (optional)")
    if ip: filters.append(f"SOURCE_IP='{ip}'")

    try:
        df = query(f"""
            SELECT TIMESTAMP,SOURCE_IP,DEST_IP,DEST_PORT,PROTOCOL,
                   BYTES_SENT,ACTION,LOG_TYPE,USERNAME,RAW_MESSAGE
            FROM RAW_LOGS WHERE {' AND '.join(filters)}
            ORDER BY TIMESTAMP DESC LIMIT 500
        """)
        st.caption(f"Showing {len(df)} rows (max 500)")
        st.dataframe(df, use_container_width=True)
    except Exception as e:
        st.error(str(e))

# ── AI ANALYST ────────────────────────────────────────────────────────────────
elif page == "💬 AI Analyst":
    st.title("💬 AI Analyst")
    st.caption("Ask questions about your security data — powered by Groq LLaMA3 70B + Snowflake")

    if "messages" not in st.session_state:
        st.session_state.messages = [{"role":"assistant","content":
            "👋 Hi! I'm your AI SOC analyst powered by **Groq LLaMA3**.\n\n"
            "**Try asking:**\n"
            "- How many failed logins in the last hour?\n"
            "- Which IPs have the most denied connections?\n"
            "- Are there any brute force attempts?\n"
            "- Show me suspicious large data transfers\n"
            "- What are the active threats?"}]

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    KEYWORD_SQL = {
        "failed login":     "SELECT SOURCE_IP,USERNAME,COUNT(*) AS FAILED FROM RAW_LOGS WHERE LOG_TYPE='auth' AND ACTION='DENY' AND TIMESTAMP>=DATEADD('hour',-1,CURRENT_TIMESTAMP()) GROUP BY SOURCE_IP,USERNAME ORDER BY FAILED DESC LIMIT 10",
        "brute force":      "SELECT * FROM BRUTE_FORCE_CANDIDATES LIMIT 10",
        "denied":           "SELECT SOURCE_IP,COUNT(*) AS DENIED FROM RAW_LOGS WHERE ACTION='DENY' AND TIMESTAMP>=DATEADD('hour',-24,CURRENT_TIMESTAMP()) GROUP BY SOURCE_IP ORDER BY DENIED DESC LIMIT 10",
        "large transfer":   "SELECT SOURCE_IP,DEST_IP,BYTES_SENT,TIMESTAMP FROM RAW_LOGS WHERE BYTES_SENT>1000000 ORDER BY BYTES_SENT DESC LIMIT 10",
        "port scan":        "SELECT SOURCE_IP,COUNT(DISTINCT DEST_PORT) AS PORTS FROM RAW_LOGS WHERE TIMESTAMP>=DATEADD('hour',-1,CURRENT_TIMESTAMP()) GROUP BY SOURCE_IP HAVING PORTS>20 ORDER BY PORTS DESC",
        "alert":            "SELECT DETECTED_AT,THREAT_TYPE,SEVERITY,SOURCE_IP,TARGET,STATUS FROM THREAT_ALERTS ORDER BY DETECTED_AT DESC LIMIT 10",
        "threat":           "SELECT DETECTED_AT,THREAT_TYPE,SEVERITY,SOURCE_IP,TARGET,STATUS FROM THREAT_ALERTS ORDER BY DETECTED_AT DESC LIMIT 10",
        "top ip":           "SELECT SOURCE_IP,COUNT(*) AS EVENTS FROM RAW_LOGS WHERE TIMESTAMP>=DATEADD('hour',-24,CURRENT_TIMESTAMP()) GROUP BY SOURCE_IP ORDER BY EVENTS DESC LIMIT 10",
        "exfil":            "SELECT SOURCE_IP,DEST_IP,BYTES_SENT,TIMESTAMP FROM RAW_LOGS WHERE BYTES_SENT>500000 AND LOG_TYPE='network' ORDER BY BYTES_SENT DESC LIMIT 10",
    }

    if prompt := st.chat_input("Ask your security question..."):
        st.session_state.messages.append({"role":"user","content":prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("Analyzing..."):
                sql = next((s for k,s in KEYWORD_SQL.items() if k in prompt.lower()), None)

                if sql:
                    try:
                        df = query(sql)
                        st.markdown("Here's what I found:")
                        st.dataframe(df, use_container_width=True)

                        # Groq AI summary
                        analysis = ai_complete(
                            f"""You are a SOC analyst. Summarize these security findings in 2-3 sentences.
State the risk level (Low/Medium/High/Critical) and recommend one immediate action.
Data: {df.head(5).to_string()}
Question: {prompt}"""
                        )
                        if analysis:
                            st.info(f"🤖 **AI Analysis:** {analysis}")
                            response = f"Data found.\n\n🤖 **AI Analysis:** {analysis}"
                        else:
                            response = "Data found. Set Groq API key for AI analysis."
                        st.session_state.messages.append({"role":"assistant","content":response})
                    except Exception as e:
                        st.error(str(e))
                else:
                    # Pure AI answer
                    analysis = ai_complete(
                        f"""You are a SOC analyst assistant. Answer this security question concisely: {prompt}
If it requires data you don't have, say so and suggest what to look for."""
                    )
                    if analysis:
                        st.markdown(analysis)
                        st.session_state.messages.append({"role":"assistant","content":analysis})
                    else:
                        msg = ("I can help with: failed logins, brute force, denied connections, "
                               "large transfers, port scans, threats, top IPs.\n\n"
                               "Set Groq API key in sidebar for open-ended AI questions.")
                        st.markdown(msg)
                        st.session_state.messages.append({"role":"assistant","content":msg})

# ── INCIDENT REPORTS ──────────────────────────────────────────────────────────
elif page == "📄 Incident Reports":
    st.title("📄 Incident Reports")
    st.caption("AI-generated incident reports powered by Groq LLaMA3")

    st.subheader("Generate New Report")
    try:
        alerts_df = query("""
            SELECT ALERT_ID,THREAT_TYPE,SEVERITY,SOURCE_IP,TARGET,DETECTED_AT,
                   AI_EXPLANATION,RECOMMENDED_ACTION
            FROM THREAT_ALERTS WHERE STATUS!='RESOLVED'
            ORDER BY DETECTED_AT DESC LIMIT 20
        """)
        if not alerts_df.empty:
            alerts_df.columns = [c.upper() for c in alerts_df.columns]
            options = {
                f"[{r.SEVERITY}] {r.THREAT_TYPE.replace('_',' ').title()} — {r.SOURCE_IP}": idx
                for idx, r in alerts_df.iterrows()
            }
            selected_label = st.selectbox("Select Alert", list(options.keys()))
            selected_idx   = options[selected_label]
            alert          = alerts_df.loc[selected_idx]

            if st.button("📝 Generate AI Incident Report"):
                with st.spinner("Generating report with Groq LLaMA3..."):
                    report_text = ai_complete(
                        f"""Write a formal cybersecurity incident report. Use this structure:

## Incident Report

**Incident ID:** IR-{datetime.now().strftime('%Y%m%d-%H%M')}
**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')} WIB
**Severity:** {alert.get('SEVERITY','')}
**Status:** Under Investigation

---

### 1. Executive Summary
(2-3 sentences describing the incident)

### 2. Incident Details
- **Type:** {alert.get('THREAT_TYPE','').replace('_',' ').title()}
- **Source IP:** {alert.get('SOURCE_IP','')}
- **Target:** {alert.get('TARGET','')}
- **Detected:** {alert.get('DETECTED_AT','')}

### 3. Technical Analysis
(Explain what happened technically, attack vector, potential impact)

### 4. Timeline
(Bullet points of the attack progression)

### 5. Impact Assessment
(What could be compromised, data at risk)

### 6. Response Actions Taken
(Immediate steps that should be taken)

### 7. Recommendations
(3-5 prevention measures for the future)

Incident data:
{alert.get('AI_EXPLANATION','')}
Recommended action: {alert.get('RECOMMENDED_ACTION','')}

Write the complete report now. Be specific and professional.""",
                        system="You are a senior cybersecurity incident response analyst. Write formal, professional incident reports."
                    )

                    if report_text:
                        st.markdown("---")
                        st.markdown(report_text)

                        # Save to DB
                        safe_text = report_text.replace("'","''")[:3900]
                        title = f"{alert.get('THREAT_TYPE','').replace('_',' ').title()}: {alert.get('SOURCE_IP','')}"
                        run_sql(f"""
                            INSERT INTO INCIDENT_REPORTS (ALERT_ID, TITLE, SUMMARY)
                            VALUES ('{alert.get('ALERT_ID','')}', '{title}', '{safe_text}')
                        """)
                        st.success("✅ Report saved to Snowflake database.")

                        # Download button
                        st.download_button(
                            "📥 Download Report",
                            data=report_text,
                            file_name=f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M')}.md",
                            mime="text/markdown"
                        )
                    else:
                        # Fallback basic report
                        st.markdown(f"""
## Incident Report — {alert.get('THREAT_TYPE','').replace('_',' ').title()}

**Severity:** {alert.get('SEVERITY','')}
**Source IP:** {alert.get('SOURCE_IP','')}
**Target:** {alert.get('TARGET','')}
**Detected:** {alert.get('DETECTED_AT','')}

**Summary:** {alert.get('AI_EXPLANATION','')}

**Recommended Action:** {alert.get('RECOMMENDED_ACTION','')}

> ⚠️ Set Groq API key in sidebar for full AI-generated reports.
                        """)
        else:
            st.info("No open alerts.")
    except Exception as e:
        st.error(str(e))

    st.divider()
    st.subheader("📋 Existing Reports")
    try:
        rpts = query("""
            SELECT REPORT_ID, GENERATED_AT, TITLE, LEFT(SUMMARY,150) AS PREVIEW
            FROM INCIDENT_REPORTS ORDER BY GENERATED_AT DESC LIMIT 20
        """)
        st.dataframe(rpts, use_container_width=True) if not rpts.empty else st.info("No reports yet.")
    except Exception as e:
        st.warning(str(e))

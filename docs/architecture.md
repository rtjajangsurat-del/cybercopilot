# CyberCoPilot — Architecture Documentation

## 1. Problem Statement

Security Operations Center (SOC) analysts are overwhelmed with massive volumes of security logs every day.
Manually identifying threats, correlating events, and writing incident reports is slow, error-prone, and exhausting.

**CyberCoPilot** solves this by providing an AI copilot that:
- Automatically analyzes security logs in real-time
- Detects threats using Snowflake Cortex AI
- Allows analysts to query data in natural language via CoCo CLI
- Generates incident reports automatically

---

## 2. System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        DATA SOURCES                          │
│   Firewall Logs │ Auth Logs │ Network Traffic │ IDS Alerts  │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                    SNOWFLAKE DATA LAYER                      │
│                                                              │
│  RAW_LOGS table → PARSED_EVENTS table → THREAT_ALERTS table │
│                                                              │
│  Snowflake Streams (CDC) for real-time ingestion            │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                   CORTEX AI LAYER                            │
│                                                              │
│  • Anomaly Detection (statistical + ML)                     │
│  • COMPLETE() — LLM threat explanation                      │
│  • SENTIMENT / CLASSIFY for log categorization              │
│  • Cortex Search for semantic log search                    │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                   COCO CLI AGENT LAYER                       │
│                                                              │
│  Natural language → SQL → Cortex AI → Response              │
│  "Show me all brute force attempts in the last hour"        │
│  "Generate incident report for alert #1042"                 │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                   STREAMLIT DASHBOARD                        │
│                                                              │
│  • Live threat feed                                         │
│  • Analyst natural language query box                       │
│  • Incident timeline                                        │
│  • Auto-generated incident reports                          │
└─────────────────────────────────────────────────────────────┘
```

---

## 3. Data Model

### Table: RAW_LOGS
| Column | Type | Description |
|---|---|---|
| LOG_ID | VARCHAR | Unique log identifier |
| TIMESTAMP | TIMESTAMP_TZ | Event timestamp |
| SOURCE_IP | VARCHAR | Source IP address |
| DEST_IP | VARCHAR | Destination IP address |
| SOURCE_PORT | INTEGER | Source port |
| DEST_PORT | INTEGER | Destination port |
| PROTOCOL | VARCHAR | TCP/UDP/ICMP |
| BYTES_SENT | INTEGER | Bytes transferred |
| ACTION | VARCHAR | ALLOW/DENY/DROP |
| LOG_TYPE | VARCHAR | firewall/auth/ids/network |
| RAW_MESSAGE | VARCHAR | Original log message |

### Table: THREAT_ALERTS
| Column | Type | Description |
|---|---|---|
| ALERT_ID | VARCHAR | Unique alert ID |
| DETECTED_AT | TIMESTAMP_TZ | Detection timestamp |
| THREAT_TYPE | VARCHAR | brute_force/port_scan/data_exfil/etc |
| SEVERITY | VARCHAR | CRITICAL/HIGH/MEDIUM/LOW |
| SOURCE_IP | VARCHAR | Attacker IP |
| TARGET | VARCHAR | Target system/user |
| AI_EXPLANATION | VARCHAR | Cortex AI generated explanation |
| RECOMMENDED_ACTION | VARCHAR | AI recommended response |
| STATUS | VARCHAR | OPEN/IN_PROGRESS/RESOLVED |

### Table: INCIDENT_REPORTS
| Column | Type | Description |
|---|---|---|
| REPORT_ID | VARCHAR | Unique report ID |
| ALERT_ID | VARCHAR | FK to THREAT_ALERTS |
| GENERATED_AT | TIMESTAMP_TZ | Report generation time |
| SUMMARY | VARCHAR | AI-generated summary |
| TIMELINE | VARIANT | JSON array of events |
| ANALYST_NOTES | VARCHAR | Manual analyst notes |
| RESOLUTION | VARCHAR | How it was resolved |

---

## 4. AI/ML Components

### 4.1 Anomaly Detection
- Statistical baseline of normal traffic per IP/user
- Z-score based outlier detection using Snowflake SQL + Cortex
- Rules engine for known attack patterns (brute force, port scan, data exfiltration)

### 4.2 LLM Threat Explanation (Cortex COMPLETE)
- Takes raw alert data and generates human-readable explanation
- Example prompt: *"Given these log entries: [...], explain what attack is occurring and recommend a response action"*

### 4.3 Cortex Search
- Semantic search across all historical incidents
- Analyst can ask: *"Have we seen attacks from this IP before?"*

---

## 5. CoCo CLI Integration

CoCo CLI acts as the natural language interface layer:
- Translates analyst questions into Snowflake SQL
- Calls Cortex AI functions inline
- Returns structured, human-readable answers

Example interactions:
```
Analyst: "Show all failed SSH logins from the last 2 hours"
CoCo: SELECT * FROM RAW_LOGS WHERE LOG_TYPE='auth' AND ACTION='DENY' 
      AND TIMESTAMP > DATEADD(hour, -2, CURRENT_TIMESTAMP())

Analyst: "Is 192.168.1.105 a threat?"
CoCo: [queries logs + calls Cortex COMPLETE] → "This IP has made 
      247 failed login attempts in 10 minutes. High confidence brute force attack."
```

---

## 6. Security & Privacy
- All data stored in Snowflake with role-based access control
- No raw credentials stored in code (environment variables only)
- Sample/synthetic data used for demo — no real PII

"""
CyberCoPilot — CoCo CLI Integration Demo
Shows how CoCo CLI was used to build & query the CyberCoPilot system.
This file documents the CoCo CLI prompts used during development.
"""

# ============================================================
# HOW COCO CLI WAS USED TO BUILD CYBERCOPILOT
# ============================================================
#
# 1. SCHEMA DESIGN
#    Prompt used in CoCo CLI:
#    > "Design a Snowflake schema for a SOC system that stores
#      firewall logs, auth logs, and network events. Include
#      tables for threat alerts and incident reports."
#
# 2. BRUTE FORCE DETECTION QUERY
#    Prompt used in CoCo CLI:
#    > "Write a Snowflake SQL query to detect brute force attacks:
#      IPs with more than 10 failed auth attempts in 1 hour"
#
# 3. DATA EXFILTRATION DETECTION
#    Prompt used in CoCo CLI:
#    > "Write SQL to find potential data exfiltration:
#      internal IPs sending more than 5MB to external IPs"
#
# 4. STREAMLIT DASHBOARD SCAFFOLD
#    Prompt used in CoCo CLI:
#    > "Create a Streamlit dashboard that connects to Snowflake
#      and shows security alerts with severity color coding"
#
# ============================================================

import os
import subprocess
import json
from pathlib import Path

COCO_PROMPTS = {
    "analyze_ip": """
        Query CYBERCOPILOT_DB.SOC.RAW_LOGS and show me all activity
        from IP {ip} in the last 24 hours. Group by action and log_type.
        Flag it as suspicious if there are more than 50 DENY actions.
    """,

    "threat_summary": """
        From CYBERCOPILOT_DB.SOC.THREAT_ALERTS, give me a summary of
        all open alerts grouped by severity and threat_type.
        Show me which ones need immediate attention.
    """,

    "incident_report": """
        Using data from CYBERCOPILOT_DB.SOC.THREAT_ALERTS and RAW_LOGS,
        generate a detailed incident report for alert_id {alert_id}.
        Include timeline, impact assessment, and recommended actions.
    """,

    "baseline_check": """
        Analyze CYBERCOPILOT_DB.SOC.RAW_LOGS for the last 7 days.
        Identify normal traffic patterns and flag any anomalies
        that deviate more than 3 standard deviations from baseline.
    """,

    "top_attackers": """
        Query CYBERCOPILOT_DB.SOC.RAW_LOGS and identify the top 10
        external IPs with the most denied connections in the last 24 hours.
        Cross-reference with THREAT_ALERTS to show which ones are known threats.
    """,
}

def run_coco_query(prompt_key: str, **kwargs) -> str:
    """
    Execute a CoCo CLI query programmatically.
    In production: uses `cortex` CLI binary.
    """
    if prompt_key not in COCO_PROMPTS:
        return f"Unknown prompt key: {prompt_key}"

    prompt = COCO_PROMPTS[prompt_key].format(**kwargs).strip()

    # Check if cortex CLI is available
    cortex_path = os.path.expanduser("~/.local/bin/cortex")
    if not os.path.exists(cortex_path):
        cortex_path = "cortex"

    try:
        result = subprocess.run(
            [cortex_path, "--non-interactive", prompt],
            capture_output=True, text=True, timeout=30
        )
        return result.stdout.strip() or result.stderr.strip()
    except FileNotFoundError:
        return f"[CoCo CLI Demo] Would execute: {prompt[:100]}..."
    except subprocess.TimeoutExpired:
        return "CoCo CLI query timed out."
    except Exception as e:
        return f"CoCo CLI error: {e}"

def get_coco_demo_output(prompt_key: str, **kwargs) -> str:
    """
    Returns demo output showing what CoCo CLI would produce.
    Used for hackathon demonstration.
    """
    demos = {
        "analyze_ip": """
🔍 CoCo CLI Analysis for IP {ip}:

```sql
SELECT log_type, action, COUNT(*) as events, SUM(bytes_sent) as total_bytes
FROM CYBERCOPILOT_DB.SOC.RAW_LOGS
WHERE source_ip = '{ip}'
AND timestamp >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
GROUP BY log_type, action ORDER BY events DESC;
```

Results:
| log_type | action | events | total_bytes |
|----------|--------|--------|-------------|
| auth     | DENY   | 150    | 120,000     |
| auth     | ALLOW  | 1      | 1,200       |

⚠️ SUSPICIOUS: 150 DENY actions detected. Likely brute force attack.
        """,
        "threat_summary": """
🛡️ CoCo CLI Threat Summary:

```sql
SELECT threat_type, severity, COUNT(*) as count, MAX(detected_at) as latest
FROM CYBERCOPILOT_DB.SOC.THREAT_ALERTS
WHERE status != 'RESOLVED'
GROUP BY threat_type, severity ORDER BY
CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 ELSE 3 END;
```

CRITICAL (Immediate Action Required):
  • data_exfiltration from 203.0.113.99 — 2h ago
  • brute_force from 185.220.101.47 — 3h ago

HIGH:
  • port_scan from 198.51.100.22 — 4h ago
  • brute_force from 45.33.32.156 — 5h ago
        """,
    }
    template = demos.get(prompt_key, f"Demo output for {prompt_key}")
    return template.format(**kwargs)

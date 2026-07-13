"""
CyberCoPilot — Real-time Threat Detection Engine
Runs continuously, detects threats, inserts alerts into Snowflake.
"""

import os
import time
import snowflake.connector
from datetime import datetime, timezone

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
    for key in ["SNOWFLAKE_ACCOUNT","SNOWFLAKE_USER","SNOWFLAKE_PASSWORD",
                "SNOWFLAKE_WAREHOUSE","SNOWFLAKE_ROLE"]:
        if key in os.environ:
            env[key] = os.environ[key]
    return env

def get_conn(env):
    return snowflake.connector.connect(
        account=env["SNOWFLAKE_ACCOUNT"],
        user=env["SNOWFLAKE_USER"],
        password=env["SNOWFLAKE_PASSWORD"],
        warehouse=env.get("SNOWFLAKE_WAREHOUSE","COMPUTE_WH"),
        database="CYBERCOPILOT_DB",
        schema="SOC",
        role=env.get("SNOWFLAKE_ROLE","SYSADMIN"),
    )

DETECTION_RULES = [
    {
        "name": "brute_force",
        "severity_fn": lambda n: "CRITICAL" if n>=100 else "HIGH" if n>=50 else "MEDIUM",
        "sql": """
            SELECT SOURCE_IP, USERNAME, COUNT(*) AS CNT,
                   DATEDIFF('minute',MIN(TIMESTAMP),MAX(TIMESTAMP)) AS DUR
            FROM RAW_LOGS
            WHERE LOG_TYPE='auth' AND ACTION='DENY'
            AND TIMESTAMP >= DATEADD('minute',-10,CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP,USERNAME HAVING CNT >= 10
        """,
        "explanation": lambda r: f"Brute force: {r['CNT']} failed logins from {r['SOURCE_IP']} targeting '{r['USERNAME']}' in {r['DUR']} minutes.",
        "action": lambda r: f"Block {r['SOURCE_IP']} at firewall. Lock account '{r['USERNAME']}'. Check for lateral movement.",
        "target": lambda r: r['USERNAME'],
    },
    {
        "name": "port_scan",
        "severity_fn": lambda n: "HIGH" if n>=100 else "MEDIUM",
        "sql": """
            SELECT SOURCE_IP, COUNT(DISTINCT DEST_PORT) AS PORTS,
                   MIN(DEST_IP) AS TARGET_IP
            FROM RAW_LOGS
            WHERE TIMESTAMP >= DATEADD('minute',-5,CURRENT_TIMESTAMP())
            AND ACTION='DENY'
            GROUP BY SOURCE_IP HAVING PORTS >= 50
        """,
        "explanation": lambda r: f"Port scan: {r['SOURCE_IP']} probed {r['PORTS']} unique ports on {r['TARGET_IP']}. Likely reconnaissance.",
        "action": lambda r: f"Block {r['SOURCE_IP']} immediately. Review {r['TARGET_IP']} exposure. Check IDS logs.",
        "target": lambda r: r['TARGET_IP'],
    },
    {
        "name": "data_exfiltration",
        "severity_fn": lambda n: "CRITICAL",
        "sql": """
            SELECT SOURCE_IP, DEST_IP, SUM(BYTES_SENT) AS TOTAL_BYTES, COUNT(*) AS SESSIONS
            FROM RAW_LOGS
            WHERE LOG_TYPE='network' AND ACTION='ALLOW'
            AND BYTES_SENT > 500000
            AND TIMESTAMP >= DATEADD('minute',-15,CURRENT_TIMESTAMP())
            GROUP BY SOURCE_IP,DEST_IP
            HAVING TOTAL_BYTES > 5000000
        """,
        "explanation": lambda r: f"Data exfiltration: {r['SOURCE_IP']} sent {round(r['TOTAL_BYTES']/1048576,1)}MB to external {r['DEST_IP']} in {r['SESSIONS']} sessions.",
        "action": lambda r: f"ISOLATE {r['SOURCE_IP']} immediately. Block {r['DEST_IP']}. Preserve forensic image. Start IR process.",
        "target": lambda r: r['DEST_IP'],
    },
]

def already_alerted(cur, threat_type, source_ip, minutes=30):
    cur.execute("""
        SELECT COUNT(*) FROM THREAT_ALERTS
        WHERE THREAT_TYPE=%s AND SOURCE_IP=%s
        AND DETECTED_AT >= DATEADD('minute',%s,CURRENT_TIMESTAMP())
    """, (threat_type, source_ip, -minutes))
    return cur.fetchone()[0] > 0

def run_detection_cycle(conn):
    alerts_created = 0
    with conn.cursor() as cur:
        for rule in DETECTION_RULES:
            try:
                cur.execute(rule["sql"])
                cols = [d[0].upper() for d in cur.description]
                rows = [dict(zip(cols, row)) for row in cur.fetchall()]
                for row in rows:
                    src = row.get("SOURCE_IP","unknown")
                    if already_alerted(cur, rule["name"], src):
                        continue
                    cnt = row.get("CNT", row.get("PORTS", row.get("SESSIONS", 10)))
                    sev = rule["severity_fn"](cnt)
                    cur.execute("""
                        INSERT INTO THREAT_ALERTS
                        (THREAT_TYPE,SEVERITY,SOURCE_IP,TARGET,AI_EXPLANATION,RECOMMENDED_ACTION,STATUS)
                        VALUES (%s,%s,%s,%s,%s,%s,'OPEN')
                    """, (
                        rule["name"], sev, src,
                        rule["target"](row),
                        rule["explanation"](row),
                        rule["action"](row),
                    ))
                    alerts_created += 1
                    print(f"  🚨 [{sev}] {rule['name']} detected from {src}")
            except Exception as e:
                print(f"  ⚠️ Rule {rule['name']} error: {e}")
    return alerts_created

def main(interval_seconds=60):
    print("🔍 CyberCoPilot Detection Engine started")
    print(f"   Scanning every {interval_seconds}s — Press Ctrl+C to stop\n")
    env = load_env()
    conn = get_conn(env)
    cycle = 0
    try:
        while True:
            cycle += 1
            now = datetime.now(timezone.utc).strftime("%H:%M:%S")
            print(f"[{now}] Cycle #{cycle} — scanning...")
            try:
                n = run_detection_cycle(conn)
                print(f"[{now}] Done — {n} new alert(s)\n")
            except Exception as e:
                print(f"[{now}] Error: {e} — reconnecting...")
                try:
                    conn = get_conn(env)
                except Exception:
                    pass
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n⏹️  Detection engine stopped.")
    finally:
        conn.close()

if __name__ == "__main__":
    main(interval_seconds=60)

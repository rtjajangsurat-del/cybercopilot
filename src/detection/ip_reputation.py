"""
CyberCoPilot — IP Reputation Service
Checks IPs against known threat intel feeds (AbuseIPDB-style lookup).
Uses free public threat lists + local reputation DB in Snowflake.
"""

import os
import csv
import json
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Known malicious IPs (static list for demo — in production use AbuseIPDB API)
KNOWN_BAD_IPS = {
    "185.220.101.47": {"category": "tor_exit_node",   "risk": 95, "source": "dan.me.uk/torlist"},
    "45.33.32.156":   {"category": "scanner",          "risk": 87, "source": "shodan.io"},
    "198.51.100.22":  {"category": "port_scanner",     "risk": 78, "source": "internal_detection"},
    "203.0.113.99":   {"category": "c2_server",        "risk": 99, "source": "abuse.ch"},
    "185.220.101.0":  {"category": "tor_exit_node",    "risk": 90, "source": "dan.me.uk/torlist"},
    "192.42.116.16":  {"category": "tor_exit_node",    "risk": 85, "source": "dan.me.uk/torlist"},
    "162.247.74.74":  {"category": "vpn_anonymizer",   "risk": 72, "source": "internal_detection"},
}

def check_ip_reputation(ip: str) -> dict:
    """
    Check IP reputation. Returns dict with reputation info.
    In production: call AbuseIPDB API with real key.
    """
    if ip in KNOWN_BAD_IPS:
        info = KNOWN_BAD_IPS[ip]
        return {
            "ip": ip,
            "reputation": "malicious",
            "risk_score": info["risk"],
            "category": info["category"],
            "source": info["source"],
            "known_bad": True,
        }

    # Check if private/reserved
    parts = ip.split(".")
    if len(parts) == 4:
        first, second = int(parts[0]), int(parts[1])
        if first == 10 or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168):
            return {"ip": ip, "reputation": "internal", "risk_score": 0, "known_bad": False}
        if first == 127:
            return {"ip": ip, "reputation": "loopback", "risk_score": 0, "known_bad": False}

    return {
        "ip": ip,
        "reputation": "unknown",
        "risk_score": 0,
        "category": "unknown",
        "source": "local_check",
        "known_bad": False,
    }

def enrich_alerts_with_reputation(conn):
    """Add reputation data to existing threat alerts."""
    with conn.cursor() as cur:
        cur.execute("SELECT ALERT_ID, SOURCE_IP FROM THREAT_ALERTS WHERE STATUS='OPEN'")
        alerts = cur.fetchall()
        enriched = 0
        for alert_id, source_ip in alerts:
            rep = check_ip_reputation(source_ip)
            if rep["known_bad"]:
                # Update explanation to include reputation
                cur.execute("""
                    UPDATE THREAT_ALERTS
                    SET AI_EXPLANATION = AI_EXPLANATION ||
                        ' [IP INTEL: ' || %s || ', Risk Score: ' || %s || '/100]'
                    WHERE ALERT_ID = %s
                    AND AI_EXPLANATION NOT LIKE '%%IP INTEL%%'
                """, (rep["category"].replace("_"," ").title(), str(rep["risk_score"]), alert_id))
                enriched += 1
        print(f"  ✅ Enriched {enriched} alerts with IP reputation data")

def get_ip_summary(ip: str) -> str:
    """Return human-readable IP reputation summary."""
    rep = check_ip_reputation(ip)
    if rep["reputation"] == "internal":
        return f"{ip} is an internal IP address."
    if rep["reputation"] == "malicious":
        return (f"{ip} is a KNOWN MALICIOUS IP. "
                f"Category: {rep['category'].replace('_',' ').title()}. "
                f"Risk Score: {rep['risk_score']}/100. "
                f"Source: {rep['source']}.")
    return f"{ip} has no known malicious activity in our threat intelligence database."

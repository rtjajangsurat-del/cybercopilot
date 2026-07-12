"""
Generate synthetic security log data for CyberCoPilot demo.
Produces realistic firewall, auth, and network logs including attack patterns.
"""

import csv
import random
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)

# ── Config ────────────────────────────────────────────────────────────────────
OUTPUT_DIR = Path(__file__).parent.parent / "data" / "sample"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

NORMAL_IPS = [f"10.0.{random.randint(0,5)}.{random.randint(1,254)}" for _ in range(30)]
ATTACKER_IPS = ["185.220.101.47", "45.33.32.156", "198.51.100.22", "203.0.113.99"]
INTERNAL_SERVERS = ["10.0.1.10", "10.0.1.20", "10.0.2.5", "10.0.3.1"]
USERNAMES = ["admin", "root", "ubuntu", "deploy", "john.doe", "jane.smith",
             "svc_backup", "svc_api", "guest", "test"]
PROTOCOLS = ["TCP", "UDP", "ICMP"]
NOW = datetime.now(timezone.utc)


def rand_time(hours_back=24):
    delta = timedelta(seconds=random.randint(0, hours_back * 3600))
    return (NOW - delta).isoformat()


def rand_ip(pool):
    return random.choice(pool)


# ── Generators ────────────────────────────────────────────────────────────────

def gen_normal_firewall_logs(n=500):
    rows = []
    for _ in range(n):
        rows.append({
            "timestamp": rand_time(24),
            "source_ip": rand_ip(NORMAL_IPS),
            "dest_ip": rand_ip(INTERNAL_SERVERS),
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([80, 443, 22, 3306, 5432, 8080]),
            "protocol": random.choice(PROTOCOLS),
            "bytes_sent": random.randint(100, 50000),
            "action": random.choices(["ALLOW", "DENY"], weights=[90, 10])[0],
            "log_type": "firewall",
            "username": "",
            "raw_message": "Normal traffic"
        })
    return rows


def gen_brute_force_attack(attacker_ip=None, target_user=None, count=150):
    """Simulate SSH brute force: many failed auths from one IP in short window."""
    attacker_ip = attacker_ip or rand_ip(ATTACKER_IPS)
    target_user = target_user or random.choice(["admin", "root", "ubuntu"])
    base_time = NOW - timedelta(minutes=random.randint(5, 55))
    rows = []
    for i in range(count):
        ts = (base_time + timedelta(seconds=i * 2)).isoformat()
        rows.append({
            "timestamp": ts,
            "source_ip": attacker_ip,
            "dest_ip": rand_ip(INTERNAL_SERVERS),
            "source_port": random.randint(1024, 65535),
            "dest_port": 22,
            "protocol": "TCP",
            "bytes_sent": random.randint(200, 800),
            "action": "DENY",
            "log_type": "auth",
            "username": target_user,
            "raw_message": f"Failed password for {target_user} from {attacker_ip} port 22 ssh2"
        })
    # One successful login at the end (breach!)
    rows.append({
        "timestamp": (base_time + timedelta(seconds=count * 2 + 10)).isoformat(),
        "source_ip": attacker_ip,
        "dest_ip": rand_ip(INTERNAL_SERVERS),
        "source_port": random.randint(1024, 65535),
        "dest_port": 22,
        "protocol": "TCP",
        "bytes_sent": 1200,
        "action": "ALLOW",
        "log_type": "auth",
        "username": target_user,
        "raw_message": f"Accepted password for {target_user} from {attacker_ip} port 22 ssh2"
    })
    return rows


def gen_port_scan(attacker_ip=None, count=200):
    """Simulate port scan: one IP hitting many ports on one target."""
    attacker_ip = attacker_ip or rand_ip(ATTACKER_IPS)
    target = rand_ip(INTERNAL_SERVERS)
    base_time = NOW - timedelta(minutes=random.randint(10, 50))
    ports = random.sample(range(1, 65535), count)
    rows = []
    for i, port in enumerate(ports):
        ts = (base_time + timedelta(milliseconds=i * 100)).isoformat()
        rows.append({
            "timestamp": ts,
            "source_ip": attacker_ip,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": port,
            "protocol": "TCP",
            "bytes_sent": 60,
            "action": "DENY",
            "log_type": "firewall",
            "username": "",
            "raw_message": f"Port scan detected: {attacker_ip} -> {target}:{port}"
        })
    return rows


def gen_data_exfiltration(attacker_ip=None, count=50):
    """Simulate large outbound transfers from internal server to external IP."""
    attacker_ip = attacker_ip or rand_ip(ATTACKER_IPS)
    source = rand_ip(INTERNAL_SERVERS)
    base_time = NOW - timedelta(minutes=random.randint(30, 120))
    rows = []
    for i in range(count):
        ts = (base_time + timedelta(seconds=i * 30)).isoformat()
        rows.append({
            "timestamp": ts,
            "source_ip": source,
            "dest_ip": attacker_ip,
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([443, 8443, 4444, 6667]),
            "protocol": "TCP",
            "bytes_sent": random.randint(500000, 5000000),  # Large transfers
            "action": "ALLOW",
            "log_type": "network",
            "username": "",
            "raw_message": f"Large outbound transfer from {source} to {attacker_ip}"
        })
    return rows


def gen_normal_auth_logs(n=300):
    rows = []
    for _ in range(n):
        user = rand_ip(USERNAMES) if random.random() < 0.3 else random.choice(USERNAMES)
        action = random.choices(["ALLOW", "DENY"], weights=[85, 15])[0]
        rows.append({
            "timestamp": rand_time(24),
            "source_ip": rand_ip(NORMAL_IPS),
            "dest_ip": rand_ip(INTERNAL_SERVERS),
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([22, 3389, 443]),
            "protocol": "TCP",
            "bytes_sent": random.randint(200, 2000),
            "action": action,
            "log_type": "auth",
            "username": random.choice(USERNAMES),
            "raw_message": f"{'Accepted' if action == 'ALLOW' else 'Failed'} password for {user}"
        })
    return rows


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    all_logs = []

    # Normal traffic
    all_logs += gen_normal_firewall_logs(500)
    all_logs += gen_normal_auth_logs(300)

    # Attack scenarios
    all_logs += gen_brute_force_attack("185.220.101.47", "admin", 150)
    all_logs += gen_brute_force_attack("45.33.32.156", "root", 80)
    all_logs += gen_port_scan("198.51.100.22", 200)
    all_logs += gen_data_exfiltration("203.0.113.99", 50)

    # Shuffle
    random.shuffle(all_logs)

    # Write CSV
    csv_path = OUTPUT_DIR / "security_logs.csv"
    fieldnames = ["timestamp", "source_ip", "dest_ip", "source_port",
                  "dest_port", "protocol", "bytes_sent", "action",
                  "log_type", "username", "raw_message"]

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_logs)

    print(f"✅ Generated {len(all_logs)} log entries → {csv_path}")

    # Write summary
    summary = {
        "total_logs": len(all_logs),
        "attack_scenarios": [
            {"type": "brute_force", "attacker": "185.220.101.47", "target_user": "admin", "events": 151},
            {"type": "brute_force", "attacker": "45.33.32.156",   "target_user": "root",  "events": 81},
            {"type": "port_scan",   "attacker": "198.51.100.22",  "events": 200},
            {"type": "data_exfil",  "attacker": "203.0.113.99",   "events": 50},
        ]
    }
    with open(OUTPUT_DIR / "summary.json", "w") as f:
        json.dump(summary, f, indent=2)
    print(f"✅ Summary written → {OUTPUT_DIR / 'summary.json'}")


if __name__ == "__main__":
    main()

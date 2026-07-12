"""
CyberCoPilot — Snowflake schema initializer and data loader.
Run this after filling in your .env file.
"""

import os
import sys
import csv
from pathlib import Path
from dotenv import load_dotenv
import snowflake.connector

load_dotenv()

SCHEMA_SQL = Path(__file__).parent / "schema.sql"
SAMPLE_CSV = Path(__file__).parent.parent / "data" / "sample" / "security_logs.csv"


def get_connection():
    return snowflake.connector.connect(
        account=os.environ["SNOWFLAKE_ACCOUNT"],
        user=os.environ["SNOWFLAKE_USER"],
        password=os.environ["SNOWFLAKE_PASSWORD"],
        warehouse=os.environ.get("SNOWFLAKE_WAREHOUSE", "COMPUTE_WH"),
        role=os.environ.get("SNOWFLAKE_ROLE", "SYSADMIN"),
    )


def run_schema(conn):
    print("📐 Creating schema...")
    sql = SCHEMA_SQL.read_text()
    # Split on semicolons, skip empty
    statements = [s.strip() for s in sql.split(";") if s.strip()]
    with conn.cursor() as cur:
        for stmt in statements:
            try:
                cur.execute(stmt)
                print(f"  ✅ {stmt[:60].replace(chr(10), ' ')}...")
            except Exception as e:
                print(f"  ⚠️  {e} — skipping")
    print("Schema ready.\n")


def load_data(conn):
    if not SAMPLE_CSV.exists():
        print("⚠️  Sample data not found. Run: python data/generate_sample_data.py first")
        sys.exit(1)

    print(f"📦 Loading data from {SAMPLE_CSV}...")
    with open(SAMPLE_CSV, newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    batch_size = 500
    with conn.cursor() as cur:
        cur.execute("USE DATABASE CYBERCOPILOT_DB")
        cur.execute("USE SCHEMA SOC")
        inserted = 0
        for i in range(0, len(rows), batch_size):
            batch = rows[i:i + batch_size]
            values = []
            for r in batch:
                values.append((
                    r["timestamp"] or None,
                    r["source_ip"] or None,
                    r["dest_ip"] or None,
                    int(r["source_port"]) if r["source_port"] else None,
                    int(r["dest_port"]) if r["dest_port"] else None,
                    r["protocol"] or None,
                    int(r["bytes_sent"]) if r["bytes_sent"] else None,
                    r["action"] or None,
                    r["log_type"] or None,
                    r["username"] or None,
                    r["raw_message"] or None,
                ))
            cur.executemany(
                """INSERT INTO RAW_LOGS
                (TIMESTAMP, SOURCE_IP, DEST_IP, SOURCE_PORT, DEST_PORT,
                 PROTOCOL, BYTES_SENT, ACTION, LOG_TYPE, USERNAME, RAW_MESSAGE)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                values
            )
            inserted += len(batch)
            print(f"  Inserted {inserted}/{len(rows)} rows...")

    print(f"✅ Loaded {len(rows)} log entries into RAW_LOGS\n")


def run_detection(conn):
    print("🔍 Running initial threat detection...")
    with conn.cursor() as cur:
        cur.execute("USE DATABASE CYBERCOPILOT_DB")
        cur.execute("USE SCHEMA SOC")
        cur.execute("CALL DETECT_BRUTE_FORCE()")
        result = cur.fetchone()
        print(f"  {result[0]}")
    print("✅ Initial detection complete\n")


def main():
    print("🛡️  CyberCoPilot — Snowflake Setup\n")
    try:
        conn = get_connection()
        print("✅ Connected to Snowflake\n")
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        print("   Check your .env file credentials.")
        sys.exit(1)

    run_schema(conn)
    load_data(conn)
    run_detection(conn)
    conn.close()
    print("🚀 Setup complete! You can now run: streamlit run src/ui/app.py")


if __name__ == "__main__":
    main()

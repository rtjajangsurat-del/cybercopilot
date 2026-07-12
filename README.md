# 🛡️ CyberCoPilot — AI-Powered SOC Assistant on Snowflake

> **Snowflake CoCo CLI Hackathon 2026** — Problem Statement 04: Domain-Specific AI Copilot

## Overview

CyberCoPilot is an AI-powered Security Operations Center (SOC) assistant built on Snowflake's AI Data Cloud.
It enables security analysts to detect threats, investigate incidents, and get actionable recommendations — all through natural language.

### Key Features

- 🔍 **Threat Detection** — Automatically detects anomalies and attack patterns from security logs
- 💬 **Natural Language Interface** — Query your security data in plain English via Snowflake CoCo CLI
- 🚨 **Incident Explainer** — Translates raw log data into human-readable threat summaries
- ✅ **Response Recommendations** — Suggests next actions: block IP, escalate, investigate user
- 📄 **Auto Incident Reports** — Generates structured incident reports automatically

## Architecture

```
[Security Logs (Firewall / Auth / Network)]
            ↓
    [Snowflake Tables]
            ↓
  [Cortex AI — Anomaly Detection & LLM Reasoning]
            ↓
  [CoCo CLI — Natural Language Query Layer]
            ↓
    [Streamlit Dashboard — Analyst UI]
```

See full architecture doc: [docs/architecture.md](docs/architecture.md)

## Tech Stack

| Component | Technology |
|---|---|
| Data Platform | Snowflake AI Data Cloud |
| AI/LLM | Snowflake Cortex AI |
| CLI Agent | Snowflake CoCo CLI |
| Frontend | Streamlit (native Snowflake) |
| Language | Python 3.12 |
| Data | UNSW-NB15 / Synthetic log data |

## Quick Start

### Prerequisites
- Snowflake account (free trial: https://signup.snowflake.com/)
- Python 3.10+
- Snowflake CoCo CLI installed

### Setup

```bash
# 1. Clone the repo
git clone https://github.com/csprr16/cybercopilot.git
cd cybercopilot

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure Snowflake credentials
cp .env.example .env
# Edit .env with your Snowflake account details

# 4. Initialize Snowflake schema
python setup/init_schema.py

# 5. Load sample data
python setup/load_sample_data.py

# 6. Run the Streamlit dashboard
streamlit run src/ui/app.py
```

## Demo

> 📹 Demo video link: *(coming soon)*

## Team

| Name | Role |
|---|---|
| csprr16 | Lead Developer & Cybersecurity |

## License

MIT License

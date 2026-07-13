#!/bin/bash
# CyberCoPilot — Run Dashboard
# Usage: bash run.sh
#
# Set credentials in .env file before running.
# Copy .env.example to .env and fill in your values.

cd "$(dirname "$0")"

# Load from .env file
if [ -f .env ]; then
  export $(grep -v '^#' .env | xargs)
else
  echo "❌ .env file not found. Copy .env.example to .env and fill in credentials."
  exit 1
fi

echo "🛡️  Starting CyberCoPilot SOC Dashboard..."
echo "📍  Open browser: http://localhost:8501"
echo "⏹️   Press Ctrl+C to stop"
echo ""

python3 -m streamlit run src/ui/app.py \
  --server.port 8501 \
  --server.address 0.0.0.0 \
  --browser.gatherUsageStats false \
  --browser.serverAddress localhost

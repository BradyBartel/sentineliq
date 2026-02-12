#!/usr/bin/env bash
# SentinelIQ v2.0 - Linux/macOS startup
set -e
cd "$(dirname "$0")"
if [ ! -d "venv" ]; then
  echo "Creating venv..."
  python3 -m venv venv
fi
source venv/bin/activate
if [ ! -f "ml/model.pkl" ]; then
  echo "Training ML model..."
  python ml/train.py
fi
echo "Starting SentinelIQ on http://localhost:8000"
exec python app.py

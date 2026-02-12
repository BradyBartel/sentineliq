@echo off
REM SentinelIQ v2.0 - Windows startup
cd /d "%~dp0"
if not exist "venv" (
  echo Creating venv...
  python -m venv venv
)
call venv\Scripts\activate.bat
if not exist "ml\model.pkl" (
  echo Training ML model...
  python ml\train.py
)
echo Starting SentinelIQ on http://localhost:8000
python app.py

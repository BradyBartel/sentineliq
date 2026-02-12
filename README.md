# SentinelIQ v2.0

A minimal, production-ready threat intelligence platform for file and indicator (IP/domain) analysis. It combines file hashing, entropy-based heuristics, optional ML classification, and multi-source threat intelligence (VirusTotal, AbuseIPDB, Shodan) with an Ollama-powered summary and a dark-themed web UI.

## What This Project Does

- **File scanning**: Upload a file; the backend computes SHA-256, file size, and Shannon entropy, optionally looks up the hash on VirusTotal, runs an ML (or rule-based) classifier, computes a risk score, and can call Ollama for a short analysis.
- **Indicator scanning**: Submit an IP (or domain string); the backend queries AbuseIPDB and Shodan (when keys are set), computes a risk score, and optionally gets an Ollama summary.
- **Unified risk scoring**: All scans get a 0–100 score and a level (low / medium / high / critical) used across the UI and reports.
- **Persistence**: Scan results are stored in a single TinyDB JSON file (`database.json`).
- **Reports**: You can download a JSON report per scan from the results page or via the API.
- **Dashboard and history**: The UI shows metrics (total scans, risk distribution, average score) and a filterable scan history with links to results.

## Tech Stack (and why)

| Component    | Choice        | Rationale |
|-------------|---------------|-----------|
| Backend     | Python 3.11+, FastAPI | Async support, automatic OpenAPI docs, minimal boilerplate. |
| HTTP client | httpx         | Async, same API style as `requests`. |
| Database    | TinyDB        | Single JSON file; no server, easy to inspect and backup. |
| Config      | PyYAML        | Human-editable config for API keys and limits. |
| ML          | scikit-learn  | Simple RandomForest for file classification; train script included. |
| LLM         | Ollama        | Local, no API key; good for summaries. |
| Frontend    | Vanilla HTML/CSS/JS | No build step; easy to customize and learn. |
| Server      | Uvicorn       | ASGI server for FastAPI. |

## Quick Start (3 commands)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Train the ML model (optional; app falls back to rules if missing)
python ml/train.py

# 3. Run the app
python app.py
```

Then open **http://localhost:8000** in your browser.

## Architecture (ASCII)

```
+----------+     HTTP      +------------------+
| Browser  | <-----------> | FastAPI (app.py) |
+----------+               +------------------+
                                    |
                    +---------------+---------------+
                    |               |               |
                    v               v               v
            +-----------+   +-------------+   +------------+
            | TinyDB    |   | Threat APIs |   | Ollama     |
            | (JSON)    |   | VT/Abuse/   |   | (LLM)      |
            |           |   | Shodan      |   |            |
            +-----------+   +-------------+   +------------+
                    |
                    v
            +-----------+
            | ml/       |
            | model.pkl |
            +-----------+
```

## Data Flow

1. **File scan**: User uploads file → saved temporarily → SHA-256, size, entropy computed → VirusTotal (if key set) → ML or rules → risk score → Ollama (if running) → record saved to TinyDB → response with `id` and score.
2. **Indicator scan**: User submits IP/domain → AbuseIPDB + Shodan (if keys set) → risk score → Ollama (if running) → record saved → response with `id` and score.
3. **Results / History / Metrics**: Frontend calls `GET /api/scan/{id}`, `GET /api/history`, `GET /api/metrics` and renders the data.
4. **Report**: `GET /api/report/{id}` returns a JSON file for that scan.

## Configuration

Edit **config.yaml** in the project root:

- **api_keys.virustotal / abuseipdb / shodan**: Optional. Leave empty to skip those APIs; the app still runs and uses defaults (e.g. 0 detections, 0 confidence).
- **ollama.url**: Base URL for Ollama (default `http://localhost:11434`).
- **ollama.model**: Model name (e.g. `phi3`).
- **security.max_file_size**: Max upload size in bytes (default 100 MB).
- **security.allowed_extensions**: List of allowed extensions; empty means no extension check.
- **ml.enabled**: Set `false` to use only rule-based file classification.
- **ml.model_path**: Path to `model.pkl` (relative to project root).

## Testing Without API Keys

You can run everything without VirusTotal, AbuseIPDB, or Shodan keys:

- File scans will still compute hash, size, entropy, run ML (or rules), and score; VT counts will be 0.
- Indicator scans will still run; abuse/shodan scores will be 0 or low, so risk stays in the low/medium range unless you mock data.

Ollama is optional: if it’s not running, the app returns a default LLM block (e.g. “Automated analysis unavailable”).

## API Summary

| Method | Path | Description |
|--------|------|-------------|
| GET | / | Dashboard HTML |
| GET | /scan, /indicator, /results, /history | Other pages (HTML) |
| GET | /api/health | Health check |
| POST | /api/scan/file | Upload file (multipart); returns `{ id, risk_score, risk_level }` |
| POST | /api/scan/indicator | JSON body `{ "target": "1.2.3.4" }`; returns `{ id, risk_score, risk_level }` |
| GET | /api/scan/{id} | Full scan document |
| GET | /api/history?limit=100&type_filter=file | List scans |
| GET | /api/metrics | Dashboard stats and recent scans |
| GET | /api/report/{id} | Download JSON report |

Static assets (CSS) are under `/static/`.

## Deployment

- Run behind a reverse proxy (e.g. Nginx) with HTTPS.
- Set `config.yaml` (or env-based config) with real API keys and appropriate `security.*` limits.
- Use a process manager (e.g. systemd, Supervisor) to run `uvicorn` or `python app.py` and restart on failure.
- Back up `database.json` and `reports/` if you need to retain history and reports.

## Performance Notes

- File hashing and entropy are CPU-bound; large files take longer.
- External APIs (VT, AbuseIPDB, Shodan) and Ollama add latency; the app uses async to avoid blocking.
- TinyDB is suitable for small-to-medium scan volumes; for very high throughput, consider moving to a proper DB and object storage for uploads/reports.

## Getting API Keys (Optional)

- **VirusTotal**: Sign up at https://www.virustotal.com and use the API key from your account; free tier has rate limits.
- **AbuseIPDB**: Register at https://www.abuseipdb.com and generate an API key; free tier allows a limited number of checks per day.
- **Shodan**: Create an account at https://www.shodan.io and use your API key; some endpoints require a paid plan.

Leave keys empty in `config.yaml` to run without them; the app will still perform local analysis and scoring.

## Benchmarks (Rough Guidelines)

- Small file (&lt; 1 MB): hash + entropy &lt; 100 ms; with VT + ML + Ollama, total often 2–10 s depending on network and Ollama.
- Indicator scan: AbuseIPDB + Shodan typically 1–3 s; plus Ollama adds a few seconds.
- History and metrics endpoints: &lt; 50 ms for thousands of records with TinyDB.

## Project Structure

```
sentineliq-v2/
├── app.py              # Single-file FastAPI backend (700+ lines)
├── config.yaml         # API keys, Ollama, security, ML settings
├── database.json      # Created by TinyDB at first run
├── requirements.txt   # Python dependencies
├── static/
│   ├── index.html     # Dashboard
│   ├── scan.html      # File upload
│   ├── indicator.html # IP/domain form
│   ├── results.html   # Results viewer
│   ├── history.html   # Scan history
│   └── style.css      # Dark theme
├── ml/
│   ├── train.py       # Train RandomForest, write model.pkl
│   └── model.pkl      # Generated by train.py
├── uploads/           # Temporary uploads (cleaned after scan)
├── reports/           # Generated JSON reports
├── README.md          # This file
├── UNDERSTANDING.md   # Deep dive
├── RUN.bat            # Windows startup
└── run.sh             # Linux/macOS startup
```

## API Examples

### Health check

```bash
curl http://localhost:8000/api/health
# {"status":"ok","service":"SentinelIQ v2.0"}
```

### File scan

```bash
curl -X POST -F "file=@/path/to/sample.exe" http://localhost:8000/api/scan/file
# {"id":1738202400000,"risk_score":25.0,"risk_level":"medium"}
```

### Indicator scan

```bash
curl -X POST -H "Content-Type: application/json" -d '{"target":"8.8.8.8"}' http://localhost:8000/api/scan/indicator
# {"id":1738202400001,"risk_score":10.0,"risk_level":"low"}
```

### Get scan result

```bash
curl http://localhost:8000/api/scan/1738202400000
# Full JSON document (risk_score, vt_*, ml_*, llm_*, etc.)
```

### History and metrics

```bash
curl "http://localhost:8000/api/history?limit=10&type_filter=file"
curl http://localhost:8000/api/metrics
```

### Download report

```bash
curl -o report.json "http://localhost:8000/api/report/1738202400000"
```

## Risk Scoring Details

- **Files**: VirusTotal contributes up to 50 points (malicious / total_engines × 50); ML contributes up to 40 points when prediction is "malicious" (confidence × 40); base 10. Total capped at 100.
- **Indicators**: AbuseIPDB confidence (0–100) × 0.6 (max 60); Shodan: (ports × 2 + vulns × 5), capped at 30; base 10. Total capped at 100.
- **Levels**: 0–24 low, 25–49 medium, 50–74 high, 75–100 critical.

## Troubleshooting

- **"Module not found"**: Run `pip install -r requirements.txt` from the project root.
- **"model.pkl not found"**: Run `python ml/train.py` once to generate the model; the app still works with rule-based fallback.
- **VirusTotal / AbuseIPDB / Shodan return nothing**: Check API keys in `config.yaml` and rate limits.
- **Ollama analysis generic**: Ensure Ollama is running (`ollama serve`) and the configured model is pulled (`ollama pull phi3`).
- **Upload rejected**: Check file extension is in `security.allowed_extensions` and size under `security.max_file_size`.
- **Port 8000 in use**: Edit the last line of `app.py` to use another port, or run `uvicorn app:app --port 8080`.

## Security Considerations

- Do not commit `config.yaml` with real API keys; use env vars or a secrets manager in production.
- Uploaded files are written to disk briefly then deleted; ensure `uploads/` is not publicly readable.
- Restrict access to the app (firewall, auth) if used in a shared or production environment.
- Treat scan results and reports as sensitive; restrict access to `database.json` and `reports/`.

## Example API Responses

### POST /api/scan/file (success)

```json
{"id": 1738202400000, "risk_score": 25.0, "risk_level": "medium"}
```

### GET /api/scan/1738202400000 (file scan document)

```json
{
  "id": 1738202400000,
  "timestamp": "2026-01-30T12:00:00",
  "type": "file",
  "target": "sample.exe",
  "sha256": "abc123...",
  "size": 50000,
  "entropy": 7.2,
  "extension": ".exe",
  "vt_malicious": 2,
  "vt_suspicious": 1,
  "vt_harmless": 65,
  "ml_prediction": "benign",
  "ml_confidence": 0.72,
  "risk_score": 25.0,
  "risk_level": "medium",
  "llm_summary": "File has moderate entropy; no major detections.",
  "llm_action": "Monitor if from untrusted source.",
  "llm_factors": ["Moderate entropy", "Low VT count"],
  "processing_time": 3.1
}
```

### GET /api/metrics

```json
{
  "total_scans": 42,
  "low_risk": 30,
  "medium_risk": 8,
  "high_risk": 3,
  "critical_risk": 1,
  "avg_risk_score": 18.5,
  "recent": [ { "id": 1738202400000, "timestamp": "...", "type": "file", "target": "sample.exe", "risk_score": 25, "risk_level": "medium" }, ... ]
}
```

## Development Tips

- **OpenAPI docs**: Visit http://localhost:8000/docs for interactive API documentation.
- **Re-load config**: Restart the app after changing `config.yaml`; config is read at startup only.
- **Reset database**: Delete `database.json` to start with an empty scan history (reports in `reports/` are not auto-deleted).
- **Logging**: Add `import logging` and configure a logger if you want to log API errors or scan events to a file.

## Version History

- **v2.0**: Single-file backend, file and indicator scanning, VT/AbuseIPDB/Shodan, ML classification, Ollama analysis, dark-themed UI, TinyDB storage, JSON reports.

## Optional: Running with Docker

You can containerize the app by adding a `Dockerfile` that installs Python dependencies, copies the project, runs `ml/train.py`, and then runs `python app.py`. Ensure `config.yaml` is either baked in or mounted, and that the container has network access to Ollama and threat intel APIs if you use them.

## Credits

SentinelIQ v2.0 is built as an educational threat intelligence platform. It uses open-source libraries (FastAPI, TinyDB, scikit-learn, etc.) and optional third-party APIs (VirusTotal, AbuseIPDB, Shodan) and local LLM (Ollama). See `requirements.txt` and the respective vendors for licenses.

## Quick Verification

After starting the app, you can quickly verify endpoints: open http://localhost:8000 (dashboard), http://localhost:8000/docs (API docs), and try uploading a small .txt file from the Scan File page. You should be redirected to results with a risk score and level even without any API keys or Ollama.

## License and Disclaimer

This project is for educational and internal use. Use of threat intelligence APIs is subject to their respective terms of service and rate limits. Do not upload sensitive or classified data without proper authorization.

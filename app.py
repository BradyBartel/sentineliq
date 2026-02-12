"""
SentinelIQ v2.0 - Threat Intelligence Platform

Production-ready backend: file scanning, indicator analysis, ML classification,
and multi-source threat intelligence (VirusTotal, AbuseIPDB, Shodan) with
optional Ollama LLM analysis. All backend logic lives in this single file
for simplicity and educational clarity.

Architecture:
- Configuration is loaded from config.yaml (or defaults).
- TinyDB stores all scan results in database.json.
- Helper functions compute hashes and entropy; async functions call external APIs.
- Risk scoring is weighted: files use VT + ML; indicators use AbuseIPDB + Shodan.
- FastAPI serves HTML pages and REST API; static assets are under /static.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import Body, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from tinydb import TinyDB, Query

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------
# All paths are relative to the directory containing app.py (project root).
CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"
UPLOAD_DIR = Path(__file__).resolve().parent / "uploads"
REPORTS_DIR = Path(__file__).resolve().parent / "reports"
DB_PATH = Path(__file__).resolve().parent / "database.json"


def load_config() -> dict[str, Any]:
    """
    Load YAML configuration from config.yaml.

    If the file is missing, returns a default dict with empty API keys and
    sensible defaults for Ollama, security limits, and ML.

    Returns:
        Nested dict with keys: api_keys, ollama, security, ml.
    """
    if not CONFIG_PATH.exists():
        return {
            "api_keys": {"virustotal": "", "abuseipdb": "", "shodan": ""},
            "ollama": {"url": "http://localhost:11434", "model": "phi3"},
            "security": {"max_file_size": 104857600, "allowed_extensions": [".exe", ".dll", ".pdf", ".txt", ".bin"]},
            "ml": {"enabled": True, "model_path": "ml/model.pkl"},
        }
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

CONFIG = load_config()
UPLOAD_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)
db = TinyDB(DB_PATH)
scans_table = db.table("scans")

# Risk level boundaries (used in get_risk_level). Score in [0, 100].
RISK_LEVEL_LOW_MAX = 24
RISK_LEVEL_MEDIUM_MAX = 49
RISK_LEVEL_HIGH_MAX = 74
# 75-100 => critical

# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------
def calculate_sha256(file_path: Path) -> str:
    """
    Compute SHA-256 hash of a file.

    Reads the file in 64 KB chunks to avoid loading large files entirely
    into memory. The hash is returned as a lowercase hex string.

    Args:
        file_path: Path to the file to hash.

    Returns:
        SHA-256 digest as a 64-character hex string.
    """
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def calculate_entropy(file_path: Path) -> float:
    """
    Compute Shannon entropy of file bytes.

    Entropy measures randomness: 0 means all bytes identical, 8 means
    maximum randomness (each of 256 byte values equally likely). High
    entropy often indicates encryption or packing (suspicious); low
    entropy is typical of text or structured data.

    Formula: H = -sum(P(x) * log2(P(x))) over byte values x.

    Args:
        file_path: Path to the file.

    Returns:
        Entropy value in the range 0.0 to 8.0, rounded to 4 decimal places.
    """
    with open(file_path, "rb") as f:
        data = f.read()
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    n = len(data)
    ent = 0.0
    for count in freq.values():
        p = count / n
        if p > 0:
            ent -= p * math.log2(p)
    return round(ent, 4)


def extract_file_features(file_path: Path) -> dict[str, Any]:
    """
    Extract size, hash, entropy, and extension for a file.

    Used as input for VirusTotal lookup (sha256) and ML classification
    (size, entropy). Extension is normalized to lowercase.

    Args:
        file_path: Path to the file.

    Returns:
        Dict with keys: size, sha256, entropy, extension.
    """
    size = file_path.stat().st_size
    ext = file_path.suffix.lower()
    return {
        "size": size,
        "sha256": calculate_sha256(file_path),
        "entropy": calculate_entropy(file_path),
        "extension": ext if ext else ".(none)",
    }


# IPv4 and domain regex for indicator extraction from file content
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)


def extract_indicators_from_file(file_path: Path) -> list[dict[str, str]]:
    """
    Extract IP addresses and domain names from file content (text or PDF).

    Used to show "IPs/domains in this file" on the results page and let the
    user scan them. Returns a list of {"value": "...", "type": "ip"|"domain"}.
    """
    indicators: list[dict[str, str]] = []
    seen: set[str] = set()
    ext = (file_path.suffix or "").lower()

    def add(value: str, kind: str) -> None:
        v = value.strip().lower() if kind == "domain" else value.strip()
        if v and v not in seen:
            seen.add(v)
            indicators.append({"value": v, "type": kind})

    try:
        raw = file_path.read_bytes()
        text: str | None = None
        if ext == ".pdf":
            try:
                from pypdf import PdfReader
                import io
                reader = PdfReader(io.BytesIO(raw))
                parts = []
                for page in reader.pages:
                    try:
                        parts.append(page.extract_text() or "")
                    except Exception:
                        pass
                text = "\n".join(parts)
            except Exception:
                text = None
        else:
            for enc in ("utf-8", "utf-16", "latin-1", "cp1252"):
                try:
                    text = raw.decode(enc)
                    break
                except Exception:
                    continue
        if not text or len(text) > 5_000_000:
            return indicators
        for m in _RE_IPV4.finditer(text):
            add(m.group(0), "ip")
        for m in _RE_DOMAIN.finditer(text):
            # Skip common false positives (file extensions, etc.)
            d = m.group(0).lower()
            if d in ("com", "org", "net", "pdf", "exe", "dll", "txt"):
                continue
            add(m.group(0), "domain")
    except Exception:
        pass
    return indicators


# -----------------------------------------------------------------------------
# Threat Intelligence Integration (async)
# -----------------------------------------------------------------------------
async def query_virustotal(sha256: str) -> dict[str, Any]:
    """
    Look up a file hash on VirusTotal API v3.

    Requires api_keys.virustotal to be set in config. On missing key or
    any error (network, 404, rate limit), returns a safe default with
    zeros so the rest of the pipeline can still run.

    Args:
        sha256: SHA-256 hash of the file (hex string).

    Returns:
        Dict with keys: malicious, suspicious, harmless, total_engines.
    """
    key = CONFIG.get("api_keys", {}).get("virustotal", "").strip()
    if not key:
        return {"malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": key}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.get(url, headers=headers)
            r.raise_for_status()
            data = r.json()
    except Exception:
        # Network error, 404 (hash unknown), or rate limit: return safe default
        # so the pipeline can still compute ML and risk score.
        return {"malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "total_engines": sum(stats.values()) or 1,
    }


async def query_abuseipdb(ip: str) -> dict[str, Any]:
    """
    Look up an IP address on AbuseIPDB.

    Returns abuse confidence (0-100) and total report count. If no API key
    or on error, returns confidence 0 and reports 0.

    Args:
        ip: IPv4 address string.

    Returns:
        Dict with keys: confidence, reports.
    """
    key = CONFIG.get("api_keys", {}).get("abuseipdb", "").strip()
    if not key:
        return {"confidence": 0, "reports": 0}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": key, "Accept": "application/json"}
    params = {"ipAddress": ip}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.get(url, headers=headers, params=params)
            r.raise_for_status()
            data = r.json().get("data", {})
    except Exception:
        return {"confidence": 0, "reports": 0}
    return {
        "confidence": data.get("abuseConfidenceScore", 0),
        "reports": data.get("totalReports", 0),
    }


async def query_shodan(ip: str) -> dict[str, Any]:
    """
    Look up an IP on Shodan host API.

    Returns list of open ports and count of known vulnerabilities. Used
    in the indicator risk formula (more ports/vulns => higher score).
    Returns empty list and 0 vulns if no key or on error.

    Args:
        ip: IPv4 address string.

    Returns:
        Dict with keys: ports (list of int), vulns (int).
    """
    key = CONFIG.get("api_keys", {}).get("shodan", "").strip()
    if not key:
        return {"ports": [], "vulns": 0}
    url = f"https://api.shodan.io/shodan/host/{ip}"
    params = {"key": key}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.get(url, params=params)
            r.raise_for_status()
            data = r.json()
    except Exception:
        return {"ports": [], "vulns": 0}
    ports = data.get("ports", [])
    vulns = len(data.get("vulns", []))
    return {"ports": ports, "vulns": vulns}


# -----------------------------------------------------------------------------
# ML Classification
# -----------------------------------------------------------------------------
def classify_file(features: dict[str, Any]) -> tuple[str, float]:
    """
    Classify a file as benign or malicious using ML or rule-based fallback.

    If ml.enabled is False or model_path is missing, uses simple rules:
    high entropy (>7) or large size + high entropy => malicious. Otherwise
    loads model.pkl and runs RandomForest on [size, entropy].

    Args:
        features: Dict with at least size and entropy (and optionally sha256, extension).

    Returns:
        Tuple of (label, confidence). Label is "benign" or "malicious";
        confidence is in [0, 1].
    """
    if not CONFIG.get("ml", {}).get("enabled", True):
        # Rule-based fallback
        size = features.get("size", 0)
        entropy = features.get("entropy", 0)
        if entropy > 7.0 or (size > 100000 and entropy > 6.5):
            return "malicious", 0.7
        return "benign", 0.7
    model_path = Path(__file__).resolve().parent / CONFIG.get("ml", {}).get("model_path", "ml/model.pkl")
    if not model_path.exists():
        size, entropy = features.get("size", 0), features.get("entropy", 0)
        if entropy > 7.0:
            return "malicious", 0.65
        return "benign", 0.65
    import pickle
    with open(model_path, "rb") as f:
        model = pickle.load(f)
    X = [[features.get("size", 0), features.get("entropy", 0)]]
    pred = model.predict(X)[0]
    proba = model.predict_proba(X)[0]
    idx = list(model.classes_).index(pred) if pred in model.classes_ else 0
    confidence = float(proba[idx])
    return str(pred), round(confidence, 4)


# -----------------------------------------------------------------------------
# LLM Integration (Ollama)
# -----------------------------------------------------------------------------
async def get_llm_analysis(scan_data: dict[str, Any]) -> dict[str, Any]:
    """
    Request a short analysis from Ollama (summary, action, factors).

    Sends a prompt asking for JSON with keys summary, action, factors.
    If Ollama is unavailable or returns non-JSON, we return a default
    block so the UI always has something to show.

    Args:
        scan_data: Scan payload (file or indicator) to send to the model.

    Returns:
        Dict with keys: summary (str), action (str), factors (list of str).
    """
    base = CONFIG.get("ollama", {}).get("url", "http://localhost:11434")
    model = CONFIG.get("ollama", {}).get("model", "phi3")
    url = f"{base.rstrip('/')}/api/generate"
    prompt = (
        "Based on this security scan result, provide a one-sentence summary, "
        "one recommended action, and 2-3 short factors (comma-separated). "
        "Reply in JSON with keys: summary, action, factors (array).\n"
        + json.dumps(scan_data, indent=2)[:2000]
    )
    payload = {"model": model, "prompt": prompt, "stream": False}
    try:
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(url, json=payload)
            r.raise_for_status()
            text = r.json().get("response", "")
    except Exception as e:
        err_msg = str(e).replace("<", "").replace(">", "")[:200]
        return {
            "summary": "Automated analysis unavailable. Review indicators manually.",
            "action": "Quarantine if high risk; monitor otherwise.",
            "factors": ["LLM offline or error", f"Detail: {err_msg}"],
        }
    # Ollama may return JSON embedded in markdown or with extra text; try to
    # extract the first {...} block and parse it.
    try:
        start = text.find("{")
        if start >= 0:
            end = text.rfind("}") + 1
            if end > start:
                parsed = json.loads(text[start:end])
                return {
                    "summary": parsed.get("summary", "See scan details."),
                    "action": parsed.get("action", "Review manually."),
                    "factors": parsed.get("factors", []) if isinstance(parsed.get("factors"), list) else [str(parsed.get("factors", ""))],
                }
    except json.JSONDecodeError:
        pass
    return {
        "summary": text[:300] if text else "No LLM summary available.",
        "action": "Review scan results and take appropriate action.",
        "factors": ["LLM returned free text"],
    }


# -----------------------------------------------------------------------------
# Risk Scoring
# -----------------------------------------------------------------------------
# We use a single 0-100 scale for both files and indicators so the UI can
# display a consistent risk score and level (low/medium/high/critical).
# -----------------------------------------------------------------------------


def get_risk_level(score: float) -> str:
    """
    Map numeric risk score (0-100) to a categorical level.

    Thresholds: 0-24 low, 25-49 medium, 50-74 high, 75-100 critical.
    Used for UI badges and metrics aggregation.

    Args:
        score: Numeric risk score.

    Returns:
        One of "low", "medium", "high", "critical".
    """
    if score <= RISK_LEVEL_LOW_MAX:
        return "low"
    if score <= RISK_LEVEL_MEDIUM_MAX:
        return "medium"
    if score <= RISK_LEVEL_HIGH_MAX:
        return "high"
    return "critical"


def calculate_risk_score(scan_data: dict[str, Any], scan_type: str) -> float:
    """
    Compute unified risk score in the range 0-100.

    For files: VT contributes up to 50 points (malicious/total * 50), ML
    up to 40 when prediction is malicious (confidence * 40), plus 10 base.
    For indicators: AbuseIPDB confidence up to 60, Shodan (ports*2 + vulns*5)
    capped at 30, plus 10 base. Total is capped at 100.

    Args:
        scan_data: Dict with VT/ML or Abuse/Shodan fields already populated.
        scan_type: "file" or "indicator".

    Returns:
        Float in [0, 100], rounded to one decimal.
    """
    if scan_type == "file":
        vt = scan_data.get("vt_malicious", 0)
        total = scan_data.get("vt_total_engines", 1)
        vt_score = (vt / total) * 50 if total else 0
        ml_pred = scan_data.get("ml_prediction", "benign")
        ml_conf = scan_data.get("ml_confidence", 0)
        ml_score = (ml_conf * 40) if ml_pred == "malicious" else 0
        return min(100, round(vt_score + ml_score + 10, 1))
    # Indicator (IP/domain): AbuseIPDB up to 60 pts, Shodan up to 30, base 10.
    abuse = scan_data.get("abuse_confidence", 0)
    abuse_score = (abuse / 100) * 60
    ports = scan_data.get("shodan_ports", [])
    vulns = scan_data.get("shodan_vulns", 0)
    shodan_score = min((len(ports) * 2) + (vulns * 5), 30)
    return min(100, round(abuse_score + shodan_score + 10, 1))


# -----------------------------------------------------------------------------
# FastAPI App
# -----------------------------------------------------------------------------
app = FastAPI(title="SentinelIQ v2.0", version="2.0.0")

# Static files (CSS, etc.) are served under /static. HTML pages are served
# by explicit routes below so that /, /scan, /results, etc. return the
# correct page without requiring .html in the URL.
static_dir = Path(__file__).resolve().parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


def _serve_html(name: str) -> HTMLResponse:
    """Read an HTML file from the static directory and return it as HTMLResponse."""
    p = static_dir / name
    if p.exists():
        return HTMLResponse(content=p.read_text(encoding="utf-8"))
    raise HTTPException(status_code=404, detail="Page not found")


@app.get("/", response_class=HTMLResponse)
def index_page():
    return _serve_html("index.html")


@app.get("/scan", response_class=HTMLResponse)
def scan_page():
    return _serve_html("scan.html")


@app.get("/indicator", response_class=HTMLResponse)
def indicator_page():
    return _serve_html("indicator.html")


@app.get("/results", response_class=HTMLResponse)
def results_page():
    return _serve_html("results.html")


@app.get("/mass-scan", response_class=HTMLResponse)
def mass_scan_page():
    return _serve_html("mass-scan.html")


@app.get("/about", response_class=HTMLResponse)
def about_page():
    return _serve_html("about.html")


@app.get("/history", response_class=HTMLResponse)
def history_page():
    return _serve_html("history.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SentinelIQ v2.0"}


@app.get("/api/status")
async def api_status():
    """
    Return service status: Ollama reachable, and which API keys are configured.
    Used by the dashboard to show "Ollama: connected", "VirusTotal: not set", etc.
    """
    ollama_ok = False
    base = CONFIG.get("ollama", {}).get("url", "http://localhost:11434")
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"{base.rstrip('/')}/api/tags")
            if r.status_code == 200:
                ollama_ok = True
    except Exception:
        pass
    keys = CONFIG.get("api_keys", {})
    return {
        "ollama_ok": ollama_ok,
        "virustotal_configured": bool((keys.get("virustotal") or "").strip()),
        "abuseipdb_configured": bool((keys.get("abuseipdb") or "").strip()),
        "shodan_configured": bool((keys.get("shodan") or "").strip()),
    }


@app.get("/api/context")
async def api_context():
    """
    Return network context: your public IP and local IPs (for "IPs around you").
    Used by the UI to show "Your public IP" and "Scan my IP" / scan local IPs.
    """
    import socket
    public_ip: str = ""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get("https://api.ipify.org")
            if r.status_code == 200:
                public_ip = (r.text or "").strip()
    except Exception:
        pass
    local_ips: list[str] = []
    try:
        hostname = socket.gethostname()
        local_ips.append(socket.gethostbyname(hostname))
        for res in socket.getaddrinfo(hostname, None):
            # res is (family, type, proto, canonname, sockaddr); sockaddr is (ip, port) for IPv4
            addr = res[4][0] if len(res[4]) else ""
            if addr and addr != "127.0.0.1" and addr not in local_ips:
                local_ips.append(addr)
    except Exception:
        pass
    return {"public_ip": public_ip, "local_ips": local_ips[:10]}


@app.post("/api/scan/file")
async def api_scan_file(file: UploadFile = File(...)):
    """
    Accept a file upload, analyze it, and store the result.

    Flow: validate extension and size -> save to uploads/ -> compute
    features (hash, entropy) -> VirusTotal -> ML classify -> risk score ->
    Ollama analysis -> insert into TinyDB -> delete temp file -> return id and score.
    """
    ext = Path(file.filename or "").suffix.lower()
    allowed = CONFIG.get("security", {}).get("allowed_extensions", [])
    if allowed and ext not in allowed:
        raise HTTPException(400, f"Extension {ext} not allowed. Allowed: {allowed}")
    max_size = CONFIG.get("security", {}).get("max_file_size", 104857600)
    content = await file.read()
    if len(content) > max_size:
        raise HTTPException(400, "File too large")
    save_path = UPLOAD_DIR / f"{int(time.time() * 1000)}_{(file.filename or 'file')}"
    save_path.write_bytes(content)
    start = time.perf_counter()
    # Process the file: features -> VT -> ML -> risk -> LLM -> store. Temp file
    # is removed in the finally block below.
    try:
        features = extract_file_features(save_path)
        sha256 = features["sha256"]
        vt = await query_virustotal(sha256)
        pred, conf = classify_file(features)
        scan_data = {
            "sha256": sha256,
            "size": features["size"],
            "entropy": features["entropy"],
            "extension": features["extension"],
            "vt_malicious": vt["malicious"],
            "vt_suspicious": vt["suspicious"],
            "vt_harmless": vt["harmless"],
            "vt_total_engines": vt["total_engines"] or 1,
            "ml_prediction": pred,
            "ml_confidence": conf,
        }
        risk = calculate_risk_score(scan_data, "file")
        level = get_risk_level(risk)
        llm = await get_llm_analysis(scan_data)
        elapsed = round(time.perf_counter() - start, 2)
        extracted = extract_indicators_from_file(save_path)
        doc = {
            "id": int(time.time() * 1000),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "type": "file",
            "target": file.filename or "unknown",
            "sha256": sha256,
            "size": features["size"],
            "entropy": features["entropy"],
            "extension": features["extension"],
            "vt_malicious": vt["malicious"],
            "vt_suspicious": vt["suspicious"],
            "vt_harmless": vt["harmless"],
            "ml_prediction": pred,
            "ml_confidence": conf,
            "abuse_score": 0,
            "abuse_reports": 0,
            "shodan_ports": [],
            "extracted_indicators": extracted,
            "risk_score": risk,
            "risk_level": level,
            "llm_summary": llm["summary"],
            "llm_action": llm["action"],
            "llm_factors": llm["factors"],
            "processing_time": elapsed,
        }
        # Document shape matches the schema in the plan: id, timestamp, type,
        # target, file/indicator-specific fields, risk_score, risk_level,
        # llm_* fields, processing_time. This allows results and report
        # endpoints to return a single consistent structure.
        scans_table.insert(doc)
        return {"id": doc["id"], "risk_score": risk, "risk_level": level}
    finally:
        if save_path.exists():
            save_path.unlink(missing_ok=True)


@app.post("/api/scan/indicator")
async def api_scan_indicator(data: dict[str, Any] = Body(default=None)):
    """
    Scan an IP address or domain name.

    Expects JSON body with key "target". For IPv4 we query AbuseIPDB and
    Shodan; for domains the same target is sent but those APIs may not
    support it. Risk is computed from abuse confidence and Shodan ports/vulns.
    """
    target = (data or {}).get("target", "").strip()
    if not target:
        raise HTTPException(400, "Missing 'target' (IP or domain)")
    # AbuseIPDB and Shodan expect an IPv4 address. If the user submitted a
    # domain, we still pass it to the APIs (they may resolve or reject); for
    # risk scoring we only get meaningful data when target is an IP.
    ip_match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$", target)
    ip = ip_match.group(1) if ip_match else target
    start = time.perf_counter()
    abuse = await query_abuseipdb(ip)
    shodan = await query_shodan(ip) if ip_match else {"ports": [], "vulns": 0}
    scan_data = {
        "abuse_confidence": abuse["confidence"],
        "abuse_reports": abuse["reports"],
        "shodan_ports": shodan["ports"],
        "shodan_vulns": shodan["vulns"],
    }
    risk = calculate_risk_score(scan_data, "indicator")
    level = get_risk_level(risk)
    llm = await get_llm_analysis({"target": target, **scan_data})
    elapsed = round(time.perf_counter() - start, 2)
    doc = {
        "id": int(time.time() * 1000),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
        "type": "indicator",
        "target": target,
        "sha256": "",
        "size": 0,
        "entropy": 0,
        "extension": "",
        "vt_malicious": 0,
        "vt_suspicious": 0,
        "vt_harmless": 0,
        "ml_prediction": "",
        "ml_confidence": 0,
        "abuse_score": abuse["confidence"],
        "abuse_reports": abuse["reports"],
        "shodan_ports": shodan["ports"],
        "risk_score": risk,
        "risk_level": level,
        "llm_summary": llm["summary"],
        "llm_action": llm["action"],
        "llm_factors": llm["factors"],
        "processing_time": elapsed,
    }
    scans_table.insert(doc)
    return {"id": doc["id"], "risk_score": risk, "risk_level": level}


# -----------------------------------------------------------------------------
# Read-only API: fetch scan, history, metrics, report download
# -----------------------------------------------------------------------------
# These endpoints do not modify state. They query TinyDB and return JSON
# (or a file for the report endpoint). The frontend uses them to populate
# the dashboard, history table, results page, and report download.


@app.get("/api/scan/{scan_id}")
def api_get_scan(scan_id: int):
    """Return the full scan document for the given id (used by results page)."""
    q = Query()
    hits = scans_table.search(q.id == scan_id)
    if not hits:
        raise HTTPException(404, "Scan not found")
    return hits[0]


@app.get("/api/history")
def api_history(limit: int = 100, type_filter: str | None = None):
    """
    List scans, most recent first.

    Query params: limit (default 100), type_filter ("file" or "indicator"
    to filter). Used by the history page and for dropdown filters.
    """
    all_docs = sorted(scans_table.all(), key=lambda d: d.get("id", 0), reverse=True)
    if type_filter and type_filter in ("file", "indicator"):
        all_docs = [d for d in all_docs if d.get("type") == type_filter]
    return {"scans": all_docs[:limit]}


@app.get("/api/metrics")
def api_metrics():
    """
    Return dashboard statistics.

    Aggregates: total_scans, low_risk, medium_risk, high_risk, critical_risk,
    avg_risk_score, and a "recent" list of the latest 10 scans for the
    dashboard table.
    """
    all_docs = scans_table.all()
    total = len(all_docs)
    low = sum(1 for d in all_docs if d.get("risk_level") == "low")
    medium = sum(1 for d in all_docs if d.get("risk_level") == "medium")
    high = sum(1 for d in all_docs if d.get("risk_level") == "high")
    critical = sum(1 for d in all_docs if d.get("risk_level") == "critical")
    scores = [d.get("risk_score", 0) for d in all_docs if isinstance(d.get("risk_score"), (int, float))]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0
    return {
        "total_scans": total,
        "low_risk": low,
        "medium_risk": medium,
        "high_risk": high,
        "critical_risk": critical,
        "avg_risk_score": avg_score,
        "recent": sorted(all_docs, key=lambda d: d.get("id", 0), reverse=True)[:10],
    }


@app.get("/api/export/history")
def api_export_history(limit: int = 1000, type_filter: str | None = None):
    """
    Export scan history as CSV for reporting or external analysis.
    Query params: limit (default 1000), type_filter (file | indicator).
    """
    all_docs = sorted(scans_table.all(), key=lambda d: d.get("id", 0), reverse=True)
    if type_filter and type_filter in ("file", "indicator"):
        all_docs = [d for d in all_docs if d.get("type") == type_filter]
    all_docs = all_docs[:limit]
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "timestamp", "type", "target", "risk_score", "risk_level", "sha256", "extension", "vt_malicious", "abuse_score", "processing_time"])
    for d in all_docs:
        w.writerow([
            d.get("id", ""),
            d.get("timestamp", ""),
            d.get("type", ""),
            (d.get("target") or "").replace("\n", " "),
            d.get("risk_score", ""),
            d.get("risk_level", ""),
            ((d.get("sha256") or "")[:16] + "...") if d.get("sha256") else "",
            d.get("extension", ""),
            d.get("vt_malicious", ""),
            d.get("abuse_score", ""),
            d.get("processing_time", ""),
        ])
    csv_content = buf.getvalue()
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_history.csv"},
    )


@app.get("/api/report/{scan_id}")
def api_report(scan_id: int):
    """
    Generate a JSON report file for the given scan and return it as a download.

    Writes the scan document to reports/report_{id}.json and returns it
    with Content-Disposition attachment so the browser offers to save it.
    """
    q = Query()
    hits = scans_table.search(q.id == scan_id)
    if not hits:
        raise HTTPException(404, "Scan not found")
    report_path = REPORTS_DIR / f"report_{scan_id}.json"
    report_path.write_text(json.dumps(hits[0], indent=2), encoding="utf-8")
    return FileResponse(
        str(report_path),
        filename=f"sentinel_report_{scan_id}.json",
        media_type="application/json",
    )


if __name__ == "__main__":
    # Run the ASGI app with Uvicorn. Bind to 0.0.0.0 so the server is
    # reachable from other machines on the network (e.g. for demos).
    # For production, consider: uvicorn app:app --workers 2 --host 0.0.0.0 --port 8000
    import uvicorn

    # Default port 8000; override with PORT env var if desired.
    uvicorn.run(app, host="0.0.0.0", port=8000)

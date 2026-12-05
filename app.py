from __future__ import annotations

import os
import time
from pathlib import Path

from flask import Flask, current_app, jsonify, request, send_from_directory
from flask_cors import CORS

from blocklist_engine import EMPTY_BLOCKLIST, load_blocklist_file, merge_blocklist_indices
from dataset_loader import load_dataset_blocklist
from live_checks import safe_http_probe
from scanner import ScanResult, analyze_url, result_to_dict


def _blocklist_path() -> Path:
    raw = os.environ.get("BLOCKLIST_PATH", "blocklist.txt")
    p = Path(raw)
    return p if p.is_absolute() else Path(__file__).resolve().parent / p


def _dataset_blocklist_path() -> Path | None:
    raw = (os.environ.get("MALICIOUS_URL_DATASET") or "").strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.is_absolute() else Path(__file__).resolve().parent / p


def _auto_update_urlhaus(ds_path: Path):
    needs_update = True
    if ds_path.exists():
        if time.time() - ds_path.stat().st_mtime < 12 * 3600:
            needs_update = False
            
    if needs_update:
        print("Updating URLhaus dataset...")
        try:
            import requests
            r = requests.get("https://urlhaus.abuse.ch/downloads/text/", timeout=15)
            if r.status_code == 200:
                ds_path.parent.mkdir(parents=True, exist_ok=True)
                ds_path.write_text(r.text, encoding="utf-8")
                print("URLhaus dataset updated.")
        except Exception as e:
            print(f"Skipping URLhaus update: {e}")

def _scan_probe(result: ScanResult) -> dict:
    if not current_app.config["ENABLE_HTTP_PROBE"]:
        return {"skipped": True, "reason": "disabled"}
    if (
        request.remote_addr not in {"127.0.0.1", "::1"}
        or request.host.partition(":")[0] not in {"127.0.0.1", "localhost"}
        or request.headers.get("Origin") not in (None, request.host_url.rstrip("/"))
    ):
        return {"skipped": True, "reason": "local_only"}
    if any(finding["code"] == "blocklist_hit" for finding in result.findings):
        return {"skipped": True, "reason": "blocklist_hit"}
    return safe_http_probe(result.url)


def create_app() -> Flask:
    frontend_dir = Path(__file__).resolve().parent / "frontend"
    app = Flask(__name__, static_folder=frontend_dir / "static")
    app.config["ENABLE_HTTP_PROBE"] = os.environ.get("ENABLE_HTTP_PROBE") == "1"
    # Allow all origins - covers Netlify, Render previews, and local dev.
    CORS(
        app,
        origins=["*"],
        allow_headers=["Content-Type", "Authorization"],
        methods=["GET", "POST", "OPTIONS"],
    )
    base = load_blocklist_file(_blocklist_path())
    
    ds_path = _dataset_blocklist_path()
    if not ds_path:
        ds_path = Path(__file__).resolve().parent / "data" / "urlhaus_dataset.txt"
        
    _auto_update_urlhaus(ds_path)
    
    ds_ix = load_dataset_blocklist(ds_path) if ds_path and ds_path.exists() else EMPTY_BLOCKLIST
    app.config["BLOCKLIST"] = merge_blocklist_indices(base, ds_ix)

    @app.get("/")
    def serve_index():
        return send_from_directory(frontend_dir, "index.html")

    @app.get("/health")
    def health():
        """Keep-alive endpoint for Render / UptimeRobot."""
        return jsonify({"status": "ok"}), 200

    @app.post("/api/scan")
    def api_scan():
        data = request.get_json(silent=True) or {}
        url = data.get("url") or ""
        inc = data.get("include_features", True)
        if isinstance(inc, str):
            inc = inc.strip().lower() in ("1", "true", "yes")
        result = analyze_url(
            url,
            blocklist=current_app.config["BLOCKLIST"],
            include_features=bool(inc),
        )
        if data.get("probe_http") is True:
            result.live_meta = {"probe": _scan_probe(result)}
        return jsonify(result_to_dict(result))

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    print(f"CyberGuard: open http://{host}:{port}/ in your browser.")
    print("If port 5000 is in use (common on Windows), run: set PORT=5001 && python app.py")
    app.run(debug=True, host=host, port=port)

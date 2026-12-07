"""
AI SOC Assistant - Minimal Windows Log Threat Detection Microservice (POC)

Exclusively bound to 127.0.0.1:8000.
Requires X-Internal-Service-Key matching PYTHON_DETECTOR_SECRET.
Supports only: .log, .txt, .json, .csv.
"""

import hmac
import os
import sys
from pathlib import Path
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

# Ensure the local AI_SOC_Assistant directory is in sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

def load_env_file():
    """Load environment variables from a local .env file if present, without overwriting existing environment."""
    env_file = BASE_DIR / ".env"
    if not env_file.is_file():
        return
    try:
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip("'\"")
                if k and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass

load_env_file()

from windows_log_detector import detect_suspicious_windows_logs

app = Flask(__name__)
# 10MB upload limit to match dashboard
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {".log", ".txt", ".json", ".csv"}


def is_authenticated() -> bool:
    """Verify shared service token in constant time."""
    expected_secret = os.environ.get("PYTHON_DETECTOR_SECRET", "").strip()
    if not expected_secret:
        return False

    client_token = request.headers.get("X-Internal-Service-Key", "").strip()
    if not client_token:
        return False

    return hmac.compare_digest(client_token.encode("utf-8"), expected_secret.encode("utf-8"))


@app.route("/health", methods=["GET"])
def health():
    """Healthcheck endpoint."""
    expected_secret = os.environ.get("PYTHON_DETECTOR_SECRET", "").strip()
    return jsonify({
        "status": "ok",
        "service": "windows-log-detector",
        "auth_configured": bool(expected_secret)
    }), 200


@app.route("/api/detect/windows", methods=["POST"])
def detect_windows():
    """Analyze Windows logs from uploaded file or raw payload."""
    if not is_authenticated():
        return jsonify({"error": "Unauthorized: Invalid or missing service token."}), 401

    filename = ""
    file_bytes = b""

    # Handle multipart file upload
    if "file" in request.files:
        uploaded = request.files["file"]
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "No file provided in request."}), 400
        filename = secure_filename(uploaded.filename)
        file_bytes = uploaded.read()
    elif request.is_json:
        payload = request.get_json(silent=True) or {}
        filename = secure_filename(payload.get("filename", "input.log"))
        content = payload.get("content", "")
        file_bytes = content.encode("utf-8") if isinstance(content, str) else b""
    else:
        return jsonify({"error": "Request must be multipart/form-data or application/json."}), 400

    if not file_bytes:
        return jsonify({"error": "File or content payload cannot be empty."}), 400

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({
            "error": f"Unsupported file extension '{ext}'. Allowed extensions are: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        }), 400

    try:
        report = detect_suspicious_windows_logs(file_bytes, filename)
        return jsonify(report), 200
    except Exception as exc:
        # Return generic error description without leaking sensitive internal paths or credentials
        return jsonify({"error": f"Detection analysis failed: {str(exc)}"}), 500


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({"error": "Payload exceeds 10MB limit."}), 413


if __name__ == "__main__":
    # Bound exclusively to loopback interface 127.0.0.1 on port 8000
    print("[Python Detector] Starting service on http://127.0.0.1:8000")
    app.run(host="127.0.0.1", port=8000, debug=False)

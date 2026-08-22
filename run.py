"""
PII Sentinel - Single-Command Launcher
Starts the FastAPI backend & Web UI on http://127.0.0.1:8000
"""

import sys
import os
import webbrowser
import uvicorn

def main():
    port = 8000
    host = "127.0.0.1"

    print("=" * 65)
    print("  🛡️  PII SENTINEL — Automated PII Detection & Redaction Engine")
    print("  🔥  True-Burn Deep Content Stream & Memory Scrubber Active")
    print(f"  🚀  Server starting on: http://{host}:{port}")
    print("=" * 65)

    # Open browser automatically after a short delay
    try:
        webbrowser.open(f"http://{host}:{port}")
    except Exception:
        pass

    # Run FastAPI via Uvicorn
    uvicorn.run("app.main:app", host=host, port=port, reload=False, log_level="info")

if __name__ == "__main__":
    main()

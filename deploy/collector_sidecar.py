import os
import time
import json
import urllib.request
import urllib.error
import threading

API_URL = os.environ.get("SENTINELX_API_URL", "http://localhost:8000")
COWRIE_LOG_PATH = os.environ.get("COWRIE_LOG_PATH", "/logs/cowrie/cowrie.json")
DIONAEA_LOG_PATH = os.environ.get("DIONAEA_LOG_PATH", "/logs/dionaea/dionaea.log")
OPENCANARY_LOG_PATH = os.environ.get("OPENCANARY_LOG_PATH", "/logs/opencanary/opencanary.log")
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL_SECONDS", "1.5"))

def post_log_batch(source: str, line: str):
    url = f"{API_URL}/api/honeypots/collector/ingest"
    payload = json.dumps({
        "source": source,
        "log_data": line,
        "collection_tier": "LIVE_HONEYPOT",
        "_internal_sensor_verified": True
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "SentinelX-Sidecar/2.6.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            pass
    except Exception as e:
        print(f"[Sidecar Warning] Ingestion error: {e}")

def tail_file(filepath: str, source: str):
    print(f"[*] Starting log tail thread for {source} at {filepath}")
    while not os.path.exists(filepath):
        time.sleep(POLL_INTERVAL)

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                post_log_batch(source, line)
            else:
                time.sleep(POLL_INTERVAL)

def main():
    print(f"[*] SentinelX Honeynet Log Collector Sidecar v2.6.0 starting...")
    print(f"[*] Target API: {API_URL}")

    monitors = [
        (COWRIE_LOG_PATH, "cowrie"),
        (DIONAEA_LOG_PATH, "dionaea"),
        (OPENCANARY_LOG_PATH, "opencanary")
    ]

    threads = []
    for path, src in monitors:
        t = threading.Thread(target=tail_file, args=(path, src), daemon=True)
        t.start()
        threads.append(t)

    while True:
        time.sleep(10.0)

if __name__ == "__main__":
    main()

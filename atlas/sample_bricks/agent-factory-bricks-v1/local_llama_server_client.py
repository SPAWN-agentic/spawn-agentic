SIMULATE = True
ENABLE_LIVE_CONNECTION = False
SERVER_URL = "http://127.0.0.1:8080"
MODEL_NAME = "local-model"
TIMEOUT_SECONDS = 30
import json
import sys
import urllib.request
from pathlib import Path

def complete(prompt):
    if SIMULATE or not ENABLE_LIVE_CONNECTION:
        return f"simulated reply to: {prompt}"
    payload = json.dumps({"model": MODEL_NAME, "prompt": prompt}).encode("utf-8")
    request = urllib.request.Request(SERVER_URL + "/completion", data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        data = json.loads(response.read().decode("utf-8"))
    return str(data.get("content", ""))

def main():
    prompt = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else "hello"
    print(f"mode: {'simulate' if SIMULATE or not ENABLE_LIVE_CONNECTION else 'live'}")
    print(f"model: {MODEL_NAME}")
    print(complete(prompt))

if __name__ == "__main__":
    main()

DEFAULT_CONFIG_NAME = "config.json"
STRICT_MODE = True
import json
import sys
from pathlib import Path

def load_config(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        if STRICT_MODE:
            raise
        return {}

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CONFIG_NAME
    config = load_config(path)
    for key in sorted(config):
        print(f"{key}={config[key]}")
    print(f"keys: {len(config)}")

if __name__ == "__main__":
    main()

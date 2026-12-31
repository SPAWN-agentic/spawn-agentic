"""Load a JSON config and report missing required keys."""
import argparse
import json
from pathlib import Path

# Tweak points
CONFIG_FILE = "config.json"
REQUIRED_KEYS = "name,version"


def load_config(path, required=()):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config must be a JSON object")
    missing = [key for key in required if key not in data]
    if missing:
        raise ValueError("missing keys: " + ", ".join(missing))
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check a JSON config for required keys.")
    parser.add_argument("--file", default=CONFIG_FILE)
    parser.add_argument("--required", default=REQUIRED_KEYS)
    args = parser.parse_args(argv)
    required = [k.strip() for k in args.required.split(",") if k.strip()]
    data = load_config(args.file, required)
    print(json.dumps({"ok": True, "keys": sorted(data)}, indent=2))
    return data


if __name__ == "__main__":
    main()

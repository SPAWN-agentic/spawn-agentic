"""Config loader brick: read a JSON config file and fill in defaults.

Source idea: foundations skeleton (safe defaults) and blueprint skeleton manifest.
Provides: config. Requires: nothing.
"""
import json
from pathlib import Path

DEFAULTS = {"name": "my-app", "log_file": "app.log", "max_steps": 6}


def load_config(path="config.json", defaults=None):
    settings = dict(DEFAULTS if defaults is None else defaults)
    p = Path(path)
    if p.is_file():
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config must be a JSON object")
        settings.update(data)
    return settings


def save_config(path, settings):
    Path(path).write_text(json.dumps(settings, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return str(path)

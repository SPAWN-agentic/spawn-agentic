"""Check a JSON object against a small schema of required fields and types."""
import argparse
import json
from pathlib import Path

# Tweak points
DATA_FILE = "data.json"
SCHEMA_FILE = "schema.json"

TYPES = {"str": str, "int": int, "float": float, "bool": bool, "list": list, "dict": dict}


def validate(obj, schema):
    errors = []
    if not isinstance(obj, dict):
        return ["data must be a JSON object"]
    for field, spec in schema.items():
        type_name, required = spec
        expected = TYPES.get(type_name)
        if expected is None:
            errors.append(f"unknown type {type_name}")
            continue
        if field not in obj:
            if required:
                errors.append(f"missing {field}")
        elif not isinstance(obj[field], expected) or (expected is int and isinstance(obj[field], bool)):
            errors.append(f"{field} must be {type_name}")
    extra = set(obj) - set(schema)
    if extra:
        errors.append(f"unknown fields {sorted(extra)}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate a JSON object against a schema.")
    parser.add_argument("--file", default=DATA_FILE)
    parser.add_argument("--schema", default=SCHEMA_FILE)
    args = parser.parse_args(argv)
    data = json.loads(Path(args.file).read_text(encoding="utf-8"))
    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))
    errors = validate(data, schema)
    print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
    return errors


if __name__ == "__main__":
    main()

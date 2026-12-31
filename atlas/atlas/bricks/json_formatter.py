"""Check, pretty-print, and summarize JSON. The original file is not changed."""
import argparse
import json
from pathlib import Path

# Tweak points
JSON_FILE = "data.json"
OUTPUT_FILE = ""
INDENT = 2
SORT_KEYS = False


def format_json(json_file=JSON_FILE, output_file=OUTPUT_FILE, indent=INDENT, sort_keys=SORT_KEYS):
    path = Path(json_file).expanduser()
    text = path.read_text(encoding="utf-8-sig")

    def reject_constant(value):
        raise ValueError(f"Invalid JSON number: {value}")

    try:
        data = json.loads(text, parse_constant=reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}, line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    pretty = json.dumps(data, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n"
    if isinstance(data, dict):
        kind = "object"
        count = len(data)
        keys = list(data.keys())
    elif isinstance(data, list):
        kind = "array"
        count = len(data)
        keys = []
    else:
        kind = type(data).__name__
        count = 1
        keys = []
    saved = ""
    if output_file:
        output = Path(output_file).expanduser()
        with output.open("x", encoding="utf-8") as fh:
            fh.write(pretty)
        saved = str(output)
    return {"type": kind, "count": count, "keys": keys, "pretty": pretty, "saved": saved}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate and format a JSON file.")
    parser.add_argument("--file", default=JSON_FILE)
    parser.add_argument("--output", default=OUTPUT_FILE, help="Optional new file for the formatted JSON.")
    args = parser.parse_args(argv)
    result = format_json(args.file, args.output)
    print(result["pretty"], end="")
    print(f"JSON type: {result['type']}; items: {result['count']}")
    return result


if __name__ == "__main__":
    main()

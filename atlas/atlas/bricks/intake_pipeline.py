"""Route intake records: process, duplicate, or human review. Does not change the input file."""
import argparse
import json
from pathlib import Path

# Tweak points
RECORDS_FILE = "records.json"
EMAIL_FIELD = "email"
AMOUNT_FIELD = "amount_cents"


def route_records(records, email_field=EMAIL_FIELD, amount_field=AMOUNT_FIELD):
    seen = set()
    out = []
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Each record must be a JSON object")
        key = (record.get(email_field), record.get(amount_field))
        if key in seen:
            out.append({"route": "duplicate"})
            continue
        seen.add(key)
        out.append({"route": "process" if record.get(email_field) else "human_review"})
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Route intake records.")
    parser.add_argument("--file", default=RECORDS_FILE)
    args = parser.parse_args(argv)
    data = json.loads(Path(args.file).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Records file must contain a JSON list")
    result = route_records(data)
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main()

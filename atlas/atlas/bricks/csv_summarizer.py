"""Summarize each column of a CSV file without changing it."""
import argparse
import csv
import json
import math
import statistics
from pathlib import Path

# Tweak points
CSV_FILE = "data.csv"
ENCODING = "utf-8-sig"


def summarize_csv(csv_file=CSV_FILE, encoding=ENCODING):
    path = Path(csv_file).expanduser()
    with path.open("r", encoding=encoding, newline="") as fh:
        reader = csv.DictReader(fh)
        columns = list(reader.fieldnames or [])
        values = {name: [] for name in columns}
        rows = 0
        for row in reader:
            rows += 1
            for name in columns:
                values[name].append((row.get(name) or "").strip())
    summary = {}
    for name in columns:
        present = [v for v in values[name] if v != ""]
        info = {"filled": len(present), "empty": rows - len(present), "unique": len(set(present))}
        numbers = []
        try:
            for value in present:
                number = float(value)
                if not math.isfinite(number):
                    raise ValueError("not finite")
                numbers.append(number)
        except ValueError:
            numbers = []
        if numbers:
            info.update({
                "min": min(numbers),
                "max": max(numbers),
                "sum": sum(numbers),
                "mean": statistics.fmean(numbers),
                "median": statistics.median(numbers),
            })
        summary[name] = info
    return {"rows": rows, "columns": summary}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Summarize a CSV file.")
    parser.add_argument("--file", default=CSV_FILE)
    args = parser.parse_args(argv)
    result = summarize_csv(args.file)
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main()

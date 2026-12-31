"""Convert JSON list-of-objects to CSV, or CSV to JSON. Stdlib only, no network, no deleting files."""
import sys, os
INDENT = 2  # JSON indent when outputting JSON
DELIMITER = ","  # CSV delimiter

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import csv, json, io

def main():
    text=read_input(); path=input_path()
    if path.endswith(".csv"):
        rows=list(csv.DictReader(io.StringIO(text),delimiter=DELIMITER))
        print(json.dumps(rows,indent=INDENT))
    else:
        rows=json.loads(text)
        out=io.StringIO(); w=csv.DictWriter(out,fieldnames=list(rows[0].keys()),delimiter=DELIMITER,lineterminator="\n")
        w.writeheader(); w.writerows(rows)
        print(out.getvalue(),end="")

if __name__ == "__main__":
    main()

"""Load a CSV file into a SQLite table. Stdlib only, no network, no deleting files."""
import sys, os
OUTPUT_DB = "output.db"  # SQLite database file to create/update
TABLE_NAME = "data"  # Table name
REPLACE_TABLE = True  # Drop and recreate table if it exists

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import csv, sqlite3

def main():
    path=input_path()
    with open(path,newline="",encoding="utf-8") as f:
        rows=list(csv.reader(f))
    header, data = rows[0], rows[1:]
    def quote_ident(name):
        return '"' + str(name).replace('"', '""') + '"'
    table = quote_ident(TABLE_NAME)
    cols=", ".join(f'{quote_ident(c)} TEXT' for c in header)
    con=sqlite3.connect(OUTPUT_DB)
    if REPLACE_TABLE: con.execute(f'DROP TABLE IF EXISTS {table}')
    con.execute(f'CREATE TABLE IF NOT EXISTS {table} ({cols})')
    ph=", ".join("?"*len(header))
    con.executemany(f'INSERT INTO {table} VALUES ({ph})', data)
    con.commit(); con.close()
    print(f"loaded {len(data)} rows into {TABLE_NAME} ({', '.join(header)})")

if __name__ == "__main__":
    main()

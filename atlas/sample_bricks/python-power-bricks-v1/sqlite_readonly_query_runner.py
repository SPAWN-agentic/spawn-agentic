"""Run a read-only SELECT query (demo in-memory DB if DB_PATH empty). Stdlib only, no network, no deleting files."""
import sys, os
DB_PATH = ""  # SQLite file to open read-only; empty = demo data
MAX_ROWS = 100  # Maximum rows printed

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import sqlite3

def main():
    sql=read_input().strip()
    if not sql.lower().startswith("select"):
        print("error: only SELECT queries allowed"); return
    if DB_PATH:
        con=sqlite3.connect(f"file:{DB_PATH}?mode=ro",uri=True)
    else:
        con=sqlite3.connect(":memory:")
        con.execute("CREATE TABLE users (name TEXT, age INTEGER)")
        con.executemany("INSERT INTO users VALUES (?,?)",[("Ada",36),("Grace",85),("Alan",41)])
    for row in con.execute(sql).fetchmany(MAX_ROWS):
        print(", ".join(str(v) for v in row))
    con.close()

if __name__ == "__main__":
    main()

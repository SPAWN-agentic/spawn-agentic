"""Date utilities; input YYYY-MM-DD. Stdlib only, no network, no deleting files."""
import sys, os
ADD_DAYS = 7  # Days to add for the +N line

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import calendar
from datetime import date, timedelta

def main():
    y,m,d=[int(x) for x in read_input().strip().split("-")]
    dt=date(y,m,d)
    print(f"date: {dt.isoformat()}")
    print(f"weekday: {calendar.day_name[dt.weekday()]}")
    print(f"plus_{ADD_DAYS}_days: {(dt+timedelta(days=ADD_DAYS)).isoformat()}")
    print(f"days_in_month: {calendar.monthrange(y,m)[1]}")
    print(f"leap_year: {calendar.isleap(y)}")

if __name__ == "__main__":
    main()

"""Convert units; input like: 100 cm to m. Stdlib only, no network, no deleting files."""
import sys, os
DECIMALS = 4  # Decimal places, trailing zeros trimmed

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re

FACTORS={("cm","m"):0.01,("m","cm"):100,("km","m"):1000,("m","km"):0.001,
("kg","g"):1000,("g","kg"):0.001,("lb","kg"):0.453592,("kg","lb"):2.20462,
("in","cm"):2.54,("cm","in"):0.393701,("mi","km"):1.60934,("km","mi"):0.621371}
def main():
    m=re.match(r"([\d.]+)\s*(\w+)\s+to\s+(\w+)",read_input().strip())
    value,src,dst=float(m.group(1)),m.group(2),m.group(3)
    if src=="c" and dst=="f": result=value*9/5+32
    elif src=="f" and dst=="c": result=(value-32)*5/9
    else: result=value*FACTORS[(src,dst)]
    text=f"{result:.{DECIMALS}f}".rstrip("0").rstrip(".")
    print(f"{value:g} {src} = {text} {dst}")

if __name__ == "__main__":
    main()

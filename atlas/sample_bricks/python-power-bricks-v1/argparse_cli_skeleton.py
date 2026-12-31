"""argparse CLI skeleton with a greeting command. Stdlib only, no network, no deleting files."""
import sys, os
DEFAULT_NAME = "World"  # Name used if input empty
GREETING = "Hello"  # Greeting word

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import argparse

def main():
    parser=argparse.ArgumentParser(description="Greeting CLI skeleton")
    parser.add_argument("name",nargs="?",default=None,help="who to greet")
    parser.add_argument("--loud",action="store_true",help="shout it")
    text=read_input().strip()
    args=parser.parse_args(text.split() if text else [])
    msg=f"{GREETING}, {args.name or DEFAULT_NAME}!"
    print(msg.upper() if args.loud else msg)

if __name__ == "__main__":
    main()

"""Run a delayed task with sched (delay from input seconds). Stdlib only, no network, no deleting files."""
import sys, os
DEFAULT_DELAY = 0  # Delay seconds if input empty
TASK_MESSAGE = "task done"  # Message when task fires

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import sched, time

def main():
    text=read_input().strip()
    delay=float(text) if text else DEFAULT_DELAY
    s=sched.scheduler(time.time,time.sleep)
    s.enter(delay,1,lambda: print(TASK_MESSAGE))
    print(f"scheduled in {delay:g}s")
    s.run()

if __name__ == "__main__":
    main()

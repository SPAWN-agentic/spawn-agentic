"""To-do list stored in a JSON file; input lines: add X / done N / list. Stdlib only, no network, no deleting files."""
import sys, os
TODO_FILE = "todo.json"  # JSON file storing tasks

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import json

def load():
    if os.path.isfile(TODO_FILE):
        with open(TODO_FILE,encoding="utf-8") as f: return json.load(f)
    return []
def main():
    tasks=load()
    for line in read_input().splitlines():
        line=line.strip()
        if line.startswith("add "): tasks.append({"task":line[4:],"done":False})
        elif line.startswith("done "):
            i=int(line[5:])-1
            if 0<=i<len(tasks): tasks[i]["done"]=True
    with open(TODO_FILE,"w",encoding="utf-8") as f: json.dump(tasks,f,indent=2)
    for i,t in enumerate(tasks,1):
        print(f"{i}. [{'x' if t['done'] else ' '}] {t['task']}")

if __name__ == "__main__":
    main()

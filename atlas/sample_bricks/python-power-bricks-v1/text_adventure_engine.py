"""Tiny text adventure engine; input is one command per line. Stdlib only, no network, no deleting files."""
import sys, os
START_ROOM = "hall"  # Starting room
WIN_ITEM = "key"  # Item needed to win

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

ROOMS={"hall":{"desc":"A stone hall.","east":"vault","item":"key"},
"vault":{"desc":"A glittering vault.","west":"hall","item":"gem"}}
def main():
    room=START_ROOM; inventory=[]
    print(ROOMS[room]["desc"])
    for cmd in [l.strip().lower() for l in read_input().splitlines() if l.strip()]:
        if cmd in ("east","west","north","south") and cmd in ROOMS[room]:
            room=ROOMS[room][cmd]; print(ROOMS[room]["desc"])
        elif cmd=="take":
            item=ROOMS[room].get("item")
            if item and item not in inventory:
                inventory.append(item); print(f"took {item}")
            else: print("nothing to take")
        elif cmd=="inventory":
            print("inventory: "+(", ".join(inventory) or "empty"))
        elif cmd=="quit":
            print("bye"); break
        else: print("unknown command")
    if WIN_ITEM in inventory: print("you win")

if __name__ == "__main__":
    main()

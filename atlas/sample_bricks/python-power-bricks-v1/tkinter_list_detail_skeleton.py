"""Tkinter list + detail app skeleton (set RUN_GUI=True to launch). Stdlib only, no network, no deleting files."""
import sys, os
RUN_GUI = False  # Launch the window
ITEMS = ["Alpha", "Beta", "Gamma"]  # List items
WINDOW_TITLE = "Items"  # Window title

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

def build_app():
    import tkinter as tk
    root=tk.Tk(); root.title(WINDOW_TITLE)
    box=tk.Listbox(root); box.pack(side="left",fill="y")
    detail=tk.Label(root,text="Select an item"); detail.pack(side="right",padx=10)
    for item in ITEMS: box.insert("end",item)
    box.bind("<<ListboxSelect>>",lambda e: detail.config(text=box.get(box.curselection())))
    return root
def main():
    print(f"Tkinter list+detail skeleton ready: {len(ITEMS)} items")
    if RUN_GUI: build_app().mainloop()

if __name__ == "__main__":
    main()

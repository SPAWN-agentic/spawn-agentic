"""Tkinter form app skeleton (set RUN_GUI=True to launch). Stdlib only, no network, no deleting files."""
import sys, os
RUN_GUI = False  # Launch the window
FIELDS = ["Name", "Email"]  # Form field labels
WINDOW_TITLE = "Form"  # Window title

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
    entries={}
    for i,label in enumerate(FIELDS):
        tk.Label(root,text=label).grid(row=i,column=0,sticky="e")
        e=tk.Entry(root); e.grid(row=i,column=1); entries[label]=e
    tk.Button(root,text="Submit",command=lambda: print({k:v.get() for k,v in entries.items()})).grid(row=len(FIELDS),column=1)
    return root
def main():
    print(f"Tkinter form skeleton ready: {', '.join(FIELDS)}")
    if RUN_GUI: build_app().mainloop()

if __name__ == "__main__":
    main()

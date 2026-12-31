RUN_GUI = False
WINDOW_TITLE = "ATLAS App"
WINDOW_WIDTH = 640
WINDOW_HEIGHT = 480
import sys
from pathlib import Path

def launch(label):
    import tkinter as tk
    root = tk.Tk()
    root.title(WINDOW_TITLE)
    root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
    tk.Label(root, text=label).pack()
    root.mainloop()

def main():
    label = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else "ready"
    if RUN_GUI:
        launch(label)
    else:
        print(f"gui: {WINDOW_TITLE} {WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        print(f"label: {label}")
        print("status: ready (headless)")

if __name__ == "__main__":
    main()

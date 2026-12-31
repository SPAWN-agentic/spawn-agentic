"""Tkinter mini app skeleton brick: one window, one input, one button, one result line.

Source idea: blueprint interface topics, kept to a single simple screen.
Provides: gui. Requires: nothing.
"""


def make_app(title="Mini app", action=None):
    import tkinter as tk

    root = tk.Tk()
    root.title(title)
    entry = tk.Entry(root, width=40)
    entry.pack(padx=10, pady=(10, 4))
    result = tk.Label(root, text="", anchor="w")

    def on_click():
        text = entry.get()
        result.configure(text=str(action(text)) if action else text.upper())

    root.action = on_click
    import tkinter as tk2
    tk2.Button(root, text="Go", command=on_click).pack(pady=4)
    result.pack(fill="x", padx=10, pady=(4, 10))
    return root, entry, result


def main():
    root, _entry, _result = make_app()
    root.mainloop()


if __name__ == "__main__":
    main()

from pathlib import Path
from types import SimpleNamespace

from wraith.dashboard import tkapp


def test_dashboard_icons_exist_and_are_wired():
    ico = tkapp._ICON_DIR / "wraith-python-green.ico"
    png = tkapp._ICON_DIR / "wraith-python-green.png"
    assert ico.is_file() and ico.read_bytes()[:4] == b"\x00\x00\x01\x00"
    assert png.is_file() and png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    calls = []
    image = object()

    class Root:
        def iconbitmap(self, **kwargs):
            calls.append(("iconbitmap", kwargs))

        def iconphoto(self, default, photo):
            calls.append(("iconphoto", default, photo))

    def photo_image(**kwargs):
        calls.append(("PhotoImage", kwargs["file"]))
        return image

    original = tkapp.sys
    try:
        tkapp.sys = SimpleNamespace(platform="win32")
        root = Root()
        tkapp._set_window_icons(root, SimpleNamespace(PhotoImage=photo_image))
    finally:
        tkapp.sys = original
    assert calls == [
        ("iconbitmap", {"default": str(ico)}),
        ("PhotoImage", str(png)),
        ("iconphoto", True, image),
    ]
    assert root._wraith_icon_image is image
    source = Path(tkapp.__file__).read_text(encoding="utf-8")
    run = source[source.index("def run_tk("):source.index("class _Window")]
    assert run.index('SetCurrentProcessExplicitAppUserModelID("SPAWN.WRAITH.Dashboard")') < run.index("root = tk.Tk()")
    assert "_set_window_icons(root, tk)" in source


def test_missing_dashboard_icons_are_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(tkapp, "_ICON_DIR", tmp_path)
    monkeypatch.setattr(tkapp, "sys", SimpleNamespace(platform="win32"))
    tkapp._set_window_icons(object(), object())

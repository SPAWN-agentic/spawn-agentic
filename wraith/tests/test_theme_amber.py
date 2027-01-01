"""The Tk window uses the central terminal-green palette and no other hex."""

import re
from pathlib import Path

from wraith.dashboard.theme import AMBER, BG, DIM, FAINT, RED

ROOT = Path(__file__).resolve().parents[1]
_HEX = re.compile(r"#[0-9A-Fa-f]{3,8}")
_PALETTE = {
    "#040A06", "#7DFD9E", "#55CC75", "#245C34", "#B5FFC8", "#0E2E18",
    "#5FE383", "#154522", "#376F47", "#FFD166", "#FF6B6B",
}


def test_theme_defines_only_the_green_palette():
    source = (ROOT / "wraith" / "dashboard" / "theme.py").read_text(encoding="utf-8")
    assert set(_HEX.findall(source)) == _PALETTE
    assert {BG, AMBER, DIM, FAINT, RED} == {'#040A06', '#7DFD9E', '#55CC75', '#245C34', '#FF6B6B'}
    window = (ROOT / "wraith" / "dashboard" / "tkapp.py").read_text(encoding="utf-8")
    assert _HEX.findall(window) == []


def test_dashboard_has_no_old_amber_palette():
    old = {"#" + value for value in ("0a0700", "ffb000", "b37a00", "5c3f00")}
    dashboard = ROOT / "wraith" / "dashboard"
    files = [p for p in dashboard.rglob("*") if p.suffix in {".py", ".css", ".html", ".js", ".svg"}]
    assert files
    from wraith.dashboard import theme
    from wraith.dashboard.triagetab import RISK_COLORS

    sources = {str(path): path.read_text(encoding="utf-8").lower() for path in files}
    sources["generated CSS"] = theme.css_text().lower()
    for name, source in sources.items():
        assert not any(color in source for color in old), name
        assert not re.search(r"""["'](?:amber|goldenrod|darkgoldenrod)["']""", source), name
        assert not re.search(r""":\s*(?:amber|goldenrod|darkgoldenrod)\s*[;}]""", source), name

    assert theme.ACCENT == "#7DFD9E"
    assert RISK_COLORS["MEDIUM"] == theme.WARNING
    assert RISK_COLORS["HIGH"] == theme.RED
    assert len({theme.ACCENT, theme.WARNING, theme.RED}) == 3


def _contrast(foreground, background):
    def luminance(color):
        channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return sum(c * w for c, w in zip(linear, (0.2126, 0.7152, 0.0722)))

    a, b = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def test_green_text_contrast():
    from wraith.dashboard import theme

    pairs = [
        (theme.TEXT, theme.BG),
        (theme.TEXT, theme.BUTTON),
        (theme.TEXT, theme.FAINT),
        (theme.LIGHT, theme.HOVER_BG),
        (theme.PRESSED, theme.PRESSED_BG),
        (theme.DIM, theme.BG),
        (theme.WARNING, theme.BG),
        (theme.RED, theme.BG),
        (theme.BG, theme.ACCENT),
        (theme.BG, theme.DIM),
    ]
    for foreground, background in pairs:
        assert _contrast(foreground, background) >= 4.5, (foreground, background)

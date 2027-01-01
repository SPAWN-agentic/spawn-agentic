"""Pure-stdlib multi-resolution PNG-in-ICO generator for the ATLAS 8-bit square robot icon."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Sequence

ICON_SIZES: tuple[int, ...] = (32, 64, 128)
DEFAULT_ICON_PATH = Path(__file__).resolve().parent / "assets" / "atlas_robot.ico"
WINDOW_ICON_ICO = Path(__file__).resolve().parents[2] / "assets" / "atlas.ico"
WINDOW_ICON_PNG = Path(__file__).resolve().parents[2] / "assets" / "atlas_icon.png"


def _hex_to_rgba(color: str, alpha: int = 255) -> tuple[int, int, int, int]:
    c = color.lstrip("#")
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16), alpha)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    body = chunk_type + data
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + body + struct.pack(">I", crc)


def encode_rgba_png(width: int, height: int, rgba_rows: Sequence[bytes]) -> bytes:
    """Encode raw RGBA scanlines into a valid PNG byte stream using pure Python stdlib."""
    raw = b"".join(b"\x00" + row for row in rgba_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw, level=9))
        + _png_chunk(b"IEND", b"")
    )


def render_robot_icon_png(
    size: int,
    *,
    grid: Sequence[str],
    body_color: str = "#C8102E",
    highlight_color: str = "#FF1E42",
    obsidian_color: str = "#06090E",
) -> bytes:
    """Render the original 8-bit square robot onto a square RGBA PNG with transparent exterior."""
    rows_n = len(grid)
    cols_n = len(grid[0])
    body_rgba = _hex_to_rgba(body_color, 255)
    hi_rgba = _hex_to_rgba(highlight_color, 255)
    obs_rgba = _hex_to_rgba(obsidian_color, 255)
    trans_rgba = (0, 0, 0, 0)

    # Zero padding: crop the empty border of the grid, then scale the robot to touch the icon edges.
    filled = [(y, x) for y, row in enumerate(grid) for x, cell in enumerate(row) if cell == "1"]
    top = min(y for y, _x in filled)
    bottom = max(y for y, _x in filled)
    left = min(x for _y, x in filled)
    right = max(x for _y, x in filled)
    crop_h = bottom - top + 1
    crop_w = right - left + 1

    scanlines: list[bytes] = []
    for y in range(size):
        row_buf = bytearray()
        gy = top + min(crop_h - 1, (y * crop_h) // size)
        for x in range(size):
            gx = left + min(crop_w - 1, (x * crop_w) // size)
            if 0 <= gy < rows_n and 0 <= gx < cols_n:
                cell = grid[gy][gx]
                if cell == "1":
                    # Subtle top-edge highlight on the upper rim for crispness
                    rgba = hi_rgba if gy == 0 else body_rgba
                elif 5 <= gy <= 8 and "1" in grid[gy][:gx] and "1" in grid[gy][gx + 1:]:
                    # Interior eye cutout: obsidian black on red chassis (gaps between bottom legs stay transparent)
                    rgba = obs_rgba
                else:
                    rgba = trans_rgba
            else:
                rgba = trans_rgba
            row_buf.extend(rgba)
        scanlines.append(bytes(row_buf))
    return encode_rgba_png(size, size, scanlines)


def build_robot_ico_bytes(
    grid: Sequence[str],
    *,
    sizes: Sequence[int] = ICON_SIZES,
    body_color: str = "#C8102E",
    highlight_color: str = "#FF1E42",
    obsidian_color: str = "#06090E",
) -> bytes:
    """Build a multi-resolution Windows .ico file (PNG-in-ICO format, 100% Python stdlib)."""
    png_entries: list[tuple[int, bytes]] = [
        (
            int(sz),
            render_robot_icon_png(
                int(sz),
                grid=grid,
                body_color=body_color,
                highlight_color=highlight_color,
                obsidian_color=obsidian_color,
            ),
        )
        for sz in sizes
    ]

    header = struct.pack("<HHH", 0, 1, len(png_entries))
    offset = 6 + 16 * len(png_entries)
    dir_entries: list[bytes] = []
    payloads: list[bytes] = []
    for sz, png_bytes in png_entries:
        dim_byte = 0 if sz >= 256 else sz
        dir_entries.append(
            struct.pack("<BBBBHHII", dim_byte, dim_byte, 0, 0, 1, 32, len(png_bytes), offset)
        )
        payloads.append(png_bytes)
        offset += len(png_bytes)
    return header + b"".join(dir_entries) + b"".join(payloads)


def ensure_robot_ico(grid: Sequence[str], dest: Path = DEFAULT_ICON_PATH) -> Path:
    """Write the multi-resolution 8-bit square robot .ico if missing or regenerate deterministically."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(build_robot_ico_bytes(grid))
    return dest

#!/usr/bin/env python3
"""Render assets/social-preview.png (1280x640) with PIL.

GitHub's social preview is the first thing anyone sees when the repo is shared,
so it is generated rather than hand-made: the text is real text, the numbers come
from PARITY.md, and re-running this keeps the card honest after a parity change.
"""
import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "social-preview.png"
W, H = 1280, 640
BG, BG2 = (10, 14, 19), (13, 17, 23)
GRID = (28, 35, 45)
GREEN = (63, 185, 80)
GREEN_DIM = (34, 116, 50)
WHITE = (230, 237, 243)
GREY = (139, 148, 158)
DIM = (125, 133, 144)

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


def parity_count() -> str:
    """Read "248 flags, 248 wired" out of PARITY.md so the card cannot drift."""
    doc = (ROOT / "PARITY.md").read_text() if (ROOT / "PARITY.md").exists() else ""
    total = re.search(r"\*\*\s*(\d+)\s+flags accepted\s*\*\*", doc)
    wired = re.search(r"\*\*\s*(\d+)\s+wired\s*\*\*", doc)
    if total and wired:
        return f"{wired.group(1)}/{total.group(1)} flags wired"
    return "sqlmap-compatible"


def draw_grid(d: ImageDraw.ImageDraw) -> None:
    for x in range(0, W, 32):
        d.line([(x, 0), (x, H)], fill=GRID, width=1)
    for y in range(0, H, 32):
        d.line([(0, y), (W, y)], fill=GRID, width=1)


def draw_shield(d: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """A shield outline with a keyhole, five nested, fading outward."""
    for i, alpha in enumerate((255, 150, 95, 55, 30)):
        s = 1.0 - i * 0.16
        top, bot, half = cy - 168 * s, cy + 168 * s, 128 * s
        # a shield: flat top, straight sides, tapering to a point at the bottom
        pts = [(cx - half, top), (cx + half, top),
               (cx + half, cy + 24 * s), (cx + half * 0.62, cy + 112 * s),
               (cx, bot),
               (cx - half * 0.62, cy + 112 * s), (cx - half, cy + 24 * s)]
        shade = tuple(int(c * alpha / 255) for c in GREEN)
        d.line(pts + [pts[0]], fill=shade, width=max(1, int(3 * s)), joint="curve")
    r = 20
    d.ellipse([cx - r, cy - 26, cx + r, cy + 14], outline=GREEN, width=3)
    d.line([(cx, cy + 12), (cx, cy + 62)], fill=GREEN, width=3)


def main() -> int:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # vertical vignette
    for y in range(H):
        t = y / H
        d.line([(0, y), (W, y)], fill=tuple(int(BG[i] + (BG2[i] - BG[i]) * t) for i in range(3)))
    draw_grid(d)

    title = ImageFont.truetype(MONO_BOLD, 120)
    sub = ImageFont.truetype(SANS, 34)
    sub2 = ImageFont.truetype(SANS, 34)
    small = ImageFont.truetype(MONO, 21)

    d.text((84, 96), "xqlmap", font=title, fill=GREEN)
    d.text((86, 250), "SQL injection engine", font=sub, fill=WHITE)
    d.text((86, 296), "Rust kernel + Go orchestrator", font=sub2, fill=GREY)

    d.rectangle([84, 372, 724, 375], fill=GREEN)
    line = f"sqlmap-compatible   ·   {parity_count()}   ·   GPL-2.0"
    d.text((86, 400), line, font=small, fill=DIM)

    draw_shield(d, 980, 310)

    img.save(OUT, optimize=True)
    print(f"wrote {OUT} ({W}x{H}) — {line.strip()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Draws the app icons: a small e-paper screen with a heart. Run: python3 tools/make_icons.py
from PIL import Image, ImageDraw
import os

def icon(size, maskable=False):
    s = size / 512
    img = Image.new("RGBA", (size, size), (239, 236, 228, 255) if maskable else (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = 96 if maskable else 24
    if not maskable:
        d.rounded_rectangle([0, 0, size - 1, size - 1], radius=int(110 * s), fill=(239, 236, 228, 255))
    # frame and paper
    fx0, fy0, fx1, fy1 = [int(v * s) for v in (pad + 20, pad + 70, 512 - pad - 20, 512 - pad - 70)]
    d.rounded_rectangle([fx0, fy0, fx1, fy1], radius=int(28 * s), fill=(43, 42, 39, 255))
    b = int(26 * s)
    d.rectangle([fx0 + b, fy0 + b, fx1 - b, fy1 - b], fill=(230, 227, 218, 255))
    # heart, pixel style
    cx, cy = size / 2, (fy0 + fy1) / 2
    u = (fx1 - fx0) / 22
    heart = ["01100110", "11111111", "11111111", "11111111", "01111110", "00111100", "00011000"]
    for r, row in enumerate(heart):
        for c, ch in enumerate(row):
            if ch == "1":
                x0 = cx + (c - 4) * u; y0 = cy + (r - 3.5) * u
                d.rectangle([int(x0), int(y0), int(x0 + u) - 1, int(y0 + u) - 1], fill=(27, 26, 23, 255))
    return img

out = os.path.join(os.path.dirname(__file__), "..", "app", "icons")
icon(192).save(os.path.join(out, "icon-192.png"))
icon(512).save(os.path.join(out, "icon-512.png"))
icon(512, maskable=True).save(os.path.join(out, "icon-maskable-512.png"))

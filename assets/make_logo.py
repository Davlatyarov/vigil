"""Draws the Vigil emblem and writes icon.ico and logo_128.bgra (needs Pillow)."""
import io, struct
from pathlib import Path
from PIL import Image, ImageDraw

HERE = Path(__file__).parent
WHITE, BLUE = (240, 243, 247), (77, 191, 254)
TILE, EDGE = (38, 40, 44), (74, 78, 86)


# A letter V folded from two planes, on a 100 x 100 grid.
LEFT = [(9, 15), (34, 15), (50, 54), (50, 88), (41, 88)]
RIGHT = [(100 - x, y) for x, y in LEFT]


def render(size):
    n = size * 8 if size < 200 else size * 4
    im = Image.new("RGBA", (n, n), (*TILE, 0))
    d = ImageDraw.Draw(im)
    m = n * 0.02
    d.rounded_rectangle((m, m, n - m, n - m), n * 0.22, fill=TILE, outline=EDGE, width=max(1, int(n * 0.02)))
    scale = 0.80 if size <= 24 else 0.70
    place = lambda pts: [(n / 2 + (x - 50) * n / 100 * scale, n / 2 + (y - 51.5) * n / 100 * scale) for x, y in pts]
    d.polygon(place(LEFT), fill=WHITE)
    d.polygon(place(RIGHT), fill=BLUE)
    return im.resize((size, size), Image.LANCZOS)


def png(im):
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
images = [png(render(s)) for s in sizes]
head, body, offset = struct.pack("<HHH", 0, 1, len(sizes)), b"", 6 + 16 * len(sizes)
for s, data in zip(sizes, images):
    head += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset + len(body))
    body += data
(HERE / "icon.ico").write_bytes(head + body)
(HERE / "logo_128.bgra").write_bytes(render(128).tobytes("raw", "BGRA"))

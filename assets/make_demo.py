"""Draws docs/images/demo-ru.webp and demo-en.webp, the moving pictures of the README. Needs Pillow.

The window of Vigil is real: for ru and en and for each step 0, 1, 2 run the test `preview_pages` with
VIGIL_PREVIEW_DIR=<folder>/<language><step>, VIGIL_PREVIEW_STORY=<step> and VIGIL_PREVIEW_ADMIN=1
(for en also VIGIL_PREVIEW_ENGLISH=1). Then: python assets/make_demo.py <folder> <language> [<folder for stills>]
The thief, its window and the notification are drawn here.
"""
import sys
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

W, H = 1200, 675
STEP = 40  # ms, 25 pictures a second while something moves
PAD = 900  # room around a window for its shadow and for the camera
FONTS = "C:/Windows/Fonts/"
ACCENT, TEXT, DIM, AMBER = (76, 178, 255), (242, 244, 248), (160, 168, 180), (245, 185, 95)

WORDS = {
    "ru": dict(
        captions=["Vigil охраняет пароли, сессии и кошельки", "Вредная программа ищет, что украсть",
                  "Открыла файл-ловушку и заморожена", "Что с ней делать, решаете вы", "Угроза остановлена"],
        lines=["Поиск паролей и кошельков", r"C:\Users\Example\Desktop\Old wallets", "Чтение: wallet seed.txt"],
        frozen="Заморожена",
        toast=["Поймана подозрительная программа", "free_skins.exe (PID 4120)", "Ловушка: криптокошелёк. Заморожен"],
        calm=["Установили и забыли", "Vigil запускается вместе с Windows и пишет вам, только когда кого-то поймал"],
        cards=[("Процессор", "≈ {} %", "одного ядра"), ("Память", "≈ {} МБ", "оперативной памяти")],
        note="Замер на одном компьютере. У вас цифры могут немного отличаться"),
    "en": dict(
        captions=["Vigil guards passwords, sessions and wallets", "Malware looks for something to steal",
                  "It opened a decoy file and is frozen", "You decide what happens to it", "Threat stopped"],
        lines=["Searching for passwords and wallets", r"C:\Users\Example\Desktop\Old wallets", "Reading: wallet seed.txt"],
        frozen="Frozen",
        toast=["A suspicious program was caught", "free_skins.exe (PID 4120)", "Decoy: crypto wallet. Frozen"],
        calm=["Install and forget", "Vigil starts with Windows and writes only when it has caught something"],
        cards=[("Processor", "≈ {}%", "of one core"), ("Memory", "≈ {} MB", "of RAM")],
        note="Measured on one computer. Yours may differ a little"),
}


def font(name, size):
    return ImageFont.truetype(FONTS + name, size)


def ease(t):
    return 4 * t ** 3 if t < 0.5 else 1 - (2 - 2 * t) ** 3 / 2


def mix(a, b, t):
    return tuple(x + (y - x) * t for x, y in zip(a, b))


def rounded(size, radius):
    big = Image.new("L", (size[0] * 2, size[1] * 2))
    ImageDraw.Draw(big).rounded_rectangle((0, 0, big.width - 1, big.height - 1), radius * 2, fill=255)
    return big.resize(size, Image.LANCZOS)


def floating(picture, radius, shadow=40):
    """The picture with round corners, a thin edge and a shadow, in a large empty layer."""
    w, h = picture.size
    layer = Image.new("RGBA", (w + 2 * PAD, h + 2 * PAD))
    # The shadow is soft, so a small one enlarged is as good and much quicker.
    dark = Image.new("L", ((w + 2 * PAD) // 8, (h + 2 * PAD) // 8))
    ImageDraw.Draw(dark).rounded_rectangle((PAD // 8, (PAD + 24) // 8, (PAD + w) // 8, (PAD + h + 24) // 8), radius // 8, fill=170)
    layer.putalpha(dark.filter(ImageFilter.GaussianBlur(shadow / 8)).resize(layer.size, Image.BICUBIC))
    picture = picture.convert("RGB")
    ImageDraw.Draw(picture).rounded_rectangle((0, 0, w - 1, h - 1), radius, outline=(72, 78, 90), width=2)
    layer.paste(picture, (PAD, PAD), rounded((w, h), radius))
    return layer


def put(frame, layer, camera, opacity=1.0):
    """`camera`: which point of the window is in the middle of the frame, and how large a pixel is."""
    if opacity <= 0:
        return
    x, y, scale = camera
    x, y, w, h = x + PAD, y + PAD, W / scale, H / scale
    part = layer.resize((W, H), Image.LANCZOS, box=(x - w / 2, y - h / 2, x + w / 2, y + h / 2))
    alpha = part.getchannel("A")
    frame.paste(part.convert("RGB"), (0, 0), alpha if opacity >= 1 else alpha.point(lambda a: int(a * opacity)))


def backdrop():
    small = Image.new("RGB", (W // 4, H // 4))
    pixels = small.load()
    for y in range(small.height):
        for x in range(small.width):
            u, v = x / small.width, y / small.height
            glow = max(0, 1 - ((u - 0.22) ** 2 + (v - 0.1) ** 2) ** 0.5 / 0.8) ** 2
            other = max(0, 1 - ((u - 0.95) ** 2 + (v - 0.95) ** 2) ** 0.5 / 0.7) ** 2
            pixels[x, y] = tuple(int(a + b * glow + c * other) for a, b, c in zip((13, 17, 27), (14, 58, 104), (38, 22, 84)))
    return small.resize((W, H), Image.BICUBIC)


def make(folder, lang, stills=None):
    words = WORDS[lang]
    page = lambda step, name: Image.open(f"{folder}/{lang}{step}/{name}-1590.bmp").convert("RGB")
    home, caught, done = (floating(page(s, n), 16) for s, n in ((0, "overview"), (1, "journal"), (2, "journal")))
    back = backdrop()
    logo = Image.open("docs/images/logo.png").convert("RGBA").resize((52, 52), Image.LANCZOS)
    frames, times, marks = [], [], []

    # Twice the size it is shown in, so that letters stay sharp.
    TW, TH = 1520, 700
    title, mono, chip = font("segoeui.ttf", 32), font("CascadiaMono.ttf", 34), font("seguisb.ttf", 44)

    def thief(typed, ice=0.0):
        p = Image.new("RGB", (TW, TH), (14, 15, 20))
        d = ImageDraw.Draw(p)
        d.rectangle((0, 0, TW, 84), fill=(30, 31, 40))
        d.text((44, 42), "free_skins.exe", font=title, fill=TEXT, anchor="lm")
        d.line([(TW - 62, 32), (TW - 42, 52)], fill=DIM, width=3)
        d.line([(TW - 42, 32), (TW - 62, 52)], fill=DIM, width=3)
        for i, line in enumerate(words["lines"]):
            if typed > 0:
                y = 170 + i * 84
                d.text((56, y), ">", font=mono, fill=ACCENT if i < 2 else (255, 110, 110), anchor="lm")
                d.text((100, y), line[:typed], font=mono, fill=(214, 218, 226) if i < 2 else (255, 140, 135), anchor="lm")
            typed -= len(line)
        if ice:
            cold = Image.blend(p, Image.new("RGB", p.size, (64, 140, 205)), 0.5)
            d = ImageDraw.Draw(cold)
            for w, c in ((14, (150, 210, 250)), (6, (222, 243, 255))):
                d.rounded_rectangle((0, 0, TW - 1, TH - 1), 24, outline=c, width=w)
            half = d.textlength(words["frozen"], font=chip) / 2 + 52
            d.rounded_rectangle((TW / 2 - half, 500, TW / 2 + half, 604), 52, fill=(232, 246, 255))
            d.text((TW / 2, 551), words["frozen"], font=chip, fill=(16, 66, 112), anchor="mm")
            p = Image.blend(p, cold, ice)
        return floating(p, 24, 56)

    toast = Image.new("RGB", (430, 124), (40, 43, 52))
    d = ImageDraw.Draw(toast)
    toast.paste(logo, (18, 20), logo)
    for i, (line, f, c) in enumerate(zip(words["toast"], (font("seguisb.ttf", 18), font("segoeui.ttf", 17), font("segoeui.ttf", 17)), (TEXT, DIM, AMBER))):
        d.text((86, 14 + i * 32), line, font=f, fill=c)
    toast_mask = rounded(toast.size, 12)

    shade = Image.new("L", (1, H))
    for y in range(H):
        shade.putpixel((0, y), int(255 * min(1, max(0, (y - 480) / 105))))
    shade = shade.resize((W, H))
    label = font("seguisb.ttf", 32)

    def show(frame, caption, ms=STEP, strength=1.0):
        frame.paste((10, 13, 20), (0, 0), shade)
        layer = Image.new("RGBA", (W, H))
        d = ImageDraw.Draw(layer)
        d.text((W / 2, 624), words["captions"][caption], font=label, fill=TEXT + (int(255 * strength),), anchor="mm")
        frame.paste(layer, (0, 0), layer)
        frames.append(frame)
        times.append(ms)

    def scene(*parts):
        frame = back.copy()
        for part in parts:
            put(frame, *part)
        return frame

    def blurred(frame):
        frame = frame.resize((W // 4, H // 4), Image.BOX).filter(ImageFilter.GaussianBlur(2.5)).resize((W, H), Image.BICUBIC)
        return Image.blend(frame, Image.new("RGB", (W, H), (8, 11, 18)), 0.45)

    def slide(start, caption, picture, n):
        for i in range(1, n + 1):
            show(picture(ease(i / n)), caption, strength=min(1, i / 6) if start else 1)

    def pointer(frame, x, y, press=0.0):
        big = Image.new("RGBA", (160, 160))
        d = ImageDraw.Draw(big)
        if press:
            r = 24 + 36 * press
            d.ellipse((80 - r, 80 - r, 80 + r, 80 + r), outline=ACCENT + (int(255 * (1 - press * 0.7)),), width=6)
        shape = [(0, 0), (0, 63), (15, 49), (26, 74), (37, 69), (26, 45), (46, 45)]
        d.polygon([(80 + a, 80 + b) for a, b in shape], fill=(255, 255, 255, 255), outline=(20, 20, 20, 255), width=3)
        big = big.resize((80, 80), Image.LANCZOS)
        frame.paste(big, (int(x) - 40, int(y) - 40), big)
        return frame

    # 1. Vigil at home.
    HOME = (795, 440, 0.72)
    show(scene((home, HOME)), 0, 2200)
    marks.append(len(frames) - 1)

    # 2. The thief comes to the front and types.
    sharp = scene((home, HOME))
    soft = blurred(sharp)
    centre = (TW / 2, TH / 2 + 60, 0.56)
    empty = thief(0)

    def comes(t):
        frame = Image.blend(sharp, soft, t)
        put(frame, empty, (centre[0], centre[1] - 90 * (1 - t), centre[2] * (0.94 + 0.06 * t)), t)
        return frame

    def with_thief(layer, camera=centre):
        frame = soft.copy()
        put(frame, layer, camera)
        return frame

    slide(True, 1, comes, 12)
    total = 0
    for i, line in enumerate(words["lines"]):
        for n in range(2, len(line) + 2, 2):
            show(with_thief(thief(total + min(n, len(line)))), 1)
        total += len(line)
        show(with_thief(thief(total)), 1, (300, 300, 160)[i])
    marks.append(len(frames) - 1)

    # 3. Frozen; the notification comes in.
    for i in range(1, 7):
        show(with_thief(thief(total, i / 6)), 2, strength=i / 6)
    iced = with_thief(thief(total, 1.0))
    show(iced.copy(), 2, 600)

    def told(t):
        frame = iced.copy()
        x = int(W - (toast.width + 24) * t)
        frame.paste(toast, (x, 24), toast_mask)
        return frame

    slide(False, 2, told, 12)
    show(told(1), 2, 2000)
    marks.append(len(frames) - 1)

    # 4. The journal; the camera goes to the buttons.
    TOP, LOW = (795, 440, 0.72), (640, 850, 1.0)
    # The button that closes a program is the only red text at the bottom.
    low = page(1, "journal").crop((0, 900, 1590, 1000)).load()
    red = [(x, y) for x in range(1590) for y in range(100) if low[x, y][0] > 200 and low[x, y][1] < 150 and low[x, y][2] < 150]
    bx, by = sum(x for x, _ in red) / len(red), 900 + sum(y for _, y in red) / len(red)
    before = told(1)
    journal = scene((caught, TOP))
    slide(True, 3, lambda t: Image.blend(before, journal, t), 10)
    show(journal.copy(), 3, 1500)
    marks.append(len(frames) - 1)
    LOW = (LOW[0], by - 40, LOW[2])
    slide(False, 3, lambda t: scene((caught, mix(TOP, LOW, t))), 20)
    near = scene((caught, LOW))
    at = lambda x, y: (W / 2 + (x - LOW[0]) * LOW[2], H / 2 + (y - LOW[1]) * LOW[2])
    end = at(bx, by)
    slide(False, 3, lambda t: pointer(near.copy(), *mix((980, 120), end, t)), 18)
    show(pointer(near.copy(), *end), 3, 500)
    for i in range(1, 6):
        show(pointer(near.copy(), *end, press=i / 5), 3)
    marks.append(len(frames) - 2)

    # 5. Closed.
    after = scene((done, LOW))
    slide(True, 4, lambda t: Image.blend(near, after, t), 6)
    slide(False, 4, lambda t: scene((done, mix(LOW, TOP, t))), 20)
    show(scene((done, TOP)), 4, 1800)
    marks.append(len(frames) - 1)

    # 6. What it costs. The numbers were measured with the installed program: CPU and memory.
    LOAD = (2, 12)

    def plain(frame, ms=STEP):
        frames.append(frame)
        times.append(ms)

    def card(t):
        """Drawn twice as large, then made smaller."""
        big = back.resize((W * 2, H * 2), Image.BICUBIC)
        d = ImageDraw.Draw(big)
        d.text((W, 190), words["calm"][0], font=font("seguisb.ttf", 112), fill=TEXT, anchor="mm")
        d.text((W, 316), words["calm"][1], font=font("segoeui.ttf", 46), fill=(190, 198, 210), anchor="mm")
        for i, (name, value, unit) in enumerate(words["cards"]):
            x, y, w, h = 250 + i * 980, 450, 920, 480
            d.rounded_rectangle((x, y, x + w, y + h), 40, fill=(26, 31, 42), outline=(62, 72, 90), width=3)
            d.text((x + 70, y + 90), name, font=font("seguisb.ttf", 48), fill=DIM, anchor="lm")
            d.text((x + 70, y + 246), value.format(round(LOAD[i] * t)), font=font("seguisb.ttf", 150), fill=TEXT, anchor="lm")
            d.text((x + 70, y + 384), unit, font=font("segoeui.ttf", 48), fill=(190, 198, 210), anchor="lm")
        d.text((W, 1070), words["note"], font=font("segoeui.ttf", 36), fill=(130, 140, 156), anchor="mm")
        return big.resize((W, H), Image.LANCZOS)

    stopped, zero, full = frames[-1], card(0), card(1)
    for i in range(1, 11):
        plain(Image.blend(stopped, zero, ease(i / 10)))
    for i in range(1, 16):
        plain(card(ease(i / 15)))
    plain(full, 3800)
    marks.append(len(frames) - 1)
    first = frames[0]
    for i in range(1, 10):
        plain(Image.blend(full, first, ease(i / 10)))

    frames[0].save(f"docs/images/demo-{lang}.webp", save_all=True, append_images=frames[1:], duration=times, loop=0,
                   quality=82, method=4, minimize_size=False)
    print(lang, len(frames), "pictures,", sum(times) / 1000, "s, button", round(bx), round(by))
    if stills:
        for i, mark in enumerate(marks):
            frames[mark].save(f"{stills}/{lang}-{i}.png")


make(*sys.argv[1:])

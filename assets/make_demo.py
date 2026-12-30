"""Draws docs/images/demo-ru.gif and demo-en.gif for the README. Needs Pillow.

The window of Vigil is real: for ru and en and for each step 0, 1, 2 run the test `preview_pages` with
VIGIL_PREVIEW_DIR=<folder>/<language><step>, VIGIL_PREVIEW_STORY=<step> and VIGIL_PREVIEW_ADMIN=1
(for en also VIGIL_PREVIEW_ENGLISH=1). Then: python assets/make_demo.py <folder>
The thief, its window and the notification are drawn here.
"""
import sys
from PIL import Image, ImageDraw, ImageFont

W, H, BAR = 900, 594, 60
FONTS = "C:/Windows/Fonts/"
font = lambda name, size: ImageFont.truetype(FONTS + name, size)
TITLE, BODY, SMALL, MONO = font("segoeuib.ttf", 20), font("segoeui.ttf", 16), font("segoeui.ttf", 14), font("consola.ttf", 17)
ACCENT, TEXT, DIM, AMBER = (76, 178, 255), (240, 240, 240), (165, 165, 165), (240, 180, 90)

WORDS = {
    "ru": dict(
        captions=["Vigil охраняет ваши пароли, сессии и кошельки",
                  "Вредная программа ищет кошелёк и открывает файл-ловушку",
                  "Vigil её замораживает и сообщает вам",
                  "В журнале вы решаете, что с ней делать",
                  "Программа закрыта"],
        lines=["Ищу пароли и кошельки...", r"Desktop\Old wallets", "Открываю wallet seed.txt"],
        frozen="Заморожена",
        toast=["Поймана подозрительная программа", "free_skins.exe (PID 4120)", "Ловушка: криптокошелёк", "Заморожен"]),
    "en": dict(
        captions=["Vigil guards your passwords, sessions and wallets",
                  "Malware looks for a wallet and opens a decoy file",
                  "Vigil freezes it and tells you",
                  "In the journal you decide what to do with it",
                  "The program is closed"],
        lines=["Looking for passwords and wallets...", r"Desktop\Old wallets", "Opening wallet seed.txt"],
        frozen="Frozen",
        toast=["A suspicious program was caught", "free_skins.exe (PID 4120)", "Decoy: crypto wallet", "Frozen"]),
}


def demo(folder, lang):
    words = WORDS[lang]

    def page(step, name):
        return Image.open(f"{folder}/{lang}{step}/{name}-1590.bmp").convert("RGB").resize((W, H), Image.LANCZOS)

    start, caught = page(0, "overview"), page(1, "overview")
    journal, closed = page(1, "journal"), page(2, "journal")
    logo = Image.open("docs/images/logo.png").convert("RGBA").resize((40, 40), Image.LANCZOS)
    frames, times = [], []

    def show(picture, caption, ms):
        frame = Image.new("RGB", (W, H + BAR), (18, 18, 18))
        frame.paste(picture, (0, 0))
        d = ImageDraw.Draw(frame)
        d.rectangle((0, H, W, H + 2), fill=ACCENT)
        text = words["captions"][caption]
        if caption < 4:
            d.ellipse((24, H + 17, 54, H + 47), fill=ACCENT)
            d.text((39, H + 32), str(caption + 1), font=TITLE, fill=(18, 18, 18), anchor="mm")
        else:
            d.ellipse((24, H + 17, 54, H + 47), fill=(90, 200, 120))
            d.line([(32, H + 32), (37, H + 38), (46, H + 26)], fill=(18, 18, 18), width=3)
        d.text((68, H + 32), text, font=TITLE, fill=TEXT, anchor="lm")
        frames.append(frame)
        times.append(ms)

    def fade(a, b, caption):
        for i in (1, 2, 3):
            show(Image.blend(a, b, i / 4), caption, 60)

    def thief(back, lines, typed=None, ice=False, toast=0.0):
        p = Image.blend(back, Image.new("RGB", (W, H)), 0.55)
        x, y, w, h = 150, 130, 600, 250
        d = ImageDraw.Draw(p)
        d.rounded_rectangle((x, y, x + w, y + h), 8, fill=(12, 12, 12), outline=(150, 60, 60), width=2)
        d.rounded_rectangle((x + 2, y + 2, x + w - 2, y + 36), 7, fill=(48, 26, 26))
        d.text((x + 16, y + 19), "free_skins.exe", font=BODY, fill=TEXT, anchor="lm")
        for i, line in enumerate(words["lines"][:lines]):
            if i == lines - 1 and typed is not None:
                line = line[:typed]
            d.text((x + 20, y + 62 + i * 34), "> " + line, font=MONO, fill=(255, 150, 140) if i == 2 else (200, 200, 200))
        if ice:
            box = (x, y, x + w, y + h)
            p.paste(Image.blend(p.crop(box), Image.new("RGB", (w, h), (70, 150, 215)), 0.42), box)
            d = ImageDraw.Draw(p)
            d.rounded_rectangle(box, 8, outline=(170, 220, 255), width=3)
            size = d.textlength(words["frozen"], font=TITLE) + 44
            d.rounded_rectangle((x + w / 2 - size / 2, y + 180, x + w / 2 + size / 2, y + 220), 20, fill=(225, 243, 255))
            d.text((x + w / 2, y + 200), words["frozen"], font=TITLE, fill=(20, 70, 115), anchor="mm")
        if toast:
            tx, ty = int(W - 376 * toast), H - 150
            d.rounded_rectangle((tx, ty, tx + 360, ty + 134), 8, fill=(44, 44, 44), outline=(85, 85, 85))
            p.paste(logo, (tx + 14, ty + 18), logo)
            for i, line in enumerate(words["toast"]):
                d.text((tx + 66, ty + 14 + i * 27), line, font=font("segoeuib.ttf", 15) if i == 0 else SMALL,
                       fill=(TEXT, DIM, DIM, AMBER)[i])
        return p

    def pointer(picture, x, y, pressed=False):
        p = picture.copy()
        d = ImageDraw.Draw(p)
        if pressed:
            d.ellipse((x - 16, y - 16, x + 16, y + 16), outline=ACCENT, width=3)
        shape = [(0, 0), (0, 21), (5, 16), (9, 25), (13, 23), (9, 15), (16, 15)]
        d.polygon([(x + a, y + b) for a, b in shape], fill=(255, 255, 255), outline=(0, 0, 0))
        return p

    # The only red text below the list is the button that closes the program.
    low = journal.crop((0, H - 95, W, H - 40)).load()
    red = [(x, y) for x in range(W) for y in range(55) if low[x, y][0] > 200 and low[x, y][1] < 150 and low[x, y][2] < 150]
    bx, by = sum(x for x, _ in red) // len(red), H - 95 + sum(y for _, y in red) // len(red)

    show(start, 0, 2200)
    fade(start, thief(start, 1, 0), 1)
    for line, text in enumerate(words["lines"], 1):
        for n in range(3, len(text) + 1, 3):
            show(thief(start, line, n), 1, 50)
        show(thief(start, line), 1, 450 if line < 3 else 700)
    show(thief(start, 3, ice=True), 2, 900)
    for t in (0.35, 0.7, 0.9):
        show(thief(caught, 3, ice=True, toast=t), 2, 50)
    last = thief(caught, 3, ice=True, toast=1.0)
    show(last, 2, 2600)
    fade(last, journal, 3)
    show(journal, 3, 1300)
    for i in range(1, 9):
        t = 1 - (1 - i / 8) ** 2
        show(pointer(journal, int(700 + (bx - 700) * t), int(300 + (by - 300) * t)), 3, 50)
    show(pointer(journal, bx, by), 3, 700)
    show(pointer(journal, bx, by, True), 3, 250)
    show(closed, 4, 3000)

    # One palette for all frames, so that what stands still does not flicker.
    picks = [frames[0], frames[len(frames) // 3], frames[times.index(2600)], frames[-3], frames[-1]]
    sheet = Image.new("RGB", (W, (H + BAR) * len(picks)))
    for i, f in enumerate(picks):
        sheet.paste(f, (0, i * (H + BAR)))
    # The few coloured words would lose their colour among so much grey, so they get places of their own.
    greys = sheet.quantize(200, dither=Image.Dither.NONE).getpalette()[:600]
    for colour in (AMBER, (110, 210, 130), (245, 125, 115), (255, 150, 140), (90, 200, 120), ACCENT):
        for back in ((44, 44, 44), (24, 46, 60)):
            for part in (0.4, 0.6, 0.8, 1.0):
                greys += [round(b + (c - b) * part) for b, c in zip(back, colour)]
    palette = Image.new("P", (1, 1))
    palette.putpalette(greys + greys[-3:] * (256 - len(greys) // 3))
    frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    frames[0].save(f"docs/images/demo-{lang}.gif", save_all=True, append_images=frames[1:], duration=times, loop=0, optimize=False)
    print(lang, len(frames), "frames", sum(times) / 1000, "s, button", bx, by)


for language in WORDS:
    demo(sys.argv[1], language)

#!/usr/bin/env python3
"""Arte B89 de los instaladores de RabbitDLP (docs/33). Genera, desde la marca de la consola
(wazuh/dashboard/assets), los PNG que usan Inno Setup (panel lateral y marca de cabecera en cada
escala de DPI), el fondo del instalador de macOS y la cabecera del diagnóstico.

    python infra/wazuh/endpoint/ferrispector/branding/make-installer-art.py

Necesita Pillow y fontTools con brotli (para leer Satoshi .woff2). El resultado se versiona: el
build de la release no lo regenera.
"""

from __future__ import annotations

import io
import pathlib
import tempfile

from fontTools.ttLib import TTFont
from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[4]
ASSETS = REPO / "wazuh" / "dashboard" / "assets"
HERO = ASSETS / "images" / "b89_login_hero.webp"
MARK = ASSETS / "images" / "b89-mark-gradient.png"
FONT_BOLD = ASSETS / "fonts" / "satoshi-bold.woff2"
FONT_MEDIUM = ASSETS / "fonts" / "satoshi-medium.woff2"

INK = (16, 16, 20)
SURFACE = (23, 23, 29)
TEXT = (247, 245, 251)
TEXT2 = (201, 198, 210)
FUCHSIA = (255, 88, 153)
CORAL = (255, 88, 65)
ORANGE = (255, 154, 61)

# Inno Setup (WizardStyle=modern): tamaños del panel lateral y de la marca por escala de DPI.
WIZARD_SIZES = {100: (164, 314), 125: (192, 386), 150: (246, 459), 175: (273, 556), 200: (328, 628)}
SMALL_SIZES = {100: (55, 55), 125: (64, 68), 150: (83, 80), 175: (92, 97), 200: (110, 106)}


def font(path: pathlib.Path, size: int) -> ImageFont.FreeTypeFont:
    data = io.BytesIO()
    ttf = TTFont(str(path))
    ttf.flavor = None
    ttf.save(data)
    return ImageFont.truetype(io.BytesIO(data.getvalue()), size)


def cover(image: Image.Image, size: tuple[int, int], focus: tuple[float, float]) -> Image.Image:
    """Escala para cubrir `size` y recorta alrededor de `focus` (fracción x, y de la imagen)."""
    width, height = size
    scale = max(width / image.width, height / image.height)
    resized = image.resize((round(image.width * scale), round(image.height * scale)), Image.LANCZOS)
    left = min(max(0, round(resized.width * focus[0] - width / 2)), resized.width - width)
    top = min(max(0, round(resized.height * focus[1] - height / 2)), resized.height - height)
    return resized.crop((left, top, left + width, top + height))


def vertical_fade(size: tuple[int, int], start: float, color: tuple[int, int, int]) -> Image.Image:
    width, height = size
    overlay = Image.new("RGBA", size, color + (0,))
    draw = ImageDraw.Draw(overlay)
    first = int(height * start)
    for y in range(first, height):
        alpha = min(255, int(255 * ((y - first) / max(1, height - first)) ** 0.7 * 1.05))
        draw.line([(0, y), (width, y)], fill=color + (alpha,))
    return overlay


def gradient_bar(size: tuple[int, int]) -> Image.Image:
    width, height = size
    bar = Image.new("RGBA", size)
    draw = ImageDraw.Draw(bar)
    stops = [FUCHSIA, CORAL, ORANGE]
    for x in range(width):
        t = x / max(1, width - 1)
        a, b, f = (stops[0], stops[1], t * 2) if t < 0.5 else (stops[1], stops[2], (t - 0.5) * 2)
        draw.line([(x, 0), (x, height)], fill=tuple(round(a[i] + (b[i] - a[i]) * f) for i in range(3)) + (255,))
    return bar


def wizard_panel(size: tuple[int, int], scale: float) -> Image.Image:
    width, height = size
    hero = Image.open(HERO).convert("RGBA")
    # La ilustración cubre todo el panel y se funde en la tinta B89 hacia abajo, sin corte visible.
    art = cover(hero, size, focus=(0.36, 0.38))
    canvas = Image.new("RGBA", size, INK + (255,))
    canvas.paste(art, (0, 0))
    canvas.alpha_composite(vertical_fade(size, 0.28, INK))
    # Marca, nombre del producto y firma B89.
    mark_size = round(30 * scale)
    mark = Image.open(MARK).convert("RGBA").resize((mark_size, mark_size), Image.LANCZOS)
    # El panel se recorta según el DPI y el tamaño del asistente: la marca va hacia el centro
    # inferior, nunca pegada al borde.
    x = round(14 * scale)
    y = round(height * 0.6)
    canvas.alpha_composite(mark, (x, y))
    draw = ImageDraw.Draw(canvas)
    draw.text((x, y + mark_size + round(8 * scale)), "RabbitDLP", font=font(FONT_BOLD, round(21 * scale)), fill=TEXT)
    draw.text((x, y + mark_size + round(34 * scale)), "Protección de datos · B89",
              font=font(FONT_MEDIUM, round(10.5 * scale)), fill=TEXT2)
    canvas.alpha_composite(gradient_bar((width, max(2, round(3 * scale)))), (0, height - max(2, round(3 * scale))))
    return canvas.convert("RGB")


def small_mark(size: tuple[int, int]) -> Image.Image:
    width, height = size
    side = min(width, height) - 4
    mark = Image.open(MARK).convert("RGBA").resize((side, side), Image.LANCZOS)
    canvas = Image.new("RGBA", size, (0, 0, 0, 0))
    canvas.alpha_composite(mark, ((width - side) // 2, (height - side) // 2))
    return canvas


def macos_background() -> Image.Image:
    """Fondo del Instalador de macOS (alineado abajo a la izquierda, 620×418 @2x)."""
    width, height = 1240, 836
    canvas = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    glow = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(glow)
    draw.ellipse((-260, height - 520, 420, height + 160), fill=FUCHSIA + (70,))
    draw.ellipse((-120, height - 360, 520, height + 220), fill=ORANGE + (50,))
    glow = glow.filter(ImageFilter.GaussianBlur(90))
    canvas.alpha_composite(glow)
    mark = Image.open(MARK).convert("RGBA").resize((220, 220), Image.LANCZOS)
    canvas.alpha_composite(mark, (40, height - 260))
    return canvas


def diagnostic_header() -> Image.Image:
    """Cabecera del diagnóstico de Windows (ventana de 760 px de ancho)."""
    width, height = 760, 96
    canvas = Image.new("RGBA", (width, height), SURFACE + (255,))
    hero = Image.open(HERO).convert("RGBA")
    art = cover(hero, (300, height), focus=(0.4, 0.42))
    fade = Image.new("L", (300, height), 0)
    fd = ImageDraw.Draw(fade)
    for x in range(300):
        fd.line([(x, 0), (x, height)], fill=int(255 * (x / 299) ** 1.4))
    canvas.paste(art, (width - 300, 0), fade)
    mark = Image.open(MARK).convert("RGBA").resize((52, 52), Image.LANCZOS)
    canvas.alpha_composite(mark, (22, 22))
    draw = ImageDraw.Draw(canvas)
    draw.text((88, 22), "RabbitDLP · Diagnóstico", font=font(FONT_BOLD, 22), fill=TEXT)
    draw.text((88, 54), "Estado de la protección de datos de B89 en este equipo",
              font=font(FONT_MEDIUM, 13), fill=TEXT2)
    canvas.alpha_composite(gradient_bar((width, 3)), (0, height - 3))
    return canvas.convert("RGB")


def main() -> None:
    for percent, size in WIZARD_SIZES.items():
        wizard_panel(size, size[0] / 164).save(HERE / f"rabbitdlp-wizard-{percent}.png", optimize=True)
        small_mark(SMALL_SIZES[percent]).save(HERE / f"rabbitdlp-wizard-small-{percent}.png", optimize=True)
    macos_background().save(HERE / "rabbitdlp-macos-background.png", optimize=True)
    diagnostic_header().save(HERE / "rabbitdlp-diagnostic-header.png", optimize=True)
    print("Arte B89 generado en", HERE)


if __name__ == "__main__":
    main()

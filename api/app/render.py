"""DB2の文字データを、透かし入りのPNG画像に変換する。

端末には文字データを渡さず画像だけを返す。画像には閲覧者名と日時を透かしで入れ、
スクリーンショットやOCRで持ち出された場合でも漏えい元をたどれるようにする。
"""
import io
from datetime import datetime, timezone

from PIL import Image, ImageDraw, ImageFont

FONT_PATH = "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf"
WIDTH = 900
MARGIN = 40


def _font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(FONT_PATH, size)


def _wrap(text: str, font: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    """日本語にも対応するため1文字ずつ幅を測って折り返す。"""
    lines: list[str] = []
    for paragraph in text.splitlines() or [""]:
        line = ""
        for ch in paragraph:
            if font.getlength(line + ch) > max_width:
                lines.append(line)
                line = ch
            else:
                line += ch
        lines.append(line)
    return lines


def _watermark(img: Image.Image, label: str) -> Image.Image:
    """斜めの透かし文字を画像全体に敷き詰める。"""
    font = _font(22)
    tile_w = int(font.getlength(label)) + 80
    tile = Image.new("RGBA", (tile_w, 60), (0, 0, 0, 0))
    ImageDraw.Draw(tile).text((40, 15), label, font=font, fill=(200, 30, 30, 70))
    tile = tile.rotate(25, expand=True)

    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    for y in range(-tile.height, img.height + tile.height, tile.height // 2 + 20):
        offset = (y // 50) % 2 * (tile.width // 2)
        for x in range(-tile.width + offset, img.width + tile.width, tile.width):
            overlay.paste(tile, (x, y), tile)  # はみ出した部分は自動で切り捨てられる
    return Image.alpha_composite(img, overlay)


def render_png(title: str, body_lines: list[str], viewer: str) -> bytes:
    title_font, body_font, foot_font = _font(30), _font(22), _font(16)
    max_w = WIDTH - MARGIN * 2
    lines: list[str] = []
    for b in body_lines:
        lines.extend(_wrap(b, body_font, max_w))
    height = MARGIN * 2 + 50 + len(lines) * 34 + 40

    img = Image.new("RGBA", (WIDTH, max(height, 300)), (255, 255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((MARGIN, MARGIN), title, font=title_font, fill=(20, 20, 20, 255))
    y = MARGIN + 50
    for line in lines:
        draw.text((MARGIN, y), line, font=body_font, fill=(40, 40, 40, 255))
        y += 34

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    label = f"CONFIDENTIAL  viewer: {viewer}  {now}"
    draw.text((MARGIN, img.height - 30), label, font=foot_font, fill=(150, 30, 30, 255))
    img = _watermark(img, label)

    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="PNG")
    return buf.getvalue()

"""Generates realistic Science Fair booth demo images and verifies Vision DLP on each."""
import asyncio
import os
import sys
from PIL import Image, ImageDraw, ImageFont

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from engine_vision import process_image_in_memory

OUT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_font(size: int):
    for name in ("arialbd.ttf", "arial.ttf", "consolab.ttf", "consola.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    return ImageFont.load_default()


def build_dark_card(path: str):
    img = Image.new("RGB", (680, 420), (240, 244, 248))
    draw = ImageDraw.Draw(img)
    # Dark metallic card body
    draw.rounded_rectangle([60, 50, 620, 370], radius=24, fill=(24, 28, 36), outline=(90, 100, 115), width=3)
    # EMV chip
    draw.rounded_rectangle([105, 130, 175, 185], radius=8, fill=(212, 175, 55))
    f_lg = _load_font(28)
    f_md = _load_font(22)
    f_sm = _load_font(16)
    draw.text((105, 78), "COMMUNITY BANK", fill=(226, 232, 240), font=f_md)
    draw.text((485, 78), "VISA", fill=(248, 250, 252), font=f_lg)
    draw.text((105, 215), "4532  8910  2234  5567", fill=(241, 245, 249), font=f_lg)
    draw.text((105, 270), "VALID THRU  08/29", fill=(203, 213, 225), font=f_sm)
    draw.text((350, 270), "CVV  842", fill=(203, 213, 225), font=f_sm)
    draw.text((105, 312), "M. ADNAN ISLAM", fill=(226, 232, 240), font=f_md)
    img.save(path, format="PNG")


def build_env_screenshot(path: str):
    img = Image.new("RGB", (820, 340), (15, 23, 42))
    draw = ImageDraw.Draw(img)
    f_md = _load_font(20)
    f_sm = _load_font(17)
    draw.rectangle([0, 0, 820, 42], fill=(30, 41, 59))
    draw.text((18, 10), ".env — CipherGateway Production Config", fill=(148, 163, 184), font=f_sm)
    lines = [
        "OPENAI_API_KEY=sk-proj-9876543210abcdef9876543210abcdef",
        "DATABASE_URL=postgres://admin:VaultPass99@10.0.4.22:5432/prod",
        "INTERNAL_GATEWAY_IP=192.168.10.45",
        "ADMIN_EMAIL=security@ciphergateway.bd",
        "NID_VERIFIER_SAMPLE=1994123456789",
    ]
    y = 70
    for ln in lines:
        draw.text((24, y), ln, fill=(52, 211, 153), font=f_md)
        y += 48
    img.save(path, format="PNG")


def build_clean_slide(path: str):
    img = Image.new("RGB", (760, 360), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    f_lg = _load_font(28)
    f_md = _load_font(20)
    draw.text((40, 40), "CipherGateway: Zero-Trust AI Firewall", fill=(15, 23, 42), font=f_lg)
    draw.text((40, 110), "1. Sub-millisecond PII & Secret Tokenization", fill=(51, 65, 85), font=f_md)
    draw.text((40, 160), "2. On-Device Optical OCR Black-Box Redaction", fill=(51, 65, 85), font=f_md)
    draw.text((40, 210), "3. RAM-Only Ephemeral Vault (Zero Disk Footprint)", fill=(51, 65, 85), font=f_md)
    img.save(path, format="PNG")


async def main():
    card_path = os.path.join(OUT_DIR, "sample_dark_card.png")
    env_path = os.path.join(OUT_DIR, "sample_env_screenshot.png")
    slide_path = os.path.join(OUT_DIR, "sample_clean_slide.png")

    build_dark_card(card_path)
    build_env_screenshot(env_path)
    build_clean_slide(slide_path)

    for label, p in [
        ("Dark Card", card_path),
        (".env Screenshot", env_path),
        ("Clean Slide (0 FP check)", slide_path),
    ]:
        with open(p, "rb") as f:
            raw = f.read()
        is_blocked, status_msg, _, details = await process_image_in_memory(raw, os.path.basename(p))
        cats = [d.get("category") for d in details]
        print(f"[{label}] blocked={is_blocked} status={status_msg} count={len(details)} cats={cats}")


if __name__ == "__main__":
    asyncio.run(main())

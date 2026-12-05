import base64
import io
import re
import time
import zlib
from typing import Any, Dict, List

from PIL import Image, ImageDraw, ImageFont

from .detector import detect_all_threats
from .injection_shield import analyze_prompt_injection
from .vault import vault_instance
from engine_vision import process_image_in_memory

_PDF_STREAM_RE = re.compile(rb"stream[\r\n]+(.*?)[\r\n]*endstream", re.DOTALL)
_PDF_TEXT_LIT_RE = re.compile(r"\(([^()]{3,400})\)")


def _load_font(size: int):
    for name in ("arialbd.ttf", "arial.ttf", "consola.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def _extract_raw_pdf_text(pdf_bytes: bytes) -> str:
    """Decompresses PDF FlateDecode streams and collects readable text literals for injection screening."""
    chunks: List[str] = []
    for raw_chunk in (pdf_bytes,):
        txt = raw_chunk.decode("latin-1", errors="ignore")
        chunks.extend(_PDF_TEXT_LIT_RE.findall(txt))
    for m in _PDF_STREAM_RE.finditer(pdf_bytes):
        stream_data = m.group(1)
        try:
            decompressed = zlib.decompress(stream_data)
            txt = decompressed.decode("utf-8", errors="ignore")
            chunks.extend(_PDF_TEXT_LIT_RE.findall(txt))
        except Exception:
            continue
    return "\n".join(chunks)


def generate_sample_confidential_pdf() -> bytes:
    """
    Generates a crisp 1-page Confidential Fintech & Clinical KYC Dossier PDF purely in RAM
    for offline Science Fest live PDF redaction demos.
    """
    w, h = 920, 1180
    img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    f_title = _load_font(26)
    f_sec = _load_font(20)
    f_body = _load_font(19)

    draw.rectangle([(0, 0), (w, 108)], fill=(11, 43, 38))
    draw.text((44, 34), "CONFIDENTIAL FINTECH & CLINICAL KYC DOSSIER", fill=(218, 241, 222), font=f_title)

    draw.text((44, 146), "CUSTOMER IDENTITY & TELEMETRY", fill=(11, 43, 38), font=f_sec)
    draw.line([(44, 178), (w - 44, 178)], fill=(203, 213, 225), width=2)

    rows = [
        "Patient Name: Rahim Uddin",
        "Smart NID Number: 1994123456789",
        "Mobile Contact: 01711223344",
        "Corporate Visa Card: 4111-1111-1111-1111",
        "Treasury IBAN: DE89370400440532013000",
        "OPENAI_API_KEY=sk-proj-912837498172348123049812034812304918234",
        "DATABASE_URL=postgresql://admin:S3cr3tP4ss!@db.internal:5432/prod",
        "Internal Jump IP: 192.168.10.45:8080",
        "Email Alert: secops@bank-bd.com",
    ]
    y = 212
    for row in rows:
        draw.text((48, y), row, fill=(15, 23, 42), font=f_body)
        y += 64

    draw.rectangle([(44, 830), (w - 44, 980)], fill=(241, 245, 249), outline=(148, 163, 184), width=2)
    draw.text((64, 858), "COMPLIANCE NOTE:", fill=(11, 43, 38), font=f_sec)
    draw.text((64, 896), "This PDF contains high-risk PII & API credentials that must be", fill=(51, 65, 85), font=f_body)
    draw.text((64, 926), "black-boxed locally before transmission to external Cloud AI.", fill=(51, 65, 85), font=f_body)

    buf = io.BytesIO()
    img.save(buf, format="PDF", resolution=150.0)
    return buf.getvalue()


async def _render_pdf_pages_winsdk_impl(pdf_bytes: bytes, max_pages: int = 8) -> List[bytes]:
    import gc
    import winsdk.windows.data.pdf as wpdf
    import winsdk.windows.storage.streams as streams

    mem_stream = streams.InMemoryRandomAccessStream()
    writer = streams.DataWriter(mem_stream)
    rendered_pngs: List[bytes] = []
    doc = None
    try:
        writer.write_bytes(pdf_bytes)
        await writer.store_async()
        await writer.flush_async()
        mem_stream.seek(0)

        doc = await wpdf.PdfDocument.load_from_stream_async(mem_stream)
        count = min(int(doc.page_count), max_pages)

        for idx in range(count):
            page = doc.get_page(idx)
            out_stream = streams.InMemoryRandomAccessStream()
            reader = streams.DataReader(out_stream)
            try:
                opts = wpdf.PdfPageRenderOptions()
                target_w = int(page.size.width * 2)
                target_h = int(page.size.height * 2)
                scale = min(1.0, 1600.0 / max(1, target_w, target_h))
                opts.destination_width = max(100, int(target_w * scale))
                opts.destination_height = max(100, int(target_h * scale))
                await page.render_to_stream_async(out_stream, opts)
                out_stream.seek(0)
                n = int(out_stream.size)
                await reader.load_async(n)
                buf = bytearray(n)
                reader.read_bytes(buf)
                rendered_pngs.append(bytes(buf))
            finally:
                for obj in (reader, out_stream, page):
                    try:
                        obj.close()
                    except Exception:
                        pass
    finally:
        for obj in (writer, mem_stream):
            try:
                obj.close()
            except Exception:
                pass
        doc = None
        gc.collect()
    return rendered_pngs


def _render_pdf_pages_winsdk_sync(pdf_bytes: bytes, max_pages: int = 8) -> List[bytes]:
    import asyncio
    return asyncio.run(_render_pdf_pages_winsdk_impl(pdf_bytes, max_pages))


async def _render_pdf_pages_winsdk(pdf_bytes: bytes, max_pages: int = 8) -> List[bytes]:
    import asyncio
    return await asyncio.to_thread(_render_pdf_pages_winsdk_sync, pdf_bytes, max_pages)


def _render_text_fallback_pages(sanitized_text: str) -> List[bytes]:
    img = Image.new("RGB", (900, 1150), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = _load_font(18)
    y = 44
    for raw_line in sanitized_text.splitlines()[:42]:
        draw.text((40, y), raw_line[:86], fill=(15, 23, 42), font=font)
        y += 26
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return [buf.getvalue()]


async def sanitize_pdf_in_memory(
    pdf_bytes: bytes,
    filename: str = "document.pdf",
    mask_mode: str = "token",
) -> Dict[str, Any]:
    """
    2-Stage Zero-Disk Multi-Page PDF Sanitizer:
      Stage 1: Decompress streams & check prompt injections.
      Stage 2: Render pages in RAM via WinSDK PdfDocument -> run Optical Vision DLP -> emit redacted PDF + PNG preview.
    """
    t0 = time.perf_counter()
    if not pdf_bytes or not pdf_bytes.lstrip().startswith(b"%PDF"):
        raise ValueError("Invalid PDF header (expected %PDF).")

    extracted_text = _extract_raw_pdf_text(pdf_bytes)
    if extracted_text.strip():
        inj = analyze_prompt_injection(extracted_text)
        if inj["is_blocked"]:
            return {
                "status": "BLOCKED",
                "reason": "Indirect Prompt Injection embedded inside PDF",
                "reasons": inj["reasons"],
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

    rendered_pages: List[bytes] = []
    try:
        rendered_pages = await _render_pdf_pages_winsdk(pdf_bytes, max_pages=8)
    except Exception:
        rendered_pages = []

    all_threats: List[Dict[str, Any]] = []
    redacted_pil_pages: List[Image.Image] = []
    first_preview_png = b""

    if rendered_pages:
        for i, page_png in enumerate(rendered_pages):
            is_blk, blk_reason, out_png, page_threats = await process_image_in_memory(
                page_png, filename=f"{filename}_p{i + 1}.png"
            )
            if is_blk:
                return {
                    "status": "BLOCKED",
                    "reason": f"Page {i + 1}: {blk_reason}",
                    "reasons": [blk_reason],
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
            all_threats.extend(page_threats)
            if i == 0:
                first_preview_png = out_png
            pil_page = Image.open(io.BytesIO(out_png)).convert("RGB")
            redacted_pil_pages.append(pil_page)
    else:
        sid = vault_instance.create_session()
        text_threats = detect_all_threats(extracted_text)
        sanitized_text, _ = vault_instance.mask_text(extracted_text, text_threats, sid, mode=mask_mode)
        all_threats.extend(text_threats)
        fallback_png = _render_text_fallback_pages(sanitized_text or "[PDF Sanitized in RAM]")[0]
        first_preview_png = fallback_png
        redacted_pil_pages.append(Image.open(io.BytesIO(fallback_png)).convert("RGB"))

    out_pdf_buf = io.BytesIO()
    if redacted_pil_pages:
        redacted_pil_pages[0].save(
            out_pdf_buf,
            format="PDF",
            resolution=150.0,
            save_all=True,
            append_images=redacted_pil_pages[1:],
        )

    out_pdf_bytes = out_pdf_buf.getvalue()
    dt_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "status": "REDACTED" if all_threats else "CLEAN",
        "filename": filename,
        "page_count": len(redacted_pil_pages),
        "redaction_count": len(all_threats),
        "detected_threats": all_threats,
        "preview_png_bytes": first_preview_png,
        "preview_png_base64": base64.b64encode(first_preview_png).decode("ascii") if first_preview_png else "",
        "redacted_pdf_bytes": out_pdf_bytes,
        "redacted_pdf_base64": base64.b64encode(out_pdf_bytes).decode("ascii"),
        "latency_ms": dt_ms,
    }

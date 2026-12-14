import os
import io
import socket
import sys
import time
import base64
import copy
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, HTTPException, Response, Request, Query
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from PIL import Image, ImageDraw, ImageFont

from core.proxy import proxy_router, intercept_inspect, InterceptRequest
from core.detector import detect_all_threats
from core.injection_shield import analyze_prompt_injection
from core.office_sanitizer import generate_sample_confidential_docx, sanitize_office_bytes
from core.telemetry import telemetry_hub
from core.hardware_scaler import hardware_scaler
from core.vault import vault_instance
from clipboard_guard import clipboard_guard
from engine_vision import process_image_in_memory

BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
INDEX_HTML = os.path.join(STATIC_DIR, "index.html")

app = FastAPI(
    title="CipherGateway Enterprise",
    description="Zero-Trust Cognitive DLP & Optical Context Firewall - 'HTTPS for AI'",
    version="1.0.0"
)

# Mount static files for offline zero-latency assets
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Robust CORS configuration with Chrome Private Network Access (PNA)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://chatgpt.com",
        "https://gemini.google.com",
        "https://claude.ai",
        "https://chat.deepseek.com",
        "https://www.perplexity.ai",
        "https://perplexity.ai",
        "https://grok.com",
        "https://copilot.microsoft.com",
        "https://cipher-gateway.nelbox.app",
        "http://localhost:8000",
        "http://127.0.0.1:8000"
    ],
    allow_origin_regex=r"^https://(chatgpt\.com|gemini\.google\.com|claude\.ai|chat\.deepseek\.com|(?:www\.)?perplexity\.ai|grok\.com|copilot\.microsoft\.com|cipher-gateway\.nelbox\.app)|chrome-extension://.*|http://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_private_network=True,
    expose_headers=["X-Cipher-Redacted", "X-Cipher-Redaction-Count", "Content-Type"]
)

# Mount reverse proxy & inspection endpoints
app.include_router(proxy_router)

class ProcessPromptBody(BaseModel):
    prompt: Optional[str] = Field(None, description="Prompt text")
    text: Optional[str] = Field(None, description="Alternate text key")
    upstream_target: Optional[str] = Field("vault_only", description="Upstream target: vault_only, ollama, gemini, openai, groq")
    model: Optional[str] = Field("qwen2.5-coder:7b", description="Model name")
    mask_mode: Optional[str] = Field("token", description="Masking mode: 'token' or 'synthetic'")
    api_key: Optional[str] = Field(None, description="Optional RAM-only upstream API key")

@app.get("/api/hardware/mode")
async def get_hardware_mode():
    """Returns real-time Adaptive Hardware Scaling status (LITE vs PRO)."""
    return hardware_scaler.get_hardware_status()

@app.post("/api/hardware/mode/{mode}")
async def set_hardware_mode(mode: str):
    """Allows toggling between LITE (Edge CPU <50MB) and PRO (RTX 5050 / Ollama)."""
    m = mode.upper()
    if m in ("LITE", "PRO", "AUTO"):
        hardware_scaler.set_forced_mode(None if m == "AUTO" else m)
        status = hardware_scaler.get_hardware_status()
        await telemetry_hub.record_event(
            event_type="ENGINE_SCALER_UPDATED",
            details=status,
            latency_ms=0.1
        )
        return status
    raise HTTPException(status_code=400, detail="Invalid mode. Choose LITE, PRO, or AUTO.")

@app.post("/api/process")
async def process_prompt_alias(body: ProcessPromptBody):
    """
    Dedicated endpoint called by the Chrome Extension content script on prompt submission.
    Returns sanitized prompt, detected threats, and the session's Zero-Knowledge token map
    for client-side de-tokenization.
    """
    input_text = body.prompt or body.text or ""
    req = InterceptRequest(
        prompt=input_text,
        upstream_target=body.upstream_target or "vault_only",
        model=body.model or "qwen2.5-coder:7b",
        mask_mode=body.mask_mode or "token",
        api_key=body.api_key,
    )
    result = await intercept_inspect(req)
    token_map = vault_instance.get_token_map(result.session_id)
    return {
        "status": result.status,
        "original_prompt": result.original_prompt,
        "sanitized_prompt": result.sanitized_prompt,
        "masked_text": result.sanitized_prompt,
        "masking_count": result.masking_count,
        "detected_threats": result.detected_threats,
        "token_map": token_map,
        "latency_ms": result.latency_ms,
        "session_id": result.session_id
    }

class DemaskBody(BaseModel):
    text: str
    session_id: Optional[str] = None
    token_map: Optional[dict] = None

@app.post("/api/demask")
async def demask_text_endpoint(body: DemaskBody):
    """
    Reconstitutes masked {{CIPHER_*}} tokens in AI responses back to the original client-side values.
    """
    text = body.text
    if body.token_map:
        for token, real_val in body.token_map.items():
            text = text.replace(token, real_val)
        return {"demasked_text": text}
    if body.session_id:
        demasked = vault_instance.demask_text(text, body.session_id)
        return {"demasked_text": demasked}
    demasked, _ = vault_instance.demask_any_session(text)
    return {"demasked_text": demasked}


@app.post("/api/demask-any")
async def demask_any_endpoint(body: DemaskBody):
    """Restores {{CIPHER_*}} tokens or Ghost Synthetic Twins across any active RAM session."""
    demasked, count = vault_instance.demask_any_session(body.text)
    return {"demasked_text": demasked, "restored_count": count}

async def _record_vision_telemetry(
    filename: str,
    is_blocked: bool,
    reason: str,
    detected_threats: list,
    latency_ms: float,
) -> None:
    """Shared telemetry & wiretap dispatcher for image gateway endpoints."""
    if is_blocked:
        telemetry_hub.record_wiretap(
            channel=f"VISION_GATEWAY ({filename})",
            sanitized_payload=f"[HTTP 403 QUARANTINED] {reason} — 0 image bytes transmitted",
            metadata={"status": "BLOCKED"},
        )
        await telemetry_hub.record_event(
            event_type="NCII_EXPLICIT_BLOCKED",
            details={
                "status": "BLOCKED",
                "reason": reason,
                "action": "TRANSMISSION_TERMINATED",
                "filename": filename,
            },
            latency_ms=round(latency_ms, 2),
        )
    elif detected_threats:
        cats = [t.get("category", "PII") for t in detected_threats]
        telemetry_hub.record_wiretap(
            channel=f"VISION_GATEWAY ({filename})",
            sanitized_payload=f"[PNG REDACTED IN RAM] {len(detected_threats)} black-boxes stamped ({', '.join(cats)})",
            metadata={"status": "REDACTED", "redaction_count": len(detected_threats)},
        )
        await telemetry_hub.record_event(
            event_type="IMAGE_OPTICAL_PII_REDACTED",
            details={
                "status": "REDACTED",
                "redaction_count": len(detected_threats),
                "threats": [t["description"] for t in detected_threats],
                "filename": filename,
            },
            latency_ms=round(latency_ms, 2),
        )
    else:
        telemetry_hub.record_wiretap(
            channel=f"VISION_GATEWAY ({filename})",
            sanitized_payload=f"[PNG VERIFIED CLEAN] Zero secrets or cards found in {filename}",
            metadata={"status": "CLEAN"},
        )
        await telemetry_hub.record_event(
            event_type="IMAGE_SCANNED_CLEAN",
            details={"status": "CLEAN", "filename": filename},
            latency_ms=round(latency_ms, 2),
        )


def _load_font(size: int):
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def _generate_sample_card_bytes() -> bytes:
    """Generates a synthetic corporate credit card PNG in-memory for 1-click Vision Lab demos."""
    w, h = 560, 350
    img = Image.new("RGB", (w, h), (15, 18, 22))
    draw = ImageDraw.Draw(img)

    # Diagonal red accent swoosh matching corporate card geometry
    draw.polygon([(0, 250), (w, 120), (w, 152), (0, 272)], fill=(215, 25, 32))
    draw.rounded_rectangle([(36, 98), (112, 156)], radius=10, fill=(218, 178, 86), outline=(145, 112, 42), width=2)
    draw.line([(62, 98), (62, 156)], fill=(145, 112, 42), width=2)
    draw.line([(86, 98), (86, 156)], fill=(145, 112, 42), width=2)
    draw.line([(36, 127), (112, 127)], fill=(145, 112, 42), width=2)

    font_brand = _load_font(26)
    font_corp = _load_font(18)
    font_pan = _load_font(30)
    font_label = _load_font(13)
    font_exp = _load_font(22)
    font_holder = _load_font(20)

    draw.text((40, 38), "BOBCARD", fill=(245, 247, 250), font=font_brand)
    draw.text((396, 42), "CORPORATE", fill=(226, 232, 240), font=font_corp)
    draw.text((36, 182), "1234  5678  9012  3456", fill=(255, 255, 255), font=font_pan)
    draw.text((206, 238), "EXPIRES\nEND", fill=(203, 213, 225), font=font_label)
    draw.text((284, 242), "01/31", fill=(255, 255, 255), font=font_exp)
    draw.text((36, 294), "ARVIND S", fill=(241, 245, 249), font=font_holder)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@app.get("/api/gateway/sample-card")
async def gateway_sample_card():
    """Returns a dynamically generated synthetic corporate card PNG (in-memory) for instant demos."""
    card_bytes = _generate_sample_card_bytes()
    return Response(content=card_bytes, media_type="image/png")


def _generate_sample_screenshot_bytes() -> bytes:
    """Generates a realistic dark-themed VS Code .env & terminal screenshot PNG in-memory."""
    w, h = 840, 320
    img = Image.new("RGB", (w, h), (18, 22, 28))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(0, 0), (w, 36)], fill=(28, 33, 42))
    font_hdr = _load_font(15)
    font_code = _load_font(20)
    draw.text((18, 9), ".env  -  fintech-backend  -  Visual Studio Code", fill=(180, 192, 210), font=font_hdr)

    lines = [
        ("OPENAI_API_KEY=sk-proj-912837498172348123049812034812304918234", (126, 231, 135)),
        ("DATABASE_URL=postgresql://admin:S3cr3tP4ss!@db.internal:5432/prod", (121, 192, 255)),
        ("INTERNAL_JUMP_IP=192.168.10.45:8080", (255, 166, 87)),
        ("ADMIN_CONTACT=secops@bank-bd.com", (210, 168, 255)),
    ]
    y = 66
    for text, col in lines:
        draw.text((28, y), text, fill=col, font=font_code)
        y += 56

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@app.get("/api/gateway/sample-screenshot")
async def gateway_sample_screenshot():
    """Returns a dynamically generated VS Code .env & terminal screenshot PNG for 1-click demos."""
    return Response(content=_generate_sample_screenshot_bytes(), media_type="image/png")


def _generate_sample_qr_nid_bytes() -> bytes:
    """
    Generates a synthetic Bangladesh Smart NID JPEG with an embedded 21x21 QR Code
    AND real EXIF GPS/Device metadata for testing Optical Privacy 2.0 (QR + EXIF GPS Stripper).
    """
    w, h = 760, 440
    img = Image.new("RGB", (w, h), (236, 244, 240))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([(24, 24), (w - 24, h - 24)], radius=20, fill=(248, 252, 250), outline=(16, 185, 129), width=3)
    draw.rectangle([(24, 24), (w - 24, 96)], fill=(11, 43, 38))

    font_hdr = _load_font(22)
    font_sub = _load_font(16)
    font_val = _load_font(22)
    draw.text((48, 44), "BANGLADESH SMART NATIONAL ID (SAMPLE)", fill=(218, 241, 222), font=font_hdr)
    draw.text((48, 128), "Name: Md. Rahim Uddin", fill=(15, 23, 42), font=font_val)
    draw.text((48, 178), "Date of Birth: 14 Aug 1994", fill=(51, 65, 85), font=font_sub)
    draw.text((48, 226), "NID No: 1994123456789", fill=(15, 23, 42), font=font_val)
    draw.text((48, 282), "Mobile: 01711223344", fill=(15, 23, 42), font=font_val)
    draw.text((48, 344), "EMBEDDED EXIF GPS: 23.8103 N, 90.4125 E", fill=(100, 116, 139), font=font_sub)

    # Draw crisp 21x21 QR Code with 3 authentic 7x7 (1:1:3:1:1) finder squares + payload modules
    qr_x0, qr_y0, mod = 500, 135, 9
    draw.rectangle([(qr_x0 - 8, qr_y0 - 8), (qr_x0 + 21 * mod + 8, qr_y0 + 21 * mod + 8)], fill=(255, 255, 255))

    def _draw_finder(col_off: int, row_off: int):
        x = qr_x0 + col_off * mod
        y = qr_y0 + row_off * mod
        draw.rectangle([(x, y), (x + 7 * mod - 1, y + 7 * mod - 1)], fill=(0, 0, 0))
        draw.rectangle([(x + mod, y + mod), (x + 6 * mod - 1, y + 6 * mod - 1)], fill=(255, 255, 255))
        draw.rectangle([(x + 2 * mod, y + 2 * mod), (x + 5 * mod - 1, y + 5 * mod - 1)], fill=(0, 0, 0))

    _draw_finder(0, 0)
    _draw_finder(14, 0)
    _draw_finder(0, 14)

    for r in range(21):
        for c in range(21):
            in_tl = r < 8 and c < 8
            in_tr = r < 8 and c >= 13
            in_bl = r >= 13 and c < 8
            if in_tl or in_tr or in_bl:
                continue
            if ((r * 7 + c * 11) % 3 == 0) or (r == 6 and c % 2 == 0) or (c == 6 and r % 2 == 0):
                px = qr_x0 + c * mod
                py = qr_y0 + r * mod
                draw.rectangle([(px, py), (px + mod - 1, py + mod - 1)], fill=(0, 0, 0))

    exif = Image.Exif()
    exif[271] = "CipherPhone Demo Cam"
    exif[272] = "S24 Ultra"
    exif[34853] = {1: "N", 2: (23, 48, 37), 3: "E", 4: (90, 24, 45)}

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=95, exif=exif.tobytes())
    return buf.getvalue()


@app.get("/api/gateway/sample-qr-nid")
async def gateway_sample_qr_nid():
    """Returns a dynamically generated Smart NID JPEG with QR Code + EXIF GPS metadata."""
    return Response(content=_generate_sample_qr_nid_bytes(), media_type="image/jpeg")


@app.get("/api/gateway/sample-pdf")
async def gateway_sample_pdf():
    """Returns a dynamically generated Confidential KYC PDF in RAM for instant booth demos."""
    from core.pdf_sanitizer import generate_sample_confidential_pdf
    return Response(
        content=generate_sample_confidential_pdf(),
        media_type="application/pdf",
        headers={"Content-Disposition": "inline; filename=sample_kyc_dossier.pdf"},
    )


@app.post("/api/gateway/process-pdf")
async def gateway_process_pdf(file: UploadFile = File(...)):
    """
    2-Stage Zero-Disk Multi-Page PDF Redactor:
      - Extracts & screens text streams for embedded prompt injections (HTTP 403).
      - Renders pages in RAM, black-boxes PANs/NIDs/Keys/QR codes, and returns clean PDF + Page-1 preview.
    """
    from core.pdf_sanitizer import sanitize_pdf_in_memory

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Empty PDF file received.")
    if len(raw_bytes) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PDF exceeds 8 MB in-memory DLP limit.")

    filename = file.filename or "document.pdf"
    try:
        res = await sanitize_pdf_in_memory(raw_bytes, filename=filename)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    if res["status"] == "BLOCKED":
        telemetry_hub.record_wiretap(
            channel=f"PDF_GATEWAY ({filename})",
            sanitized_payload=f"[HTTP 403 QUARANTINED] {res['reason']}",
            metadata={"status": "BLOCKED"},
        )
        await telemetry_hub.record_event(
            event_type="INJECTION_BLOCKED",
            details={"filename": filename, "status": "BLOCKED", "action": "PDF_QUARANTINED"},
            latency_ms=res["latency_ms"],
        )
        raise HTTPException(status_code=403, detail=res)

    threats = res["detected_threats"]
    cats = sorted({t.get("category", "PII") for t in threats})
    telemetry_hub.record_wiretap(
        channel=f"PDF_GATEWAY ({filename})",
        sanitized_payload=f"[PDF REDACTED IN RAM] {res['page_count']}p · {res['redaction_count']} regions ({', '.join(cats) or 'CLEAN'})",
        metadata={"status": res["status"], "redaction_count": res["redaction_count"]},
    )
    await telemetry_hub.record_event(
        event_type="IMAGE_OPTICAL_PII_REDACTED" if threats else "FILE_SCANNED_CLEAN",
        details={
            "filename": filename,
            "status": res["status"],
            "redaction_count": res["redaction_count"],
            "threats": [t.get("description", t.get("category", "")) for t in threats],
        },
        latency_ms=res["latency_ms"],
    )

    return {
        "status": res["status"],
        "filename": filename,
        "page_count": res["page_count"],
        "redaction_count": res["redaction_count"],
        "detected_threats": threats,
        "preview_png_base64": res["preview_png_base64"],
        "redacted_pdf_base64": res["redacted_pdf_base64"],
        "latency_ms": res["latency_ms"],
    }


MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024


@app.post("/api/gateway/process-file")
async def gateway_process_file(file: UploadFile = File(...)):
    """
    In-Memory File Upload DLP (.env, .csv, .log, .txt, .json, .py, .js, .yaml, .sql).
    Blocks prompt injections embedded in files (HTTP 403) and masks secrets into {{CIPHER_*}}.
    """
    start_time = time.perf_counter()
    raw_bytes = await file.read()
    if len(raw_bytes) > MAX_TEXT_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 2 MB in-memory DLP limit.")

    filename = file.filename or "uploaded.txt"
    if filename.lower().endswith((".docx", ".xlsx")):
        return await gateway_process_office_bytes(raw_bytes, filename, mask_mode="token", start_time=start_time)

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    inj = analyze_prompt_injection(raw_text)
    if inj["is_blocked"]:
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        telemetry_hub.record_wiretap(
            channel=f"FILE_UPLOAD ({filename})",
            sanitized_payload=f"[HTTP 403 QUARANTINED] Indirect injection detected in {filename}",
            metadata={"status": "BLOCKED", "risk_score": inj["risk_score"]},
        )
        await telemetry_hub.record_event(
            event_type="INJECTION_BLOCKED",
            details={"filename": filename, "risk_score": inj["risk_score"], "action": "FILE_QUARANTINED"},
            latency_ms=latency_ms,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "CIPHERGATEWAY_FILE_INJECTION_BLOCKED",
                "message": f"Indirect prompt injection detected inside {filename}. Upload blocked.",
                "reasons": inj["reasons"],
            },
        )

    session_id = vault_instance.create_session()
    threats = detect_all_threats(raw_text)
    sanitized_content, applied = vault_instance.mask_text(raw_text, threats, session_id)
    token_map = vault_instance.get_token_map(session_id)
    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

    telemetry_hub.record_wiretap(
        channel=f"FILE_UPLOAD ({filename})",
        sanitized_payload=sanitized_content,
        metadata={"mask_count": len(applied), "filename": filename},
    )
    await telemetry_hub.record_event(
        event_type="FILE_DLP_SANITIZED" if applied else "FILE_SCANNED_CLEAN",
        details={
            "filename": filename,
            "mask_count": len(applied),
            "tokens": [m["token"] for m in applied],
            "threats": [m["description"] for m in applied],
        },
        latency_ms=latency_ms,
    )

    return {
        "status": "MASKED" if applied else "CLEAN",
        "filename": filename,
        "sanitized_content": sanitized_content,
        "masking_count": len(applied),
        "detected_threats": threats,
        "token_map": token_map,
        "session_id": session_id,
        "latency_ms": latency_ms,
    }


@app.post("/api/gateway/inspect-image")
async def gateway_inspect_image(file: UploadFile = File(...)):
    """
    Interactive Vision Inspector endpoint for the Web SOC Dashboard.
    Returns base64 original & redacted images, threat metadata, and latency.
    """
    start_time = time.time()
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Empty image file received.")

    filename = file.filename or "uploaded_image.png"
    is_blocked, reason, redacted_bytes, detected_threats = await process_image_in_memory(
        image_bytes,
        filename=filename,
    )
    latency_ms = round((time.time() - start_time) * 1000, 2)
    await _record_vision_telemetry(filename, is_blocked, reason, detected_threats, latency_ms)

    orig_b64 = base64.b64encode(image_bytes).decode("ascii")
    if is_blocked:
        return {
            "status": "BLOCKED",
            "reason": reason,
            "is_redacted": False,
            "redaction_count": 0,
            "detected_threats": [],
            "latency_ms": latency_ms,
            "original_base64": orig_b64,
            "redacted_base64": "",
        }

    red_b64 = base64.b64encode(redacted_bytes).decode("ascii")
    return {
        "status": "REDACTED" if detected_threats else "CLEAN",
        "reason": reason,
        "is_redacted": bool(detected_threats),
        "redaction_count": len(detected_threats),
        "detected_threats": detected_threats,
        "latency_ms": latency_ms,
        "original_base64": orig_b64,
        "redacted_base64": red_b64,
    }


@app.post("/api/gateway/process-image")
async def gateway_process_image(file: UploadFile = File(...)):
    """
    In-Memory Vision & NCII Guard Endpoint.
    100% In-Memory (zero disk writes).
    Step A: NCII / Explicit Content Shield -> HTTP 403 on detection.
    Step B: Optical PII Redaction -> Black-boxes BD NID, phone numbers, and 16-digit cards.
    Broadcasts live events to /ws/telemetry.
    """
    start_time = time.time()
    image_bytes = await file.read()
    
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Empty image file received.")

    filename = file.filename or "uploaded_image.png"
    is_blocked, reason, redacted_bytes, detected_threats = await process_image_in_memory(
        image_bytes, 
        filename=filename
    )

    latency_ms = round((time.time() - start_time) * 1000, 2)
    await _record_vision_telemetry(filename, is_blocked, reason, detected_threats, latency_ms)

    if is_blocked:
        raise HTTPException(
            status_code=403,
            detail={
                "status": "BLOCKED",
                "reason": reason,
                "error": "CIPHERGATEWAY_NCII_POLICY_VIOLATION",
                "message": "Explicit or intimate content detected. Transmission quarantined locally."
            }
        )

    return Response(
        content=redacted_bytes,
        media_type="image/png",
        headers={
            "X-Cipher-Redacted": "true" if detected_threats else "false",
            "X-Cipher-Redaction-Count": str(len(detected_threats)),
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Expose-Headers": "X-Cipher-Redacted, X-Cipher-Redaction-Count, Content-Type"
        }
    )

@app.get("/")
async def root():
    """Clean JSON service status — public UI & Web Tour live on https://cipher-gateway.nelbox.app/."""
    hw = hardware_scaler.get_hardware_status()
    return {
        "status": "running",
        "service": "CipherGateway Local ONNX + DLP Engine",
        "landing_page": "https://cipher-gateway.nelbox.app/",
        "engine_mode": hw["mode"],
        "api_docs": "/docs",
        "b2b_shield": "/api/b2b/shield",
        "b2b_demask": "/api/b2b/demask",
        "b2b_tokens": "/api/b2b/tokens",
    }


# =========================================================================
# B2B DROP-IN API TOKEN REGISTRY & MIDDLEWARE SHIELD (cg_live_...)
# =========================================================================
_B2B_QUOTAS = {"free": 1000, "pro": 50000, "enterprise": 1000000}
_b2b_tokens: Dict[str, Dict[str, Any]] = {
    "cg_live_fintech_sandbox_2026": {
        "token": "cg_live_fintech_sandbox_2026",
        "company": "DhakaPay Fintech Sandbox",
        "tier": "pro",
        "monthly_quota": 50000,
        "requests_shielded": 0,
        "secrets_masked": 0,
        "created_at": time.time(),
    }
}


class B2BTokenCreateBody(BaseModel):
    company: str = "My AI App"
    tier: str = "free"


class B2BShieldBody(BaseModel):
    prompt: str
    provider: str = "openai"
    ghost_mode: bool = False


@app.post("/api/b2b/tokens")
async def create_b2b_token(body: B2BTokenCreateBody):
    """Issues a B2B Drop-In API Token (cg_live_...) for external apps/agents."""
    import secrets
    tier = body.tier.lower().strip()
    if tier not in _B2B_QUOTAS:
        tier = "free"
    tok = f"cg_live_{secrets.token_hex(12)}"
    rec = {
        "token": tok,
        "company": (body.company or "My AI App")[:64],
        "tier": tier,
        "monthly_quota": _B2B_QUOTAS[tier],
        "requests_shielded": 0,
        "secrets_masked": 0,
        "created_at": time.time(),
    }
    _b2b_tokens[tok] = rec
    return rec


@app.get("/api/b2b/tokens")
async def list_b2b_tokens():
    """Returns B2B token usage & quota summary."""
    return {
        "tokens": [
            {
                "token_preview": f"{t['token'][:15]}...{t['token'][-4:]}",
                "company": t["company"],
                "tier": t["tier"],
                "monthly_quota": t["monthly_quota"],
                "requests_shielded": t["requests_shielded"],
                "secrets_masked": t["secrets_masked"],
            }
            for t in _b2b_tokens.values()
        ]
    }


@app.post("/api/b2b/shield")
async def b2b_shield_endpoint(
    body: B2BShieldBody,
    request: Request,
):
    """
    B2B Drop-In API Gateway Endpoint:
    External apps pass `X-Cipher-Token: cg_live_...` (or `Authorization: Bearer cg_live_...`).
    Sanitizes/masks PII & blocks prompt injections before forwarding to any Cloud LLM.
    """
    tok = (
        request.headers.get("X-Cipher-Token")
        or request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    )
    if not tok or tok not in _b2b_tokens:
        raise HTTPException(
            status_code=401,
            detail={"error": "INVALID_B2B_TOKEN", "message": "Provide a valid X-Cipher-Token (cg_live_...)."},
        )

    tenant = _b2b_tokens[tok]
    if tenant["requests_shielded"] >= tenant["monthly_quota"]:
        raise HTTPException(
            status_code=429,
            detail={"error": "QUOTA_EXCEEDED", "message": "Monthly B2B API quota reached. Upgrade tier."},
        )

    start_time = time.perf_counter()
    res = await process_prompt_alias(
        ProcessPromptBody(
            prompt=body.prompt,
            mask_mode="synthetic" if body.ghost_mode else "token",
        )
    )
    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
    mask_count = int(res.get("masking_count") or 0)
    tenant["requests_shielded"] += 1
    tenant["secrets_masked"] += mask_count

    return {
        "status": "SHIELDED",
        "company": tenant["company"],
        "tier": tenant["tier"],
        "provider": body.provider,
        "quota_remaining": max(0, tenant["monthly_quota"] - tenant["requests_shielded"]),
        "requests_shielded": tenant["requests_shielded"],
        "sanitized_prompt": res.get("sanitized_prompt", body.prompt),
        "mask_count": mask_count,
        "threats": res.get("detected_threats", []),
        "session_id": res.get("session_id"),
        "latency_ms": latency_ms,
    }


class B2BDemaskBody(BaseModel):
    text: str
    session_id: Optional[str] = None


@app.post("/api/b2b/demask")
async def b2b_demask_endpoint(
    body: B2BDemaskBody,
    request: Request,
):
    """
    B2B 2-Way Restoration Endpoint:
    Validates X-Cipher-Token / Bearer cg_live_... and restores {{CIPHER_*}} tokens
    or Ghost Synthetic Twins strictly from volatile RAM.
    """
    tok = (
        request.headers.get("X-Cipher-Token")
        or request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    )
    if not tok or tok not in _b2b_tokens:
        raise HTTPException(
            status_code=401,
            detail={"error": "INVALID_B2B_TOKEN", "message": "Provide a valid X-Cipher-Token (cg_live_...)."},
        )
    tenant = _b2b_tokens[tok]
    if body.session_id:
        demasked = vault_instance.demask_text(body.text, body.session_id)
        restored_count = 1 if demasked != body.text else 0
    else:
        demasked, restored_count = vault_instance.demask_any_session(body.text)
    return {
        "status": "RESTORED",
        "company": tenant["company"],
        "demasked_text": demasked,
        "restored_count": restored_count,
    }

@app.get("/api/gateway/benchmark")
async def gateway_benchmark():
    """Runs the 62-case synthetic DLP + Injection + Vault benchmark in-memory."""
    from benchmark import run_text_benchmark

    start_time = time.perf_counter()
    results = run_text_benchmark(verbose=False)
    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    await telemetry_hub.record_event(
        event_type="BENCHMARK_VERIFIED",
        details={
            "total_cases": results["total_cases"],
            "precision": results["precision"],
            "recall": results["recall"],
            "clean_fpr": results["clean_fpr"],
            "p50_ms": results["p50_ms"],
        },
        latency_ms=elapsed_ms,
    )
    return results


@app.get("/api/gateway/wiretap")
async def gateway_wiretap(limit: int = 25):
    """Returns recent sanitized outbound payloads proving zero raw secrets leave localhost."""
    items = list(reversed(telemetry_hub.wiretap_log))[:max(1, min(limit, 50))]
    return {"wiretap_log": items, "items": items}


async def gateway_process_office_bytes(
    raw_bytes: bytes,
    filename: str,
    mask_mode: str = "token",
    start_time: Optional[float] = None,
) -> Dict[str, Any]:
    t0 = start_time or time.perf_counter()
    try:
        res = sanitize_office_bytes(raw_bytes, filename, mask_mode=mask_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if res["status"] == "BLOCKED":
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        telemetry_hub.record_wiretap(
            channel=f"OFFICE_DLP ({filename})",
            sanitized_payload=f"[HTTP 403 QUARANTINED] {res.get('reason', 'Indirect injection')}",
            metadata={"status": "BLOCKED", "risk_score": res.get("risk_score", 85)},
        )
        await telemetry_hub.record_event(
            event_type="INJECTION_BLOCKED",
            details={"filename": filename, "risk_score": res.get("risk_score", 85), "action": "OFFICE_QUARANTINED"},
            latency_ms=latency_ms,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "CIPHERGATEWAY_OFFICE_INJECTION_BLOCKED",
                "message": f"Indirect prompt injection detected inside {filename}. Upload blocked.",
                "reasons": res.get("reasons", []),
            },
        )

    b64_out = base64.b64encode(res["sanitized_bytes"]).decode("ascii")
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    telemetry_hub.record_wiretap(
        channel=f"OFFICE_DLP ({filename})",
        sanitized_payload=res["preview_text"][:1000],
        metadata={"mask_count": res["masking_count"], "filename": filename},
    )
    await telemetry_hub.record_event(
        event_type="FILE_DLP_SANITIZED" if res["masking_count"] > 0 else "FILE_SCANNED_CLEAN",
        details={
            "filename": filename,
            "mask_count": res["masking_count"],
            "tokens": list(res["token_map"].keys()),
            "threats": [t["description"] for t in res["detected_threats"]],
        },
        latency_ms=latency_ms,
    )
    return {
        "status": res["status"],
        "filename": res["filename"],
        "sanitized_base64": b64_out,
        "sanitized_content": res["preview_text"],
        "preview_text": res["preview_text"],
        "masking_count": res["masking_count"],
        "detected_threats": res["detected_threats"],
        "token_map": res["token_map"],
        "session_id": res["session_id"],
        "latency_ms": latency_ms,
    }


@app.post("/api/gateway/process-office")
async def gateway_process_office(
    file: UploadFile = File(...),
    mask_mode: str = Query("token"),
    request: Request = None,
):
    """Sanitizes Word (.docx) & Excel (.xlsx) documents in memory, scrubbing secrets and author metadata."""
    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Office document exceeds 5 MB in-memory DLP limit.")
    hdr_mode = request.headers.get("X-Cipher-Mask-Mode") if request else None
    mode = (hdr_mode or mask_mode or "token").strip().lower()
    return await gateway_process_office_bytes(raw_bytes, file.filename or "document.docx", mask_mode=mode)


@app.get("/api/gateway/sample-docx")
async def gateway_sample_docx():
    """Generates a confidential sample Word (.docx) KYC contract in RAM for one-click testing."""
    return Response(
        content=generate_sample_confidential_docx(),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": "attachment; filename=sample_kyc_contract.docx"},
    )


class AuditVerifyBody(BaseModel):
    audit_chain: Optional[List[Dict[str, Any]]] = None
    simulate_tamper: bool = False


@app.post("/api/gateway/audit-verify")
async def gateway_audit_verify(body: AuditVerifyBody):
    """Mathematically verifies SHA-256 chain integrity (or proves 1-byte tamper detection on a cloned ledger)."""
    if body.audit_chain is not None:
        target_chain = copy.deepcopy(body.audit_chain)
    else:
        if not telemetry_hub.audit_chain:
            await telemetry_hub.record_event("AUDIT_BASELINE_SEED", {"status": "INITIALIZED", "channel": "AUDIT_VERIFIER"}, 0.1)
        target_chain = copy.deepcopy(telemetry_hub.audit_chain)

    if body.simulate_tamper and target_chain:
        meta = dict(target_chain[0].get("metadata") or {})
        meta["mask_count"] = 999999
        target_chain[0]["metadata"] = meta

    result = telemetry_hub.verify_external_chain(target_chain)
    result["simulated_tamper"] = body.simulate_tamper
    return result


@app.get("/api/gateway/audit-export")
async def gateway_audit_export(format: Optional[str] = None, fmt: Optional[str] = None):
    """Exports the SHA-256 chained compliance audit ledger (JSON or standalone HTML certificate)."""
    chosen = (fmt or format or "json").lower()
    if chosen == "html":
        html_doc = telemetry_hub.export_audit_report(fmt="html")
        return HTMLResponse(
            content=html_doc,
            headers={"Content-Disposition": "attachment; filename=ciphergateway_audit_certificate.html"},
        )
    report = telemetry_hub.export_audit_report(fmt="json")
    return JSONResponse(
        content=report,
        headers={"Content-Disposition": "attachment; filename=ciphergateway_audit_report.json"},
    )


@app.get("/api/gateway/clipboard")
async def gateway_clipboard_status():
    """Returns opt-in Desktop Clipboard Guard status."""
    return clipboard_guard.status()


@app.post("/api/gateway/clipboard/{state}")
async def gateway_clipboard_toggle(state: str):
    """Toggles Desktop Clipboard Guard on/off."""
    s = state.strip().lower()
    if s in ("on", "enable", "start", "true"):
        res = clipboard_guard.start()
        await telemetry_hub.record_event("CLIPBOARD_GUARD_ENABLED", {"action": "ENABLED"}, 0.1)
        return res
    if s in ("off", "disable", "stop", "false"):
        res = clipboard_guard.stop()
        await telemetry_hub.record_event("CLIPBOARD_GUARD_DISABLED", {"action": "DISABLED"}, 0.1)
        return res
    raise HTTPException(status_code=400, detail="Invalid clipboard state. Use 'on' or 'off'.")


class WarRoomEventBody(BaseModel):
    device_name: str = Field("Android-CipherShield", description="Source device label")
    event_type: str = Field("PII_MASKED", description="Telemetry event type")
    channel: str = Field("MOBILE_SENTINEL", description="Source channel")
    sanitized_payload: str = Field("", description="Sanitized-only preview (never raw secrets)")
    mask_count: int = 0
    redaction_count: int = 0
    risk_score: float = 0.0
    threats: List[str] = Field(default_factory=list)
    latency_ms: float = 0.5


def get_lan_ipv4() -> str:
    """Discovers the active Wi-Fi/Hotspot LAN IPv4 address for multi-device War-Room demos."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


@app.post("/api/warroom/ingest")
async def warroom_ingest(body: WarRoomEventBody):
    """Receives live sanitized-only telemetry pushed from Android/Mobile Shield into the PC SOC War-Room."""
    telemetry_hub.record_wiretap(
        channel=f"[{body.device_name}] {body.channel}",
        sanitized_payload=body.sanitized_payload,
        metadata={"mask_count": body.mask_count, "device": body.device_name},
    )
    await telemetry_hub.record_event(
        event_type=body.event_type,
        details={
            "mask_count": body.mask_count,
            "redaction_count": body.redaction_count,
            "risk_score": body.risk_score,
            "threats": body.threats,
            "channel": body.device_name,
        },
        latency_ms=body.latency_ms,
    )
    return {
        "status": "SYNCED",
        "total_leaks_prevented": telemetry_hub.metrics["total_leaks_prevented"],
        "chain_links": len(telemetry_hub.audit_chain),
    }


@app.get("/api/status")
async def api_status():
    hw = hardware_scaler.get_hardware_status()
    return {
        "service": "CipherGateway Local Engine",
        "tagline": "Zero-Trust Context Masking & Threat Interception Engine",
        "status": "ONLINE",
        "lan_sync_url": f"http://{get_lan_ipv4()}:8000",
        "hardware_engine": hw,
        "timestamp": time.time(),
        "endpoints": {
            "openai_proxy": "/v1/chat/completions",
            "inspector": "/api/gateway/intercept",
            "process_prompt": "/api/process",
            "process_file": "/api/gateway/process-file",
            "process_image": "/api/gateway/process-image",
            "inspect_image": "/api/gateway/inspect-image",
            "sample_card": "/api/gateway/sample-card",
            "sample_screenshot": "/api/gateway/sample-screenshot",
            "benchmark": "/api/gateway/benchmark",
            "wiretap": "/api/gateway/wiretap",
            "audit_export": "/api/gateway/audit-export",
            "clipboard": "/api/gateway/clipboard",
            "hardware_mode": "/api/hardware/mode",
            "websocket_telemetry": "/ws/telemetry",
            "metrics": "/api/metrics",
            "docs": "/docs"
        }
    }

@app.get("/health")
async def health_check():
    hw = hardware_scaler.get_hardware_status()
    return {
        "status": "healthy",
        "lan_warroom_url": f"http://{get_lan_ipv4()}:8000",
        "engine_mode": hw["mode"],
        "engine_desc": hw["engine"],
        "active_telemetry_listeners": len(telemetry_hub.active_connections),
        "total_requests_shielded": telemetry_hub.metrics["total_requests"],
        "total_leaks_prevented": telemetry_hub.metrics["total_leaks_prevented"],
        "audit_chain_verified": telemetry_hub.verify_chain(),
    }

@app.get("/api/metrics")
async def get_metrics():
    return telemetry_hub.metrics

@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await telemetry_hub.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        telemetry_hub.disconnect(websocket)
    except Exception:
        telemetry_hub.disconnect(websocket)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)

import io
import os
import re
import math
import asyncio
import difflib
from typing import Tuple, List, Dict, Any, Optional
import numpy as np
import cv2
from PIL import Image

from core.luhn import verify_luhn, validate_bd_nid, validate_bd_phone
from core.detector import detect_all_threats
from core.nid_vision_model import find_primary_id_card_poly, predict_id_card_probability

EXPLICIT_KEYWORDS = {
    "nude", "naked", "nsfw", "xxx", "porn", "explicit",
    "erotic", "onlyfans", "boobs", "vagina", "penis"
}

PRIMARY_CARD_TERMS = {
    "bobcard", "visa", "mastercard", "rupay", "amex", "american express",
    "discover", "jcb", "unionpay", "credit card", "debit card", "corporate card", "bank card"
}

SECONDARY_CARD_TERMS = {
    "valid thru", "expires end", "expiration", "cardholder", "cvv", "cvc",
    "security code", "platinum", "titanium", "signature", "infinite", "bank name"
}

_rapid_ocr_engine: Optional[Any] = None
_rapid_ocr_init_attempted: bool = False
_face_cascade: Optional[Any] = None
_face_cascade_init_attempted: bool = False


def _get_rapid_ocr() -> Optional[Any]:
    global _rapid_ocr_engine, _rapid_ocr_init_attempted
    if not _rapid_ocr_init_attempted:
        _rapid_ocr_init_attempted = True
        try:
            from rapidocr_onnxruntime import RapidOCR
            _rapid_ocr_engine = RapidOCR()
        except Exception:
            _rapid_ocr_engine = None
    return _rapid_ocr_engine


def _get_face_cascade() -> Optional[Any]:
    global _face_cascade, _face_cascade_init_attempted
    if not _face_cascade_init_attempted:
        _face_cascade_init_attempted = True
        try:
            cascade_cls = getattr(cv2, "CascadeClassifier", None)
            haarcascades_dir = getattr(getattr(cv2, "data", None), "haarcascades", "")
            cascade_path = os.path.join(haarcascades_dir, "haarcascade_frontalface_default.xml") if haarcascades_dir else ""
            if cascade_cls is not None and cascade_path and os.path.exists(cascade_path):
                clf = cascade_cls(cascade_path)
                if not clf.empty():
                    _face_cascade = clf
        except Exception:
            _face_cascade = None
    return _face_cascade


def _expand_poly(poly: List[List[float]], pad: float = 4.0) -> np.ndarray:
    """Expands a 4-point oriented polygon outward along its local axes for clean fillPoly masking."""
    pts = np.array(poly, dtype=np.float32)
    if pts.shape != (4, 2):
        return pts.astype(np.int32)
    center = pts.mean(axis=0)
    expanded = []
    for pt in pts:
        vec = pt - center
        norm = float(np.linalg.norm(vec))
        if norm > 1e-3:
            expanded.append(pt + (vec / norm) * pad)
        else:
            expanded.append(pt)
    return np.round(np.array(expanded)).astype(np.int32)


def _split_line_poly_into_tokens(
    box: List[List[float]],
    raw_text: str,
    rot_angle: float = 0.0,
    inv_matrix: Optional[np.ndarray] = None,
) -> List[Dict[str, Any]]:
    """
    Converts a 4-point RapidOCR polygon into token-level entries preserving BOTH
    rotated-pass coordinates (for deskewed line grouping) and original-image
    oriented 4-point polygons (for exact cv2.fillPoly masking).
    """
    p0, p1, p2, p3 = [np.array(pt, dtype=np.float64) for pt in box]
    tokens = raw_text.split()
    total_chars = max(1, len(raw_text))
    cursor = 0
    out: List[Dict[str, Any]] = []

    for tok in tokens:
        idx = raw_text.find(tok, cursor)
        if idx == -1:
            idx = cursor
        t_start = 0.0 if len(tokens) == 1 else idx / total_chars
        t_end = 1.0 if len(tokens) == 1 else (idx + len(tok)) / total_chars
        cursor = idx + len(tok)

        tp0 = p0 + (p1 - p0) * t_start
        tp1 = p0 + (p1 - p0) * t_end
        tp2 = p3 + (p2 - p3) * t_end
        tp3 = p3 + (p2 - p3) * t_start
        rot_poly = [tp0.tolist(), tp1.tolist(), tp2.tolist(), tp3.tolist()]

        if inv_matrix is not None:
            pts_arr = np.array(rot_poly, dtype=np.float64)
            ones = np.ones((4, 1), dtype=np.float64)
            orig_pts = (inv_matrix @ np.hstack([pts_arr, ones]).T).T
            orig_poly = orig_pts.tolist()
        else:
            orig_poly = rot_poly

        rxs = [pt[0] for pt in rot_poly]
        rys = [pt[1] for pt in rot_poly]
        out.append({
            "text": tok,
            "x": float(min(rxs)),
            "y": float(min(rys)),
            "w": float(max(1.0, max(rxs) - min(rxs))),
            "h": float(max(1.0, max(rys) - min(rys))),
            "poly": orig_poly,
            "angle": rot_angle,
        })
    return out


def _rotate_image_bound(img: np.ndarray, angle_deg: float) -> Tuple[np.ndarray, np.ndarray]:
    """Rotates an image without clipping corners and returns (rotated_img, inverse_affine_matrix)."""
    h, w = img.shape[:2]
    cx, cy = w / 2.0, h / 2.0
    M = cv2.getRotationMatrix2D((cx, cy), angle_deg, 1.0)
    cos_a = abs(M[0, 0])
    sin_a = abs(M[0, 1])
    new_w = int((h * sin_a) + (w * cos_a))
    new_h = int((h * cos_a) + (w * sin_a))
    M[0, 2] += (new_w / 2.0) - cx
    M[1, 2] += (new_h / 2.0) - cy
    rotated = cv2.warpAffine(img, M, (new_w, new_h), borderValue=(255, 255, 255))
    inv_M = cv2.invertAffineTransform(M)
    return rotated, inv_M


def _has_tilted_boxes(ocr_result: List[Any], threshold_deg: float = 7.0) -> bool:
    for item in ocr_result:
        if not item or len(item) < 2:
            continue
        p0, p1 = item[0][0], item[0][1]
        dx = float(p1[0]) - float(p0[0])
        dy = float(p1[1]) - float(p0[1])
        if abs(dx) > 5:
            ang = abs(math.degrees(math.atan2(dy, dx)))
            if ang > threshold_deg:
                return True
    return False


def run_onnx_ocr(image_bytes: bytes) -> List[Dict[str, Any]]:
    """
    Cross-platform ONNX Runtime CPU OCR via RapidOCR with automatic multi-angle deskew
    (-30, 0, +30 deg) whenever tilted text or financial card cues are detected.
    """
    engine = _get_rapid_ocr()
    if engine is None:
        return []
    try:
        np_arr = np.frombuffer(image_bytes, np.uint8)
        img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
        if img is None:
            return []

        words_data: List[Dict[str, Any]] = []
        res_0, _ = engine(img)
        if res_0:
            for item in res_0:
                if item and len(item) >= 2 and str(item[1]).strip():
                    words_data.extend(_split_line_poly_into_tokens(item[0], str(item[1]).strip(), 0.0, None))

        joined_0 = " ".join(w["text"].lower() for w in words_data)
        if len(words_data) < 3:
            # CLAHE glare & low-light luminance normalization pass for handheld photos
            lab = cv2.cvtColor(img, cv2.COLOR_BGR2LAB)
            l_ch, a_ch, b_ch = cv2.split(lab)
            l_enh = cv2.createCLAHE(clipLimit=2.2, tileGridSize=(8, 8)).apply(l_ch)
            img_clahe = cv2.cvtColor(cv2.merge((l_enh, a_ch, b_ch)), cv2.COLOR_LAB2BGR)
            res_clahe, _ = engine(img_clahe)
            if res_clahe:
                for item in res_clahe:
                    if item and len(item) >= 2 and str(item[1]).strip():
                        words_data.extend(_split_line_poly_into_tokens(item[0], str(item[1]).strip(), 0.0, None))
            joined_0 = " ".join(w["text"].lower() for w in words_data)

        needs_deskew = (
            len(words_data) < 3
            or _has_tilted_boxes(res_0 or [])
            or any(t in joined_0 for t in PRIMARY_CARD_TERMS)
            or any(t in joined_0 for t in ("debit", "credit", "expires", "bank"))
        )

        if needs_deskew:
            for angle in (-30.0, 30.0):
                rot_img, inv_M = _rotate_image_bound(img, angle)
                res_ang, _ = engine(rot_img)
                if res_ang:
                    for item in res_ang:
                        if item and len(item) >= 2 and str(item[1]).strip():
                            words_data.extend(
                                _split_line_poly_into_tokens(item[0], str(item[1]).strip(), angle, inv_M)
                            )

        return words_data
    except Exception:
        return []


async def run_windows_ocr(image_bytes: bytes) -> List[Dict[str, Any]]:
    """Windows Runtime OCR fallback via winsdk (in-memory, zero disk writes)."""
    try:
        import winsdk.windows.media.ocr as ocr
        import winsdk.windows.graphics.imaging as imaging
        import winsdk.windows.storage.streams as streams

        mem_stream = streams.InMemoryRandomAccessStream()
        writer = streams.DataWriter(mem_stream)
        writer.write_bytes(image_bytes)
        await writer.store_async()
        await writer.flush_async()
        mem_stream.seek(0)

        decoder = await imaging.BitmapDecoder.create_async(mem_stream)
        bitmap = await decoder.get_software_bitmap_async()

        engine = (
            ocr.OcrEngine.try_create_from_user_profile_languages()
            or ocr.OcrEngine.try_create_from_language(ocr.OcrEngine.available_recognizer_languages[0])
        )
        result = await engine.recognize_async(bitmap)

        words_data = []
        for line in result.lines:
            for word in line.words:
                x = float(word.bounding_rect.x)
                y = float(word.bounding_rect.y)
                w = float(word.bounding_rect.width)
                h = float(word.bounding_rect.height)
                words_data.append({
                    "text": word.text.strip(),
                    "x": x, "y": y, "w": w, "h": h,
                    "poly": [[x, y], [x + w, y], [x + w, y + h], [x, y + h]],
                    "angle": 0.0,
                })
        return words_data
    except Exception:
        return []


def run_pytesseract_ocr(image_bytes: bytes) -> List[Dict[str, Any]]:
    """Fallback Tesseract OCR in-memory."""
    try:
        import pytesseract
        pil_img = Image.open(io.BytesIO(image_bytes))
        data = pytesseract.image_to_data(pil_img, output_type=pytesseract.Output.DICT)
        words_data = []
        for i, txt_raw in enumerate(data["text"]):
            txt = txt_raw.strip()
            if txt:
                x = float(data["left"][i])
                y = float(data["top"][i])
                w = float(data["width"][i])
                h = float(data["height"][i])
                words_data.append({
                    "text": txt,
                    "x": x, "y": y, "w": w, "h": h,
                    "poly": [[x, y], [x + w, y], [x + w, y + h], [x, y + h]],
                    "angle": 0.0,
                })
        return words_data
    except Exception:
        return []


async def extract_ocr_words(image_bytes: bytes) -> Tuple[List[Dict[str, Any]], str]:
    """
    Unified multi-backend OCR extractor:
      1. Cross-platform ONNX Runtime OCR (RapidOCR with multi-angle deskew)
      2. Windows Runtime Hardware OCR (winsdk fallback)
      3. Tesseract OCR (fallback)
    """
    words = await asyncio.to_thread(run_onnx_ocr, image_bytes)
    if words:
        return words, "onnxruntime"

    win_words = await run_windows_ocr(image_bytes)
    if win_words:
        return win_words, "winsdk"

    tess_words = await asyncio.to_thread(run_pytesseract_ocr, image_bytes)
    if tess_words:
        return tess_words, "pytesseract"

    return [], "none"


def evaluate_ncii_explicit(img_bgr: np.ndarray, filename: str = "", text_content: str = "") -> Tuple[bool, str, float]:
    """
    Step A: Face-Compensated NCII / Explicit Content Shield (In-Memory).
    """
    normalized_text = re.sub(r"[_\-.]+", " ", (filename + " " + text_content).lower())
    for kw in EXPLICIT_KEYWORDS:
        if re.search(rf"\b{re.escape(kw)}\b", normalized_text):
            return True, f"Explicit Keyword Quarantined ('{kw}')", 1.0

    h, w = img_bgr.shape[:2]
    if h == 0 or w == 0:
        return False, "Empty Image", 0.0

    if len(text_content.split()) >= 4:
        return False, "Safe (Document/Text Verified)", 0.0

    max_dim = 400
    scale = min(1.0, max_dim / max(h, w))
    small_img = cv2.resize(img_bgr, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA) if scale < 1.0 else img_bgr.copy()

    img_ycrcb = cv2.cvtColor(small_img, cv2.COLOR_BGR2YCrCb)
    skin_ycrcb = cv2.inRange(img_ycrcb, np.array([0, 133, 77], dtype=np.uint8), np.array([255, 173, 127], dtype=np.uint8))

    img_hsv = cv2.cvtColor(small_img, cv2.COLOR_BGR2HSV)
    skin_hsv = cv2.inRange(img_hsv, np.array([0, 50, 70], dtype=np.uint8), np.array([35, 180, 255], dtype=np.uint8))

    skin_mask = cv2.bitwise_and(skin_ycrcb, skin_hsv)
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
    skin_mask = cv2.morphologyEx(skin_mask, cv2.MORPH_OPEN, kernel)

    sh, sw = small_img.shape[:2]
    small_total = sh * sw

    face_cascade = _get_face_cascade()
    if face_cascade is not None:
        gray_small = cv2.cvtColor(small_img, cv2.COLOR_BGR2GRAY)
        faces = face_cascade.detectMultiScale(gray_small, scaleFactor=1.1, minNeighbors=4, minSize=(24, 24))
        for (fx, fy, fw, fh) in faces:
            x1 = max(0, int(fx - fw * 0.15))
            y1 = max(0, int(fy - fh * 0.15))
            x2 = min(sw, int(fx + fw * 1.15))
            y2 = min(sh, int(fy + fh * 1.45))
            cv2.rectangle(skin_mask, (x1, y1), (x2, y2), 0, -1)

    num_labels, labels, stats, centroids = cv2.connectedComponentsWithStats(skin_mask)
    for label_idx in range(1, num_labels):
        comp_area = int(stats[label_idx, cv2.CC_STAT_AREA])
        bw = int(stats[label_idx, cv2.CC_STAT_WIDTH])
        bh = int(stats[label_idx, cv2.CC_STAT_HEIGHT])
        cy = float(centroids[label_idx][1])
        aspect = bw / max(1, bh)
        if comp_area < 0.28 * small_total and 0.5 <= aspect <= 1.5 and cy < sh * 0.55:
            skin_mask[labels == label_idx] = 0

    skin_pct = (cv2.countNonZero(skin_mask) / small_total) * 100.0 if small_total > 0 else 0.0
    center_mask = skin_mask[int(sh * 0.2):int(sh * 0.8), int(sw * 0.2):int(sw * 0.8)]
    center_total = center_mask.shape[0] * center_mask.shape[1]
    center_pct = (cv2.countNonZero(center_mask) / center_total) * 100.0 if center_total > 0 else 0.0

    if skin_pct > 42.0 or (skin_pct > 32.0 and center_pct > 52.0):
        return True, "NCII / Explicit Policy Violation (High Non-Facial Skin Density)", round(skin_pct, 2)

    return False, "Safe", round(skin_pct, 2)


def _locate_pan_band_sobel(img: np.ndarray) -> Optional[Tuple[int, int, int, int]]:
    """Sobel horizontal gradient + Otsu + morphological clustering for upright cards."""
    h, w = img.shape[:2]
    y1, y2 = int(h * 0.40), int(h * 0.72)
    band = img[y1:y2, :]
    if band.size == 0:
        return None

    gray_band = cv2.cvtColor(band, cv2.COLOR_BGR2GRAY)
    sobel_x = cv2.Sobel(gray_band, cv2.CV_32F, 1, 0, ksize=3)
    grad_mag = cv2.convertScaleAbs(np.abs(sobel_x))

    _, thresh = cv2.threshold(grad_mag, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    morph_k = cv2.getStructuringElement(cv2.MORPH_RECT, (max(9, w // 45), 3))
    closed = cv2.morphologyEx(thresh, cv2.MORPH_CLOSE, morph_k)

    contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    cluster_boxes = []
    for c in contours:
        bx, by, bw, bh = cv2.boundingRect(c)
        if 8 < bh < (y2 - y1) * 0.85 and 6 < bw < w * 0.45:
            cluster_boxes.append((bx, by + y1, bw, bh))

    lines: Dict[int, List[Tuple[int, int, int, int]]] = {}
    row_tol = max(18, int(h * 0.05))
    for box in cluster_boxes:
        matched_ly = next((ly for ly in lines if abs(ly - box[1]) < row_tol), None)
        if matched_ly is not None:
            lines[matched_ly].append(box)
        else:
            lines[box[1]] = [box]

    best_box = None
    max_span = 0
    for l_boxes in lines.values():
        min_x = min(b[0] for b in l_boxes)
        max_x = max(b[0] + b[2] for b in l_boxes)
        span = max_x - min_x
        if span > w * 0.35 and len(l_boxes) >= 3 and span > max_span:
            max_span = span
            min_y = min(b[1] for b in l_boxes)
            max_y = max(b[1] + b[3] for b in l_boxes)
            best_box = (min_x, min_y, span, max_y - min_y)

    return best_box


def _boxes_overlap(box_a: List[int], box_b: List[int]) -> bool:
    ax, ay, aw, ah = box_a
    bx, by, bw, bh = box_b
    ix = max(0, min(ax + aw, bx + bw) - max(ax, bx))
    iy = max(0, min(ay + ah, by + bh) - max(ay, by))
    if ix == 0 or iy == 0:
        return False
    inter = ix * iy
    smaller = min(aw * ah, bw * bh)
    return smaller > 0 and (inter / smaller) > 0.5


def _poly_bbox(poly: List[List[float]], img_w: int, img_h: int) -> List[int]:
    xs = [pt[0] for pt in poly]
    ys = [pt[1] for pt in poly]
    rx = max(0, int(min(xs)))
    ry = max(0, int(min(ys)))
    rw = min(img_w - rx, max(1, int(max(xs) - rx)))
    rh = min(img_h - ry, max(1, int(max(ys) - ry)))
    return [rx, ry, rw, rh]


def _draw_poly_redaction(
    img: np.ndarray,
    poly: List[List[float]],
    category: str,
    description: str,
    detected_redactions: List[Dict[str, Any]],
    pad: float = 4.0,
) -> None:
    """Draws a tight oriented black polygon directly over tilted or upright sensitive text."""
    h, w = img.shape[:2]
    pts = _expand_poly(poly, pad=pad)
    cv2.fillPoly(img, [pts], (0, 0, 0))
    new_box = _poly_bbox(pts.tolist(), w, h)
    if not any(_boxes_overlap(new_box, item["box"]) for item in detected_redactions):
        detected_redactions.append({
            "category": category,
            "description": description,
            "box": new_box,
        })


def _draw_redaction_box(
    img: np.ndarray,
    rx: int,
    ry: int,
    rw: int,
    rh: int,
    category: str,
    description: str,
    detected_redactions: List[Dict[str, Any]],
) -> None:
    cv2.rectangle(img, (rx, ry), (rx + rw, ry + rh), (0, 0, 0), -1)
    new_box = [rx, ry, rw, rh]
    if not any(_boxes_overlap(new_box, item["box"]) for item in detected_redactions):
        detected_redactions.append({
            "category": category,
            "description": description,
            "box": new_box,
        })


def _evaluate_card_evidence(words: List[Dict[str, Any]]) -> Tuple[float, List[str], List[Dict[str, Any]]]:
    combined_text = " ".join(item["text"].lower() for item in words)
    score = 0.0
    reasons: List[str] = []

    for term in PRIMARY_CARD_TERMS:
        if term in combined_text:
            score += 3.0
            reasons.append(f"Card Taxonomy [{term.upper()}]")
            break
        matched = any(
            len(item["text"]) >= 5 and difflib.get_close_matches(item["text"].lower(), [term], cutoff=0.70)
            for item in words
        )
        if matched:
            score += 3.0
            reasons.append(f"Card Taxonomy [{term.upper()}]")
            break

    exp_boxes = [item for item in words if re.search(r"\b(0[1-9]|1[0-2])[\/\-][23]\d\b", item["text"])]
    if exp_boxes:
        score += 3.0
        reasons.append(f"Expiration Date ({exp_boxes[0]['text']})")

    for term in SECONDARY_CARD_TERMS:
        if term in combined_text:
            score += 1.5
            reasons.append(f"Security Feature [{term.upper()}]")
            break

    all_digits = re.sub(r"\D", "", combined_text)
    for m_pan in re.finditer(r"(?=(\d{15,16}))", all_digits):
        if verify_luhn(m_pan.group(1)):
            score += 3.0
            reasons.append("Luhn-Verified PAN Sequence")
            break

    return score, reasons, exp_boxes


def detect_and_redact_credit_cards(img: np.ndarray, words: List[Dict[str, Any]]) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Detects card evidence across both upright ISO-aspect cards and tilted multi-card scenes.
    Masks tilted expiry dates and card CVVs with oriented polygons (cv2.fillPoly) and
    applies Sobel PAN-band redaction for single upright cards.
    """
    h, w = img.shape[:2]
    aspect_ratio = max(w, h) / min(w, h)
    score, reasons, exp_boxes = _evaluate_card_evidence(words)
    is_card_scene = score >= 3.0
    redactions: List[Dict[str, Any]] = []

    if not is_card_scene:
        return False, redactions

    # 1. Oriented polygon redaction for all detected Expiration Dates (MM/YY)
    for exp in exp_boxes:
        _draw_poly_redaction(
            img,
            exp["poly"],
            "CARD_EXPIRATION",
            f"Card Expiration Date ({exp['text']}) Masked",
            redactions,
            pad=5.0,
        )

    # 2. Oriented polygon redaction for standalone 3-digit CVV/CVC in card scenes
    for item in words:
        if re.fullmatch(r"\d{3}", item["text"].strip()):
            _draw_poly_redaction(
                img,
                item["poly"],
                "CARD_CVV",
                f"Card Security Code CVV ({item['text']}) Masked",
                redactions,
                pad=5.0,
            )

    # 3. For upright single-card images (ISO 7810 aspect ratio & non-tilted), also apply Sobel PAN-band fallback
    has_tilted_words = any(abs(item.get("angle", 0.0)) > 1.0 for item in words)
    if (1.22 <= aspect_ratio <= 2.10) and not has_tilted_words:
        pan_box = _locate_pan_band_sobel(img)
        if pan_box:
            px, py, pw, ph = pan_box
            pad = 8
            rx = max(0, px - pad)
            ry = max(0, py - pad)
            rw = min(w - rx, pw + pad * 2)
            rh = min(h - ry, ph + pad * 2)
        else:
            rx = int(w * 0.04)
            ry = int(h * 0.48)
            rw = int(w * 0.92)
            rh = int(h * 0.18)

        _draw_redaction_box(
            img, rx, ry, rw, rh,
            "CREDIT_CARD",
            f"Credit/Debit Card PAN Masked ({reasons[0] if reasons else 'Financial Policy'})",
            redactions,
        )

    return True, redactions


def _redact_chunk(
    img: np.ndarray,
    chunk: List[Dict[str, Any]],
    category: str,
    description: str,
    detected_redactions: List[Dict[str, Any]],
) -> None:
    """Redacts each token in the matched chunk using its exact oriented 4-point polygon."""
    for item in chunk:
        _draw_poly_redaction(img, item["poly"], category, description, detected_redactions, pad=4.0)


def _is_numeric_token(text: str) -> bool:
    """Returns True only if the token is predominantly numeric (prevents merging words like DEBIT/CARD)."""
    cleaned = text.strip()
    if not cleaned:
        return False
    digit_count = sum(1 for c in cleaned if c.isdigit())
    return digit_count >= 2 and digit_count >= len(cleaned) * 0.6


def _redact_text_threats_on_line(
    img: np.ndarray,
    line: List[Dict[str, Any]],
    detected_redactions: List[Dict[str, Any]],
) -> None:
    """
    Runs unified text DLP (API keys, JWTs, DB URIs, emails, SSNs, passphrases, RFC1918 IPs,
    Fintech KYC, Shannon Entropy) across OCR text lines in screenshots/documents and slices
    the exact 4-point oriented polygon so only the secret value is black-boxed.
    """
    if not line:
        return

    parts: List[str] = []
    spans: List[Tuple[int, int, Dict[str, Any]]] = []
    cursor = 0
    for item in line:
        tok = item["text"]
        if parts:
            parts.append(" ")
            cursor += 1
        start = cursor
        parts.append(tok)
        cursor += len(tok)
        spans.append((start, cursor, item))

    line_text = "".join(parts)
    if not line_text.strip():
        return

    threats = detect_all_threats(line_text)
    for threat in threats:
        val = threat.get("value", "")
        cat = threat.get("category", "SECRET")
        if cat == "HIGH_ENTROPY_SECRET":
            # OCR frequently drops spaces in bulleted/CamelCase slide text (e.g. "2.EphemeralIn-Memory...");
            # require digits in the token and reject multi-word TitleCase / numbered-bullet artifacts.
            if re.match(r"^\d+\.[A-Za-z]", val) or len(re.findall(r"[A-Z][a-z]{3,}", val)) >= 3:
                continue
            has_digits = any(c.isdigit() for c in val)
            if len(val) < 16 or not has_digits:
                continue

        t_start = threat["start"]
        t_end = threat["end"]
        for w_start, w_end, item in spans:
            if t_start >= w_end or t_end <= w_start:
                continue
            ov_start = max(t_start, w_start)
            ov_end = min(t_end, w_end)
            poly = item["poly"]
            if ov_start > w_start or ov_end < w_end:
                total_len = max(1, w_end - w_start)
                f0 = (ov_start - w_start) / total_len
                f1 = (ov_end - w_start) / total_len
                p0, p1, p2, p3 = [np.array(pt, dtype=np.float64) for pt in poly]
                poly = [
                    (p0 + (p1 - p0) * f0).tolist(),
                    (p0 + (p1 - p0) * f1).tolist(),
                    (p3 + (p2 - p3) * f1).tolist(),
                    (p3 + (p2 - p3) * f0).tolist(),
                ]
            _draw_poly_redaction(
                img,
                poly,
                cat,
                f"Screenshot DLP ({threat.get('description', cat)}) Masked",
                detected_redactions,
                pad=4.0,
            )


def inspect_and_detect_exif_threats(image_bytes: bytes) -> List[Dict[str, Any]]:
    """Inspects EXIF headers in-memory for embedded GPS coordinates or device fingerprints."""
    threats: List[Dict[str, Any]] = []
    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            exif = pil_img.getexif()
            if exif:
                gps_info = exif.get(34853)
                if gps_info:
                    threats.append({
                        "category": "PRIVACY_EXIF_GPS",
                        "description": "Hidden EXIF GPS Coordinates Stripped from Image",
                        "box": [0, 0, 1, 1],
                    })
                elif any(exif.get(tag) for tag in (271, 272, 306, 36867)):
                    threats.append({
                        "category": "PRIVACY_EXIF_META",
                        "description": "Camera EXIF Device Metadata Stripped",
                        "box": [0, 0, 1, 1],
                    })
    except Exception:
        pass
    return threats


def _qr_finder_ratio_unit(counts: List[int]) -> Optional[float]:
    if len(counts) != 5 or any(c <= 0 for c in counts):
        return None
    total = sum(counts)
    if total < 7:
        return None
    unit = total / 7.0
    tol = unit * 0.48
    if (
        abs(counts[0] - unit) > tol
        or abs(counts[1] - unit) > tol
        or abs(counts[2] - 3.0 * unit) > 3.0 * tol
        or abs(counts[3] - unit) > tol
        or abs(counts[4] - unit) > tol
    ):
        return None
    return unit


def _detect_qr_finder_rects(img: np.ndarray) -> List[List[List[float]]]:
    """Geometric 1:1:3:1:1 QR finder trio detector (fallback when QR modules are partially occluded/synthetic)."""
    h, w = img.shape[:2]
    if w < 40 or h < 40:
        return []
    scale = 600.0 / max(w, h) if max(w, h) > 600 else 1.0
    sw = max(1, int(w * scale))
    sh = max(1, int(h * scale))
    gray = cv2.cvtColor(cv2.resize(img, (sw, sh)) if scale < 1.0 else img, cv2.COLOR_BGR2GRAY)
    binary = gray < 135
    raw_finders: List[Tuple[float, float, float]] = []
    step = max(1, sh // 200)

    for y in range(2, sh - 2, step):
        row = binary[y]
        counts = [0, 0, 0, 0, 0]
        state = 0
        for x in range(sw):
            if row[x]:
                if state in (1, 3):
                    state += 1
                counts[state] += 1
            else:
                if state in (0, 2, 4):
                    if state == 4:
                        unit = _qr_finder_ratio_unit(counts)
                        if unit is not None:
                            cx = int(x - counts[4] - counts[3] - counts[2] / 2)
                            if 1 <= cx < sw - 1:
                                col = binary[:, cx]
                                r = y
                                while r >= 0 and col[r]: r -= 1
                                c_top = r + 1
                                while r >= 0 and not col[r]: r -= 1
                                l_top = c_top - 1 - r
                                while r >= 0 and col[r]: r -= 1
                                d_top = (c_top - 1 - l_top) - r
                                r = y
                                while r < sh and col[r]: r += 1
                                c_bot = r - 1
                                while r < sh and not col[r]: r += 1
                                l_bot = r - 1 - c_bot
                                while r < sh and col[r]: r += 1
                                d_bot = r - 1 - c_bot - l_bot
                                v_unit = _qr_finder_ratio_unit([d_top, l_top, c_bot - c_top + 1, l_bot, d_bot])
                                if v_unit is not None and abs(v_unit - unit) <= max(2.0, unit * 0.65):
                                    raw_finders.append((float(cx), float(y), unit))
                        counts = [counts[2], counts[3], counts[4], 1, 0]
                        state = 3
                    else:
                        state += 1
                        counts[state] += 1
                else:
                    counts[state] += 1

    clusters: List[List[float]] = []
    for cx, cy, unit in raw_finders:
        rad = max(10.0, unit * 5.0)
        matched = False
        for c in clusters:
            if abs(c[0] - cx) < rad and abs(c[1] - cy) < rad:
                c[0] = (c[0] + cx) / 2.0
                c[1] = (c[1] + cy) / 2.0
                c[2] = (c[2] + unit) / 2.0
                matched = True
                break
        if not matched:
            clusters.append([cx, cy, unit])

    if len(clusters) < 3:
        return []

    inv_scale = 1.0 / scale
    used = [False] * len(clusters)
    polys: List[List[List[float]]] = []
    for i in range(len(clusters)):
        if used[i]:
            continue
        ax, ay, au = clusters[i]
        group = [i]
        for j in range(len(clusters)):
            if i == j or used[j]:
                continue
            bx, by, bu = clusters[j]
            if min(au, bu) / max(0.1, max(au, bu)) < 0.55:
                continue
            dist = math.hypot(ax - bx, ay - by)
            if au * 6.0 <= dist <= au * 90.0:
                group.append(j)
        if len(group) >= 3:
            for idx in group:
                used[idx] = True
            min_x = min(clusters[k][0] - clusters[k][2] * 4.2 for k in group) * inv_scale
            min_y = min(clusters[k][1] - clusters[k][2] * 4.2 for k in group) * inv_scale
            max_x = max(clusters[k][0] + clusters[k][2] * 4.2 for k in group) * inv_scale
            max_y = max(clusters[k][1] + clusters[k][2] * 4.2 for k in group) * inv_scale
            polys.append([[min_x, min_y], [max_x, min_y], [max_x, max_y], [min_x, max_y]])
    return polys


def detect_and_redact_qr_codes(img: np.ndarray, detected_redactions: List[Dict[str, Any]]) -> None:
    """Detects QR Codes via OpenCV QRCodeDetector + geometric 1:1:3:1:1 finder patterns and black-boxes them."""
    found_polys: List[List[List[float]]] = []
    try:
        qr = cv2.QRCodeDetector()
        ok, _decoded, points, _ = qr.detectAndDecodeMulti(img)
        if ok and points is not None:
            for poly in points:
                if len(poly) == 4:
                    found_polys.append([[float(p[0]), float(p[1])] for p in poly])
    except Exception:
        pass

    if not found_polys:
        try:
            qr = cv2.QRCodeDetector()
            ok, pts = qr.detect(img)
            if ok and pts is not None:
                arr = pts.reshape(-1, 4, 2)
                for poly in arr:
                    found_polys.append([[float(p[0]), float(p[1])] for p in poly])
        except Exception:
            pass

    if not found_polys:
        found_polys.extend(_detect_qr_finder_rects(img))

    for poly in found_polys:
        _draw_poly_redaction(
            img,
            poly,
            "OPTICAL_QR_CODE",
            "Optical QR Code / Smart-ID Payload Black-Boxed",
            detected_redactions,
            pad=8.0,
        )


async def process_image_in_memory(image_bytes: bytes, filename: str = "") -> Tuple[bool, str, bytes, List[Dict[str, Any]]]:
    """
    Main in-memory vision processing pipeline:
      Step A: Face-Compensated NCII / Explicit Content Shield
      Step B: Hidden EXIF GPS/Device Stripper + QR Code Black-Box Redactor
      Step C: Multi-Angle ONNX OCR (-30, 0, +30) + Oriented Polygon (fillPoly) Redaction
    """
    np_arr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if img is None:
        return False, "Failed to decode image", image_bytes, []

    words, _ocr_backend = await extract_ocr_words(image_bytes)
    full_text = " ".join(w["text"] for w in words)

    is_explicit, explicit_reason, _skin_score = evaluate_ncii_explicit(img, filename, full_text)
    if is_explicit:
        return True, explicit_reason, b"", []

    detected_redactions: List[Dict[str, Any]] = []
    detected_redactions.extend(inspect_and_detect_exif_threats(image_bytes))
    detect_and_redact_qr_codes(img, detected_redactions)
    is_card_scene, card_redactions = detect_and_redact_credit_cards(img, words)
    detected_redactions.extend(card_redactions)

    # Group words into horizontal lines separately per rotation angle so tilted lines stay aligned
    words_by_angle: Dict[float, List[Dict[str, Any]]] = {}
    for w_item in words:
        words_by_angle.setdefault(float(w_item.get("angle", 0.0)), []).append(w_item)

    for angle_words in words_by_angle.values():
        lines: List[List[Dict[str, Any]]] = []
        for w_item in sorted(angle_words, key=lambda item: (item["y"], item["x"])):
            placed = False
            for line in lines:
                avg_y = sum(item["y"] for item in line) / len(line)
                avg_h = sum(item["h"] for item in line) / len(line)
                if abs(avg_y - w_item["y"]) < max(avg_h, w_item["h"]) * 0.7:
                    line.append(w_item)
                    placed = True
                    break
            if not placed:
                lines.append([w_item])

        for line in lines:
            line.sort(key=lambda item: item["x"])
            _redact_text_threats_on_line(img, line, detected_redactions)
            n = len(line)
            i = 0
            while i < n:
                matched = False
                for j in range(min(n, i + 5), i, -1):
                    chunk = line[i:j]
                    if not all(_is_numeric_token(item["text"]) for item in chunk):
                        continue
                    digits = re.sub(r"\D", "", "".join(item["text"] for item in chunk))
                    is_card_pan_in_scene = (
                        is_card_scene
                        and 1 <= len(chunk) <= 4
                        and 15 <= len(digits) <= 18
                    )

                    if (len(digits) in (15, 16) and (verify_luhn(digits) or digits[0] in ("3", "4", "5", "6"))) or is_card_pan_in_scene:
                        _redact_chunk(
                            img, chunk, "CREDIT_CARD",
                            f"Credit/Debit Card Number (Masked: {digits[:4]} **** **** {digits[-4:]})",
                            detected_redactions,
                        )
                        i = j
                        matched = True
                        break
                    if len(digits) in (10, 13, 17) and validate_bd_nid(digits):
                        _redact_chunk(
                            img, chunk, "BD_NID",
                            f"Bangladeshi NID ({len(digits)} digits)",
                            detected_redactions,
                        )
                        i = j
                        matched = True
                        break
                    if len(digits) == 11 and validate_bd_phone(digits):
                        _redact_chunk(
                            img, chunk, "BD_PHONE",
                            f"Bangladeshi Mobile ({digits[:4]}...{digits[-3:]})",
                            detected_redactions,
                        )
                        i = j
                        matched = True
                        break
                if not matched:
                    i += 1

    # Fallback Trained Visual ML Classifier for tilted/non-Latin handheld ID cards
    if not any(t.get("category") in ("CREDIT_CARD", "BD_NID", "OPTICAL_QR_CODE") for t in detected_redactions):
        ml_prob = predict_id_card_probability(img)
        if ml_prob >= 0.88:
            card_poly = find_primary_id_card_poly(img)
            _draw_poly_redaction(
                img,
                card_poly,
                "ML_ID_CARD_DETECTED",
                f"Trained Visual ML Classifier detected National ID Card (p={ml_prob:.2f})",
                detected_redactions,
                pad=4.0,
            )

    success, encoded = cv2.imencode(".png", img)
    if not success:
        return False, "Encoding error", image_bytes, detected_redactions

    return False, "SUCCESS", encoded.tobytes(), detected_redactions

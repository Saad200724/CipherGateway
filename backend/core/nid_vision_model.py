"""
Lightweight In-Memory National ID Visual Classifier (Pure NumPy + OpenCV).
Trained on real handheld ID card imagery (Kaggle 2,007-image ID dataset) vs clean
slides, documents, and UI screenshots. Runs in <5 ms CPU with <15 KB weights JSON.
"""

import json
import math
import os
import sys
from typing import Any, Dict, List, Optional

import cv2
import numpy as np

FEATURE_DIM = 48
_WEIGHTS_CACHE: Optional[Dict[str, Any]] = None


def _resolve_weights_path() -> Optional[str]:
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "nid_vision_weights.json"),
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.insert(0, os.path.join(meipass, "core", "nid_vision_weights.json"))
        candidates.append(os.path.join(meipass, "nid_vision_weights.json"))
    for p in candidates:
        if os.path.exists(p):
            return p
    return None


def _load_weights() -> Optional[Dict[str, Any]]:
    global _WEIGHTS_CACHE
    if _WEIGHTS_CACHE is not None:
        return _WEIGHTS_CACHE
    path = _resolve_weights_path()
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        _WEIGHTS_CACHE = {
            "mean": np.asarray(raw["mean"], dtype=np.float64),
            "scale": np.asarray(raw["scale"], dtype=np.float64),
            "W1": np.asarray(raw["W1"], dtype=np.float64),
            "b1": np.asarray(raw["b1"], dtype=np.float64),
            "W2": np.asarray(raw["W2"], dtype=np.float64),
            "b2": np.asarray(raw["b2"], dtype=np.float64),
        }
        return _WEIGHTS_CACHE
    except Exception:
        return None


def extract_id_card_features(img_bgr: np.ndarray) -> np.ndarray:
    """Extracts a deterministic 48-dimensional visual feature vector from any BGR image."""
    if img_bgr is None or img_bgr.size == 0:
        return np.zeros(FEATURE_DIM, dtype=np.float64)

    orig_h, orig_w = img_bgr.shape[:2]
    aspect = float(orig_w) / max(1.0, float(orig_h))
    resized = cv2.resize(img_bgr, (320, 200), interpolation=cv2.INTER_AREA)

    hsv = cv2.cvtColor(resized, cv2.COLOR_BGR2HSV)
    h_hist = cv2.calcHist([hsv], [0], None, [8], [0, 180]).flatten()
    s_hist = cv2.calcHist([hsv], [1], None, [8], [0, 256]).flatten()
    v_hist = cv2.calcHist([hsv], [2], None, [8], [0, 256]).flatten()
    h_hist /= max(1.0, h_hist.sum())
    s_hist /= max(1.0, s_hist.sum())
    v_hist /= max(1.0, v_hist.sum())

    gray = cv2.cvtColor(resized, cv2.COLOR_BGR2GRAY)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = np.sqrt(gx * gx + gy * gy)
    mag_total = max(1e-6, float(mag.sum()))
    grid_feats: List[float] = []
    for r in range(2):
        for c in range(4):
            patch = mag[r * 100 : (r + 1) * 100, c * 80 : (c + 1) * 80]
            grid_feats.append(float(patch.sum()) / mag_total)

    bgr_norm = resized.astype(np.float64) / 255.0
    bgr_means = [float(bgr_norm[:, :, ch].mean()) for ch in range(3)]
    bgr_stds = [float(bgr_norm[:, :, ch].std()) for ch in range(3)]
    lap_var = math.log1p(max(0.0, float(cv2.Laplacian(gray, cv2.CV_64F).var()))) / 10.0

    clahe = cv2.createCLAHE(clipLimit=2.2, tileGridSize=(8, 8))
    clahe_delta = float(np.mean(np.abs(clahe.apply(gray).astype(np.float64) - gray.astype(np.float64)))) / 255.0

    # Card contour & portrait skin-tone cues
    edges = cv2.Canny(cv2.GaussianBlur(gray, (5, 5), 0), 40, 130)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    max_area_ratio = 0.0
    rect_extent = 0.0
    id1_aspect_score = math.exp(-abs(aspect - 1.586))
    for cnt in sorted(contours, key=cv2.contourArea, reverse=True)[:5]:
        area = float(cv2.contourArea(cnt))
        if area < 400.0:
            continue
        x, y, w, h = cv2.boundingRect(cnt)
        bbox_area = max(1.0, float(w * h))
        ratio = area / (320.0 * 200.0)
        if ratio > max_area_ratio:
            max_area_ratio = ratio
            rect_extent = area / bbox_area

    border_energy = float(edges[:25, :].mean() + edges[-25:, :].mean() + edges[:, :25].mean() + edges[:, -25:].mean()) / (4.0 * 255.0)
    center_energy = float(edges[40:160, 40:280].mean()) / 255.0
    border_center_ratio = border_energy / max(1e-3, center_energy + 0.05)

    ycrcb = cv2.cvtColor(resized, cv2.COLOR_BGR2YCrCb)
    skin_mask = (
        (ycrcb[:, :, 1] >= 133) & (ycrcb[:, :, 1] <= 173) &
        (ycrcb[:, :, 2] >= 77) & (ycrcb[:, :, 2] <= 127)
    )
    skin_left = float(skin_mask[:, :160].mean())
    skin_right = float(skin_mask[:, 160:].mean())
    bright_uniformity = float(gray.std()) / max(1.0, float(gray.mean()) + 1.0)

    geom_feats = [
        min(1.0, aspect / 3.0),
        id1_aspect_score,
        min(1.0, max_area_ratio),
        min(1.0, rect_extent),
        min(1.0, border_center_ratio / 3.0),
        skin_left,
        skin_right,
        min(1.0, bright_uniformity),
    ]

    vec = np.concatenate([
        h_hist,
        s_hist,
        v_hist,
        np.asarray(grid_feats, dtype=np.float64),
        np.asarray(bgr_means + bgr_stds + [lap_var, clahe_delta], dtype=np.float64),
        np.asarray(geom_feats, dtype=np.float64),
    ])
    return vec


def predict_id_card_probability(img_bgr: np.ndarray) -> float:
    """Returns calibrated probability in [0, 1] that img_bgr depicts a National ID Card."""
    weights = _load_weights()
    if weights is None:
        return 0.0
    feats = extract_id_card_features(img_bgr)
    x_norm = (feats - weights["mean"]) / np.maximum(weights["scale"], 1e-6)
    hidden = np.maximum(0.0, x_norm @ weights["W1"] + weights["b1"])
    logit = float((hidden @ weights["W2"] + weights["b2"]).item())
    logit = max(-30.0, min(30.0, logit))
    return float(1.0 / (1.0 + math.exp(-logit)))


def find_primary_id_card_poly(img_bgr: np.ndarray) -> List[List[float]]:
    """Finds the central data region of a visually detected ID card for optical redaction."""
    h, w = img_bgr.shape[:2]
    gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    edges = cv2.Canny(cv2.GaussianBlur(gray, (5, 5), 0), 40, 130)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    best_rect = None
    best_area = 0.0
    img_area = float(w * h)
    for cnt in sorted(contours, key=cv2.contourArea, reverse=True)[:6]:
        x, y, rw, rh = cv2.boundingRect(cnt)
        area = float(rw * rh)
        if area > best_area and 0.12 * img_area <= area <= 0.92 * img_area:
            best_area = area
            best_rect = (x, y, rw, rh)
    if best_rect is not None:
        x, y, rw, rh = best_rect
        x0 = float(x + rw * 0.10)
        y0 = float(y + rh * 0.25)
        x1 = float(x + rw * 0.90)
        y1 = float(y + rh * 0.78)
        return [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
    x0, y0 = float(w * 0.15), float(h * 0.28)
    x1, y1 = float(w * 0.85), float(h * 0.78)
    return [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]

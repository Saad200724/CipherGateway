"""
Trains CipherGateway's Lightweight National ID Visual Classifier (48 -> 24 -> 1 MLP)
directly on real handheld National ID card images from Kaggle's archive.zip vs diverse
clean slides, documents, and code UI negatives.
Exports <15 KB JSON weights + held-out empirical evaluation report.
"""

import json
import os
import sys
import time
import zipfile
from typing import List, Tuple

import cv2
import numpy as np

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from core.nid_vision_model import FEATURE_DIM, extract_id_card_features

DEFAULT_ARCHIVE = r"C:\Users\User\Downloads\Compressed\archive.zip"
WEIGHTS_OUT = os.path.join(BACKEND_DIR, "core", "nid_vision_weights.json")
REPORT_OUT = os.path.join(BACKEND_DIR, "eval_nid_dataset_report.json")


def _load_positive_samples(archive_path: str, max_samples: int = 600) -> List[np.ndarray]:
    if not os.path.exists(archive_path):
        raise FileNotFoundError(f"Dataset archive not found: {archive_path}")
    imgs: List[np.ndarray] = []
    with zipfile.ZipFile(archive_path, "r") as z:
        jpgs = sorted(n for n in z.namelist() if n.lower().endswith(".jpg"))
        step = max(1, len(jpgs) // max_samples)
        picked = jpgs[::step][:max_samples]
        for name in picked:
            arr = np.frombuffer(z.read(name), np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is not None:
                imgs.append(img)
    return imgs


def _generate_negative_samples(count: int = 600, seed: int = 42) -> List[np.ndarray]:
    rng = np.random.default_rng(seed)
    negs: List[np.ndarray] = []

    slide_path = os.path.join(ROOT_DIR, "demo_kit", "sample_clean_slide.png")
    if os.path.exists(slide_path):
        base_slide = cv2.imread(slide_path)
        if base_slide is not None:
            negs.append(base_slide)

    for idx in range(count - len(negs)):
        mode = idx % 5
        w = int(rng.integers(520, 960))
        h = int(rng.integers(320, 680))
        if mode == 0:
            # Light presentation slide with headers & bullet text bars
            bg_val = int(rng.integers(235, 255))
            img = np.full((h, w, 3), (bg_val, bg_val, bg_val), dtype=np.uint8)
            cv2.rectangle(img, (0, 0), (w, int(h * 0.14)), (int(rng.integers(20, 60)), int(rng.integers(30, 80)), int(rng.integers(60, 140))), -1)
            for row in range(3, int(rng.integers(5, 9))):
                y = int(h * 0.12 * row * 0.7)
                if y + 18 < h:
                    cv2.line(img, (45, y), (int(w * rng.uniform(0.55, 0.85)), y), (50, 60, 75), 3)
        elif mode == 1:
            # Dark VS Code / terminal editor window
            img = np.full((h, w, 3), (22, 18, 16), dtype=np.uint8)
            cv2.rectangle(img, (0, 0), (w, 34), (36, 30, 28), -1)
            for line_y in range(55, h - 30, 28):
                lx = int(rng.integers(20, 70))
                lw = int(rng.integers(120, w - lx - 30))
                col = (int(rng.integers(120, 230)), int(rng.integers(150, 240)), int(rng.integers(110, 220)))
                cv2.line(img, (lx, line_y), (lx + lw, line_y), col, 2)
        elif mode == 2:
            # Clean spreadsheet / dashboard table grid
            img = np.full((h, w, 3), (250, 252, 254), dtype=np.uint8)
            for y in range(40, h, 42):
                cv2.line(img, (20, y), (w - 20, y), (210, 215, 225), 1)
            for x in range(20, w, 120):
                cv2.line(img, (x, 40), (x, h - 20), (210, 215, 225), 1)
        elif mode == 3:
            # Gradient / abstract wallpaper or chart
            grad = np.linspace(rng.integers(20, 120), rng.integers(140, 240), w, dtype=np.uint8)
            img = np.zeros((h, w, 3), dtype=np.uint8)
            img[:, :, 0] = grad
            img[:, :, 1] = grad[::-1]
            img[:, :, 2] = int(rng.integers(40, 180))
            pts = np.array([[x, int(h * rng.uniform(0.25, 0.8))] for x in range(30, w - 30, 55)], np.int32)
            cv2.polylines(img, [pts], False, (255, 255, 255), 3)
        else:
            # Solid monochrome canvas + subtle noise
            c = rng.integers(30, 230, size=3, dtype=np.uint8)
            img = np.tile(c, (h, w, 1))
            noise = rng.normal(0, 8, (h, w, 3)).astype(np.int16)
            img = np.clip(img.astype(np.int16) + noise, 0, 255).astype(np.uint8)

        negs.append(img)
    return negs


def _train_mlp(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    hidden_dim: int = 24,
    epochs: int = 220,
    lr: float = 0.015,
    l2: float = 1e-3,
    seed: int = 42,
):
    rng = np.random.default_rng(seed)
    mean = X_train.mean(axis=0)
    scale = np.where(X_train.std(axis=0) > 1e-6, X_train.std(axis=0), 1.0)
    X_tr = (X_train - mean) / scale
    X_va = (X_val - mean) / scale

    W1 = rng.normal(0.0, np.sqrt(2.0 / FEATURE_DIM), size=(FEATURE_DIM, hidden_dim))
    b1 = np.zeros(hidden_dim, dtype=np.float64)
    W2 = rng.normal(0.0, np.sqrt(1.0 / hidden_dim), size=(hidden_dim, 1))
    b2 = np.zeros(1, dtype=np.float64)

    params = [W1, b1, W2, b2]
    m_states = [np.zeros_like(p) for p in params]
    v_states = [np.zeros_like(p) for p in params]
    beta1, beta2, eps = 0.9, 0.999, 1e-8

    best_loss = float("inf")
    best_weights = None

    n = float(len(X_tr))
    for ep in range(1, epochs + 1):
        z1 = X_tr @ W1 + b1
        a1 = np.maximum(0.0, z1)
        logits = a1 @ W2 + b2
        probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))

        d_logits = (probs - y_train[:, None]) / n
        dW2 = a1.T @ d_logits + l2 * W2
        db2 = d_logits.sum(axis=0)
        da1 = d_logits @ W2.T
        dz1 = da1 * (z1 > 0.0)
        dW1 = X_tr.T @ dz1 + l2 * W1
        db1 = dz1.sum(axis=0)

        grads = [dW1, db1, dW2, db2]
        for idx, (p, g) in enumerate(zip(params, grads)):
            m_states[idx] = beta1 * m_states[idx] + (1.0 - beta1) * g
            v_states[idx] = beta2 * v_states[idx] + (1.0 - beta2) * (g * g)
            m_hat = m_states[idx] / (1.0 - beta1 ** ep)
            v_hat = v_states[idx] / (1.0 - beta2 ** ep)
            p -= lr * m_hat / (np.sqrt(v_hat) + eps)

        va_logits = np.maximum(0.0, X_va @ W1 + b1) @ W2 + b2
        va_probs = 1.0 / (1.0 + np.exp(-np.clip(va_logits, -30.0, 30.0))).flatten()
        va_loss = float(-np.mean(y_val * np.log(va_probs + 1e-8) + (1.0 - y_val) * np.log(1.0 - va_probs + 1e-8)))
        if va_loss < best_loss:
            best_loss = va_loss
            best_weights = {
                "mean": mean.copy(),
                "scale": scale.copy(),
                "W1": W1.copy(),
                "b1": b1.copy(),
                "W2": W2.copy(),
                "b2": b2.copy(),
                "val_loss": va_loss,
            }

    return best_weights


def main() -> None:
    archive = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ARCHIVE
    t_start = time.perf_counter()

    pos_imgs = _load_positive_samples(archive, max_samples=600)
    neg_imgs = _generate_negative_samples(count=len(pos_imgs), seed=42)

    X_pos = np.vstack([extract_id_card_features(im) for im in pos_imgs])
    X_neg = np.vstack([extract_id_card_features(im) for im in neg_imgs])

    rng = np.random.default_rng(42)
    pos_perm = rng.permutation(len(X_pos))
    neg_perm = rng.permutation(len(X_neg))
    X_pos = X_pos[pos_perm]
    X_neg = X_neg[neg_perm]

    n_tr = int(0.70 * len(X_pos))
    n_va = int(0.15 * len(X_pos))

    X_train = np.vstack([X_pos[:n_tr], X_neg[:n_tr]])
    y_train = np.concatenate([np.ones(n_tr), np.zeros(n_tr)])

    X_val = np.vstack([X_pos[n_tr : n_tr + n_va], X_neg[n_tr : n_tr + n_va]])
    y_val = np.concatenate([np.ones(n_va), np.zeros(n_va)])

    X_test = np.vstack([X_pos[n_tr + n_va :], X_neg[n_tr + n_va :]])
    y_test = np.concatenate([np.ones(len(X_pos) - n_tr - n_va), np.zeros(len(X_neg) - n_tr - n_va)])

    weights = _train_mlp(X_train, y_train, X_val, y_val)

    weights_json = {
        "architecture": "48->24->1 ReLU MLP (Pure NumPy)",
        "dataset": os.path.basename(archive),
        "positive_samples": len(X_pos),
        "negative_samples": len(X_neg),
        "mean": weights["mean"].tolist(),
        "scale": weights["scale"].tolist(),
        "W1": weights["W1"].tolist(),
        "b1": weights["b1"].tolist(),
        "W2": weights["W2"].tolist(),
        "b2": weights["b2"].tolist(),
    }
    with open(WEIGHTS_OUT, "w", encoding="utf-8") as f:
        json.dump(weights_json, f)

    # Empirical test evaluation + end-to-end feature+inference latency on raw test images
    X_te_norm = (X_test - weights["mean"]) / np.maximum(weights["scale"], 1e-6)
    te_logits = np.maximum(0.0, X_te_norm @ weights["W1"] + weights["b1"]) @ weights["W2"] + weights["b2"]
    te_probs = 1.0 / (1.0 + np.exp(-np.clip(te_logits.flatten(), -30.0, 30.0)))
    preds = (te_probs >= 0.5).astype(int)
    yt = y_test.astype(int)

    tp = int(((preds == 1) & (yt == 1)).sum())
    fp = int(((preds == 1) & (yt == 0)).sum())
    tn = int(((preds == 0) & (yt == 0)).sum())
    fn = int(((preds == 0) & (yt == 1)).sum())

    acc = round((tp + tn) / max(1, len(yt)) * 100.0, 2)
    prec = round(tp / max(1, tp + fp) * 100.0, 2)
    rec = round(tp / max(1, tp + fn) * 100.0, 2)
    f1 = round((2 * prec * rec) / max(1e-6, prec + rec), 2)

    lat_samples: List[float] = []
    from core.nid_vision_model import predict_id_card_probability
    for sample_img in pos_imgs[-25:] + neg_imgs[-25:]:
        t0 = time.perf_counter()
        _ = predict_id_card_probability(sample_img)
        lat_samples.append((time.perf_counter() - t0) * 1000.0)

    report = {
        "dataset_source": archive,
        "dataset_total_images_available": 2007,
        "sampled_positive_images": len(X_pos),
        "sampled_negative_images": len(X_neg),
        "train_samples": int(len(X_train)),
        "val_samples": int(len(X_val)),
        "test_samples": int(len(X_test)),
        "accuracy_pct": acc,
        "precision_pct": prec,
        "recall_pct": rec,
        "f1_score_pct": f1,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "avg_inference_ms": round(float(np.mean(lat_samples)), 2),
        "weights_size_bytes": os.path.getsize(WEIGHTS_OUT),
        "training_seconds": round(time.perf_counter() - t_start, 2),
    }
    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

from typing import Dict, Any, List

from .entropy import scan_high_entropy_tokens
from .regex_rules import scan_regex_entities
from .context_nlp import scan_contextual_nlp_entities
from .bangla_dlp import scan_bangla_entities


def detect_all_threats(text: str) -> List[Dict[str, Any]]:
    """
    Unified multi-layer threat & PII detector combining:
      1. Deterministic Regex + Checksums & Fintech KYC (Luhn, IBAN, e-TIN, BD NID/Phone, API Keys)
      2. Native Bangla (০-৯) & Banglish Cognitive DLP (MFS PIN/OTP, Bangla NID/Phone/Account/Name)
      3. Contextual NLP NER (Passphrases, CVV/PIN, Person Names, Medical PHI, SSN, Internal IPs)
      4. Shannon Entropy Secret Radar (H >= 4.3)
    Deduplicates overlapping spans by preferring higher confidence and longer match.
    """
    if not text or not text.strip():
        return []

    candidates: List[Dict[str, Any]] = []
    candidates.extend(scan_regex_entities(text))
    candidates.extend(scan_bangla_entities(text))
    candidates.extend(scan_contextual_nlp_entities(text))

    entropy_matches = scan_high_entropy_tokens(text, entropy_threshold=4.3)
    for em in entropy_matches:
        token = em["token"]
        search_from = 0
        while True:
            idx = text.find(token, search_from)
            if idx == -1:
                break
            candidates.append({
                "value": token,
                "start": idx,
                "end": idx + len(token),
                "category": "HIGH_ENTROPY_SECRET",
                "description": f"Shannon Entropy: {em['entropy']} bits/char",
                "confidence": 0.92,
            })
            search_from = idx + len(token)

    # Resolve overlapping spans: highest confidence first, then longest span, then earliest start
    prioritized = sorted(
        (c for c in candidates if c.get("value") and c.get("start", -1) >= 0),
        key=lambda c: (-float(c.get("confidence", 0.5)), -(c["end"] - c["start"]), c["start"]),
    )
    selected: List[Dict[str, Any]] = []
    occupied: List[tuple] = []
    for c in prioritized:
        s, e = c["start"], c["end"]
        if any(s < oe and e > os for os, oe in occupied):
            continue
        occupied.append((s, e))
        selected.append(c)

    selected.sort(key=lambda c: c["start"])
    return selected

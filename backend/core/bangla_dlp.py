import re
from typing import Any, Dict, List

from .luhn import validate_bd_nid, validate_bd_phone, verify_luhn

_BN_DIGITS = "০১২৩৪৫৬৭৮৯"
_EN_DIGITS = "0123456789"
_BN_TRANS = str.maketrans(_BN_DIGITS, _EN_DIGITS)
_HAS_BN_DIGIT_RE = re.compile(r"[\u09E6-\u09EF]")
_CIPHER_TOKEN_RE = re.compile(r"\{\{CIPHER_[A-Z0-9_]+\}\}")

_NID_NORM_RE = re.compile(r"(?<!\d)((?:19\d{2}|20\d{2})\d{13}|\d{13}|\d{10})(?!\d)")
_PHONE_NORM_RE = re.compile(r"(?<!\d)(\+?8801[3-9]\d{8}|01[3-9]\d{8})(?!\d)")
_CARD_NORM_RE = re.compile(r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)|(?<!\d)\d{15,16}(?!\d)")

_BANGLA_PIN_RE = re.compile(
    r"(?:বিকাশ|নগদ|রকেট|উপায়|উপায়|ব্যাংক|কার্ড|অ্যাকাউন্ট)?\s*"
    r"(?:পিন|ওটিপি|পাসওয়ার্ড|পাসওয়ার্ড|গোপন\s*নম্বর)\s*"
    r"(?:হলো|হল|হচ্ছে|টা\s*হলো|:|=|-)?\s*"
    r"([^\s,।;.\n\"']{4,32})"
)

_BANGLISH_PIN_RE = re.compile(
    r"\b(?:(?:bkash|nagad|rocket|upay|dbbl|brac)\s*(?:er\s*)?(?:pin|otp|pass|password)"
    r"|(?:amr|amar)\s+(?:pin|otp|password))\s*"
    r"(?:holo|hocche|hcche|ta\s*holo|is|:|=)?\s*"
    r"([0-9\u09E6-\u09EFA-Za-z@#$_!\-]{4,32})\b",
    re.IGNORECASE,
)

_BANGLA_BANK_ACCT_RE = re.compile(
    r"(?:হিসাব\s*(?:নম্বর|নং)|অ্যাকাউন্ট\s*(?:নম্বর|নং)|রাউটিং\s*(?:নম্বর|নং))\s*"
    r"(?::|=|-|হলো|হল)?\s*([0-9\u09E6-\u09EF\-]{8,18})"
)

_BANGLA_NAME_RE = re.compile(
    r"(?:রোগীর\s*নাম|গ্রাহকের\s*নাম|আবেদনকারীর\s*নাম)\s*"
    r"(?::|=|-|হলো|হল)?\s*([\u0980-\u09FF]{2,20}(?:\s+[\u0980-\u09FF.]{2,20}){0,2})"
)

_BANGLA_NAME_STOPS = {"যাচাই", "করুন", "হলো", "হচ্ছে", "এবং", "ও", "এর", "মোবাইল", "এনআইডি"}


def normalize_bengali_digits(text: str) -> str:
    """1:1 index-preserving translation of Bengali numerals (০-৯) to ASCII (0-9)."""
    return text.translate(_BN_TRANS)


def _overlaps_cipher(text: str, start: int, end: int) -> bool:
    for m in _CIPHER_TOKEN_RE.finditer(text):
        if start < m.end() and end > m.start():
            return True
    return False


def _clean_bangla_name(raw_name: str) -> str:
    words = raw_name.strip().split()
    kept: List[str] = []
    for w in words:
        if w in _BANGLA_NAME_STOPS:
            break
        kept.append(w)
    return " ".join(kept)


def scan_bangla_entities(text: str) -> List[Dict[str, Any]]:
    """
    Detects Bengali-numeral (০-৯) NID/Phone/Cards, Bangla/Banglish MFS PIN/OTP secrets,
    Bangla Bank Account numbers, and Bangla contextual person names with exact spans.
    """
    if not text or not text.strip():
        return []

    matches: List[Dict[str, Any]] = []
    norm = normalize_bengali_digits(text)

    # 1. Bengali-digit Phone Numbers
    for m in _PHONE_NORM_RE.finditer(norm):
        s, e = m.start(1), m.end(1)
        orig = text[s:e]
        if not _HAS_BN_DIGIT_RE.search(orig) or _overlaps_cipher(text, s, e):
            continue
        if validate_bd_phone(m.group(1)):
            matches.append({
                "value": orig,
                "start": s,
                "end": e,
                "category": "PII_BD_PHONE",
                "description": "Bangla Mobile Number (০১XXXXXXXXX)",
                "confidence": 0.98,
            })

    # 2. Bengali-digit Credit / Debit Cards
    for m in _CARD_NORM_RE.finditer(norm):
        s, e = m.start(), m.end()
        orig = text[s:e]
        if not _HAS_BN_DIGIT_RE.search(orig) or _overlaps_cipher(text, s, e):
            continue
        digits = re.sub(r"\D", "", m.group(0))
        if verify_luhn(digits) or digits.startswith(("4", "5", "3", "6")):
            matches.append({
                "value": orig,
                "start": s,
                "end": e,
                "category": "FINANCIAL_CARD",
                "description": "Bangla-Digit Credit / Debit Card PAN",
                "confidence": 0.98,
            })

    # 3. Bengali-digit BD NID
    for m in _NID_NORM_RE.finditer(norm):
        s, e = m.start(1), m.end(1)
        orig = text[s:e]
        if not _HAS_BN_DIGIT_RE.search(orig) or _overlaps_cipher(text, s, e):
            continue
        if validate_bd_nid(m.group(1)):
            matches.append({
                "value": orig,
                "start": s,
                "end": e,
                "category": "PII_BD_NID",
                "description": "Bangla National ID (NID)",
                "confidence": 0.96,
            })

    # 4. Bangla MFS / Banking PIN, OTP, Password
    for m in _BANGLA_PIN_RE.finditer(text):
        val = m.group(1)
        s, e = m.start(1), m.end(1)
        if _overlaps_cipher(text, s, e):
            continue
        matches.append({
            "value": val,
            "start": s,
            "end": e,
            "category": "CREDENTIAL_PASSPHRASE",
            "description": "Bangla MFS / Banking PIN or Password",
            "confidence": 0.96,
        })

    # 5. Banglish MFS PIN / OTP / Password
    for m in _BANGLISH_PIN_RE.finditer(text):
        val = m.group(1)
        s, e = m.start(1), m.end(1)
        if _overlaps_cipher(text, s, e):
            continue
        matches.append({
            "value": val,
            "start": s,
            "end": e,
            "category": "CREDENTIAL_PASSPHRASE",
            "description": "Banglish MFS PIN / OTP / Password",
            "confidence": 0.96,
        })

    # 6. Bangla Bank Account / Routing
    for m in _BANGLA_BANK_ACCT_RE.finditer(text):
        val = m.group(1)
        s, e = m.start(1), m.end(1)
        if _overlaps_cipher(text, s, e):
            continue
        matches.append({
            "value": val,
            "start": s,
            "end": e,
            "category": "KYC_BANK_ACCOUNT",
            "description": "Bangla Bank Account / Routing Number",
            "confidence": 0.95,
        })

    # 7. Bangla Contextual Person Name
    for m in _BANGLA_NAME_RE.finditer(text):
        cleaned = _clean_bangla_name(m.group(1))
        if not cleaned or len(cleaned) < 2:
            continue
        s = m.start(1)
        e = s + len(cleaned)
        if _overlaps_cipher(text, s, e):
            continue
        matches.append({
            "value": cleaned,
            "start": s,
            "end": e,
            "category": "PII_PERSON_NAME",
            "description": "Bangla Contextual Person Name",
            "confidence": 0.91,
        })

    matches.sort(key=lambda x: x["start"])
    return matches

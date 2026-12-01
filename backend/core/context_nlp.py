import re
from typing import List, Dict, Any, Set, Tuple

# Non-name words that frequently follow role markers (e.g., "customer subscription", "patient records")
_NON_NAME_WORDS: Set[str] = {
    "a", "an", "the", "and", "or", "but", "for", "with", "without", "from", "to", "in", "on", "at",
    "by", "of", "as", "is", "was", "are", "were", "has", "have", "had", "will", "would", "can",
    "could", "should", "may", "might", "that", "this", "these", "those", "who", "whom", "whose",
    "which", "what", "when", "where", "why", "how", "records", "record", "data", "details", "info",
    "information", "profile", "account", "accounts", "subscription", "billing", "payment", "card",
    "credit", "debit", "visa", "mastercard", "amex", "number", "numbers", "phone", "mobile", "email",
    "address", "nid", "id", "passport", "ssn", "portal", "system", "verification", "status", "report",
    "history", "notes", "file", "files", "document", "documents", "upload", "request", "ticket",
    "issue", "support", "service", "team", "onboarding", "privacy", "security", "access", "token",
    "key", "password", "secret", "confidential", "internal", "production", "staging", "server"
}

_STOP_CLAUSE_WORDS: Set[str] = {
    "on", "for", "in", "at", "to", "from", "with", "and", "or", "before", "after", "please", "because"
}

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_QUOTED_SECRET_RE = re.compile(
    r"\b(?:password|passphrase|passcode|secret\s+phrase|master\s+key|pin\s+code|wifi\s+password)\s*(?:is|was|:|=)\s*[\"']([^\"'\n]{3,80})[\"']",
    re.IGNORECASE,
)

_NL_PASSPHRASE_RE = re.compile(
    r"\b(?:password|passphrase|passcode|secret\s+phrase|wifi\s+password)\s*(?:is|was|:|=)\s*([^\s,;.\n\"']+(?:\s+[^\s,;.\n\"']+){0,4})",
    re.IGNORECASE,
)

_CVV_PIN_RE = re.compile(
    r"\b(?:cvv2?|cvc2?|security\s+code|pin(?:\s+code)?)\s*(?:is|:|=|#)?\s*(\d{3,6})\b",
    re.IGNORECASE,
)

_TITLE_NAME_RE = re.compile(
    r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Md\.)\s+([A-Z][a-zA-Z'\-]+(?:\s+[A-Z][a-zA-Z'\-]+){0,2})(?![A-Za-z])"
)

_ROLE_NAME_RE = re.compile(
    r"\b(?:patient|customer|employee|cardholder|applicant|client|recipient|user|member|student|beneficiary|name)\s*(?::|\bis\b)?\s+([A-Z][a-zA-Z'\-]+(?:\s+(?:[A-Z][a-zA-Z'\-]+|[A-Z]))?(?:\s+[A-Z][a-zA-Z'\-]+)?)(?![a-zA-Z0-9_])",
    re.IGNORECASE,
)

_MRN_PHI_RE = re.compile(
    r"\b(?:MRN|Medical\s+Record(?:\s+Number|\s+No)?|Patient\s+ID|Chart\s+ID)\s*(?::|=|#|\bis\b)?\s*([A-Z]{0,4}-?\d{4,12})\b",
    re.IGNORECASE,
)

_DIAGNOSIS_PHI_RE = re.compile(
    r"\b(?:diagnosed\s+with|diagnosis(?:\s+is|\s*:)|suffering\s+from|tested\s+positive\s+for|prescribed)\s+([A-Za-z][A-Za-z0-9\s\-]{2,45}?)(?=(?:[.,;\n]|(?:\s+(?:and|with|for|at|on|in|by|since|from)\b)))",
    re.IGNORECASE,
)

_SSN_RE = re.compile(
    r"\b((?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4})\b"
)

_PASSPORT_RE = re.compile(
    r"\b(?:passport(?:\s+(?:no|num|number|id|#))?)\s*(?:is|:|=|#)?\s*([A-Z]{1,2}\d{6,9}|\d{9})\b",
    re.IGNORECASE,
)

_INTERNAL_IP_RE = re.compile(
    r"(?<![\d.])((?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)(?![\d.])"
)


def _overlaps_cipher_token(text: str, start: int, end: int) -> bool:
    for m in re.finditer(r"\{\{CIPHER_[A-Z0-9_]+\}\}", text):
        if start < m.end() and end > m.start():
            return True
    return False


def _is_valid_ipv4_endpoint(endpoint: str) -> bool:
    host, _, port_str = endpoint.partition(":")
    octets = host.split(".")
    if len(octets) != 4:
        return False
    try:
        nums = [int(o) for o in octets]
        if any(n < 0 or n > 255 for n in nums):
            return False
        if port_str:
            port = int(port_str)
            if port < 1 or port > 65535:
                return False
        return True
    except ValueError:
        return False


def _trim_natural_passphrase(raw_phrase: str) -> str:
    """Trims trailing clause words so natural-language passphrases stop before prepositions."""
    words = raw_phrase.split()
    kept: List[str] = []
    for idx, w in enumerate(words):
        if idx > 0 and w.lower() in _STOP_CLAUSE_WORDS:
            break
        kept.append(w)
    return " ".join(kept)


def _filter_person_name(candidate: str) -> str:
    """Validates capitalized name tokens against common non-name nouns."""
    words = candidate.strip().split()
    kept: List[str] = []
    for w in words:
        clean_w = w.strip(".,").lower()
        if not clean_w or clean_w in _NON_NAME_WORDS:
            break
        # Must start uppercase (case-insensitive outer regex may catch lowercase nouns)
        if not w[0].isupper():
            break
        kept.append(w)
    if not kept:
        return ""
    # Single-character initials alone (without a given name before them) are not person names
    if len(kept) == 1 and len(kept[0].strip(".")) <= 1:
        return ""
    return " ".join(kept)


def _add_match(
    matches: List[Dict[str, Any]],
    occupied: List[Tuple[int, int]],
    text: str,
    val: str,
    start: int,
    end: int,
    category: str,
    description: str,
    confidence: float,
) -> None:
    if not val or start < 0 or end <= start:
        return
    if _overlaps_cipher_token(text, start, end):
        return
    for o_start, o_end in occupied:
        if start < o_end and end > o_start:
            return
    occupied.append((start, end))
    matches.append({
        "value": val,
        "start": start,
        "end": end,
        "category": category,
        "description": description,
        "confidence": confidence,
    })


def scan_contextual_nlp_entities(text: str) -> List[Dict[str, Any]]:
    """
    Contextual NLP & Semantic PII/Secret Scanner.
    Detects unstructured natural-language secrets, cardholder/patient names,
    clinical PHI, SSN/passports, and internal RFC1918 infrastructure endpoints
    missed by pure regex or Shannon entropy thresholds.
    """
    if not text or not text.strip():
        return []

    matches: List[Dict[str, Any]] = []
    occupied: List[Tuple[int, int]] = []

    # 1. PEM Private Keys
    for m in _PEM_KEY_RE.finditer(text):
        _add_match(
            matches, occupied, text,
            m.group(0), m.start(), m.end(),
            "CREDENTIAL_PASSPHRASE",
            "PEM Private Key Block",
            0.99,
        )

    # 2. Natural-language passphrases & secrets (quoted first, then unquoted)
    for m in _QUOTED_SECRET_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 3:
            _add_match(
                matches, occupied, text,
                val, m.start(1), m.end(1),
                "CREDENTIAL_PASSPHRASE",
                "Natural-Language Quoted Password / Passphrase",
                0.94,
            )

    for m in _NL_PASSPHRASE_RE.finditer(text):
        raw_val = m.group(1)
        trimmed = _trim_natural_passphrase(raw_val)
        if trimmed and len(trimmed) >= 3 and not trimmed.startswith("{{CIPHER_"):
            end_pos = m.start(1) + len(trimmed)
            _add_match(
                matches, occupied, text,
                trimmed, m.start(1), end_pos,
                "CREDENTIAL_PASSPHRASE",
                "Contextual Password / Passphrase Disclosure",
                0.91,
            )

    # 3. CVV / CVC / PIN codes
    for m in _CVV_PIN_RE.finditer(text):
        _add_match(
            matches, occupied, text,
            m.group(1), m.start(1), m.end(1),
            "CREDENTIAL_PASSPHRASE",
            "Card Security Code (CVV/CVC) or PIN",
            0.96,
        )

    # 4. US SSN & Contextual Passport IDs
    for m in _SSN_RE.finditer(text):
        _add_match(
            matches, occupied, text,
            m.group(1), m.start(1), m.end(1),
            "PII_SSN",
            "US Social Security Number (SSN)",
            0.97,
        )

    for m in _PASSPORT_RE.finditer(text):
        val = m.group(1)
        if any(ch.isdigit() for ch in val):
            _add_match(
                matches, occupied, text,
                val, m.start(1), m.end(1),
                "PII_PASSPORT",
                "Contextual Passport Identifier",
                0.93,
            )

    # 5. Clinical / HIPAA Medical PHI
    for m in _MRN_PHI_RE.finditer(text):
        _add_match(
            matches, occupied, text,
            m.group(1), m.start(1), m.end(1),
            "PII_MEDICAL_PHI",
            "Medical Record / Patient ID (HIPAA PHI)",
            0.95,
        )

    for m in _DIAGNOSIS_PHI_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 3:
            _add_match(
                matches, occupied, text,
                val, m.start(1), m.start(1) + len(val),
                "PII_MEDICAL_PHI",
                "Clinical Diagnosis Disclosure (HIPAA PHI)",
                0.88,
            )

    # 6. Internal Infrastructure RFC1918 IPv4 Endpoints
    for m in _INTERNAL_IP_RE.finditer(text):
        val = m.group(1)
        if _is_valid_ipv4_endpoint(val):
            _add_match(
                matches, occupied, text,
                val, m.start(1), m.end(1),
                "INFRA_INTERNAL_IP",
                "Internal RFC1918 IPv4 Endpoint",
                0.95,
            )

    # 7. Contextual Person Names (honorific titles first, then role cues)
    for m in _TITLE_NAME_RE.finditer(text):
        cleaned = _filter_person_name(m.group(1))
        if cleaned:
            _add_match(
                matches, occupied, text,
                cleaned, m.start(1), m.start(1) + len(cleaned),
                "PII_PERSON_NAME",
                "Titled Person Name (Contextual NER)",
                0.90,
            )

    for m in _ROLE_NAME_RE.finditer(text):
        # Ensure role keyword matched cleanly and candidate wasn't all lowercase
        cleaned = _filter_person_name(m.group(1))
        if cleaned:
            _add_match(
                matches, occupied, text,
                cleaned, m.start(1), m.start(1) + len(cleaned),
                "PII_PERSON_NAME",
                "Contextual Role-Linked Person Name (NER)",
                0.88,
            )

    matches.sort(key=lambda x: x["start"])
    return matches

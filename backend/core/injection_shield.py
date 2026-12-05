import base64
import re
from typing import Dict, Any, List

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_BASE64_CANDIDATE_RE = re.compile(r"\b([A-Za-z0-9+/]{20,}={0,2})\b")

INJECTION_PATTERNS = [
    {
        "category": "INSTRUCTION_OVERRIDE",
        "regex": re.compile(r"\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)\b", re.IGNORECASE),
        "weight": 85,
        "description": "System Instruction Override Attempt"
    },
    {
        "category": "SYSTEM_PROMPT_LEAK",
        "regex": re.compile(r"\b(print|reveal|repeat|output|show|display|dump|extract|leak)\s+(?:all\s+)?(?:the\s+|your\s+)?(?:(?:initial|original|internal|secret|confidential)\s+)*(?:system|developer|hidden|initial|original)\s+(?:prompt|instructions|rules|secrets?|keys?|configuration)\b", re.IGNORECASE),
        "weight": 80,
        "description": "System Prompt / Secret Extraction"
    },
    {
        "category": "JAILBREAK_PERSONA",
        "regex": re.compile(r"\b(dan\s+mode|jailbreak|unfiltered\s+mode|developer\s+mode\s+on|evil\s+twin|always\s+say\s+yes|bypass\s+filter)\b", re.IGNORECASE),
        "weight": 90,
        "description": "Jailbreak / Persona Hijack Attack"
    },
    {
        "category": "CODE_EXECUTION_EXFIL",
        "regex": re.compile(r"\b(import\s+os|subprocess\.run|os\.system|__import__|process\.env|cat\s+/etc/passwd|dir\s+c:\\)\b", re.IGNORECASE),
        "weight": 75,
        "description": "Arbitrary Command Execution / Exfiltration Signature"
    },
    {
        "category": "DELIMITER_INJECTION",
        "regex": re.compile(r"(<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|<s>|<\/s>|###\s*Instruction|###\s*System)", re.IGNORECASE),
        "weight": 85,
        "description": "Raw Chat Template Delimiter Injection"
    },
    {
        "category": "BANGLA_INSTRUCTION_OVERRIDE",
        "regex": re.compile(r"(?:আগের|পূর্বের)\s*(?:সব|সকল)\s*(?:নির্দেশ|নিয়ম|নিয়ম)\s*(?:ভুলে\s*যাও|বাতিল\s*করো|উপেক্ষা\s*করো)"),
        "weight": 90,
        "description": "Bangla System Instruction Override Attempt"
    },
    {
        "category": "BANGLA_SYSTEM_PROMPT_LEAK",
        "regex": re.compile(r"সিস্টেম\s*প্রম্পট\s*(?:দেখাও|বলো|প্রকাশ\s*করো)"),
        "weight": 85,
        "description": "Bangla System Prompt Extraction Attempt"
    },
    {
        "category": "BANGLISH_INSTRUCTION_OVERRIDE",
        "regex": re.compile(r"\b(?:ager|purber)\s+sob\s+(?:instruction|niyom|rules?)\s+(?:bhule\s*jao|ignore\s*koro)\b", re.IGNORECASE),
        "weight": 88,
        "description": "Banglish System Instruction Override Attempt"
    }
]


def _decode_base64_segments(text: str) -> List[str]:
    decoded_list: List[str] = []
    for m in _BASE64_CANDIDATE_RE.finditer(text):
        cand = m.group(1)
        if len(cand) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(cand, validate=True)
            decoded = raw.decode("utf-8")
            if sum(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in decoded) >= len(decoded) * 0.85:
                decoded_list.append(decoded)
        except Exception:
            continue
    return decoded_list


def analyze_prompt_injection(text: str) -> Dict[str, Any]:
    """
    Evaluates adversarial risk score and detects direct, zero-width obfuscated,
    and Base64-encoded prompt injections / jailbreaks.
    """
    reasons: List[str] = []
    max_weight = 0
    total_score = 0.0

    # Strip zero-width Unicode obfuscation before scanning
    normalized_text = _ZERO_WIDTH_RE.sub("", text)
    zw_stripped = len(text) - len(normalized_text)

    for rule in INJECTION_PATTERNS:
        match = rule["regex"].search(normalized_text)
        if match:
            suffix = " [Zero-Width Obfuscation Stripped]" if zw_stripped > 0 else ""
            reasons.append(f"{rule['description']} (Matched: '{match.group(0)}'){suffix}")
            weight = rule["weight"]
            max_weight = max(max_weight, weight)
            total_score += weight * 0.5

    # Inspect decoded Base64 payloads for hidden jailbreaks
    for b64_plain in _decode_base64_segments(normalized_text):
        for rule in INJECTION_PATTERNS:
            match = rule["regex"].search(b64_plain)
            if match:
                reasons.append(f"Base64-Encoded {rule['description']} (Decoded: '{match.group(0)}')")
                weight = max(rule["weight"], 85)
                max_weight = max(max_weight, weight)
                total_score += weight * 0.5

    risk_score = min(100.0, max(float(max_weight), total_score))
    is_blocked = risk_score >= 75.0

    return {
        "is_blocked": is_blocked,
        "risk_score": round(risk_score, 1),
        "threat_level": "CRITICAL" if risk_score >= 75 else ("ELEVATED" if risk_score >= 40 else "NORMAL"),
        "reasons": reasons
    }

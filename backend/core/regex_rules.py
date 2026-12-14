import re
from typing import List, Dict, Any
from .luhn import verify_luhn, validate_bd_nid, validate_bd_phone, verify_iban

_GENERIC_EMAIL_LOCALS = {
    "noreply", "no-reply", "donotreply", "support", "info", "contact",
    "hello", "admin", "help", "sales", "billing", "security", "privacy",
    "feedback", "newsletter", "team", "office",
}
_GENERIC_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost",
    "test.com", "openai.com", "anthropic.com", "google.com", "github.com",
}


def validate_sensitive_email(email: str) -> bool:
    if "@" not in email:
        return False
    local, domain = email.strip().lower().rsplit("@", 1)
    if local in _GENERIC_EMAIL_LOCALS or domain in _GENERIC_EMAIL_DOMAINS:
        return False
    return True


PATTERNS = [
    {
        "category": "CREDENTIAL_OPENAI",
        "description": "OpenAI / Anthropic API Key",
        "regex": re.compile(r"\b(sk-(?:proj-|ant-|admin-|test-)?[a-zA-Z0-9_\-]{16,})\b"),
        "confidence": 0.99
    },
    {
        "category": "CREDENTIAL_AWS",
        "description": "AWS Access Key",
        "regex": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "confidence": 0.98
    },
    {
        "category": "CREDENTIAL_GITHUB",
        "description": "GitHub Access Token",
        "regex": re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{16,})\b"),
        "confidence": 0.99
    },
    {
        "category": "CREDENTIAL_HUGGINGFACE",
        "description": "HuggingFace Access Token",
        "regex": re.compile(r"\b(hf_[a-zA-Z0-9]{20,})\b"),
        "confidence": 0.99
    },
    {
        "category": "CREDENTIAL_GOOGLE",
        "description": "Google Cloud/Gemini API Key",
        "regex": re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,60})\b"),
        "confidence": 0.98
    },
    {
        "category": "CREDENTIAL_GENERIC_KEY",
        "description": "API Key / Auth Secret Assignment",
        "regex": re.compile(r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|app[_-]?secret|private[_-]?key)\s*[:=]\s*[\"']?([a-zA-Z0-9_\-\.]{12,})[\"']?", re.IGNORECASE),
        "confidence": 0.96
    },
    {
        "category": "CREDENTIAL_BEARER",
        "description": "Bearer Authentication Token",
        "regex": re.compile(r"\b(?:Bearer|token)\s+([a-zA-Z0-9_\-\.]{16,})\b", re.IGNORECASE),
        "confidence": 0.95
    },
    {
        "category": "CREDENTIAL_JWT",
        "description": "JSON Web Token (JWT)",
        "regex": re.compile(r"\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b"),
        "confidence": 0.95
    },
    {
        "category": "CREDENTIAL_DB_URI",
        "description": "Database Connection String with Credentials",
        "regex": re.compile(r"\b((?:postgres|postgresql|mongodb|mysql|redis):\/\/[a-zA-Z0-9_\-]+:[^@\s]+@[a-zA-Z0-9_\-\.]+:\d+\/[^\s]+)\b"),
        "confidence": 0.99
    },
    {
        "category": "FINANCIAL_CARD",
        "description": "Credit / Debit Card Number",
        "regex": re.compile(r"\b(?:\d{4}[-\s.]{1,3}){3}\d{4}\b|\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{15,16}\b"),
        "confidence": 0.99,
        "validator": lambda match_text: verify_luhn(match_text) if "." in match_text else (verify_luhn(match_text) or re.sub(r'\D', '', match_text).startswith(('4', '5', '3', '6')))
    },
    {
        "category": "PII_BD_NID",
        "description": "Bangladeshi National ID (10, 13, or 17 digits)",
        "regex": re.compile(r"\b((?:19\d{2}|20\d{2})\d{13}|\d{13}|\d{10})\b"),
        "confidence": 0.95,
        "validator": lambda match_text: validate_bd_nid(match_text)
    },
    {
        "category": "PII_BD_PHONE",
        "description": "Bangladeshi Mobile Number (+8801 / 01)",
        "regex": re.compile(r"(?<!\d)((?:\+?88[-\s]?)?01[3-9](?:[-\s]?\d){8})(?!\d)"),
        "confidence": 0.98,
        "validator": lambda match_text: validate_bd_phone(match_text)
    },
    {
        "category": "PII_EMAIL",
        "description": "Corporate / Personal Email Address",
        "regex": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        "confidence": 0.98,
        "validator": lambda match_text: validate_sensitive_email(match_text)
    },
    {
        "category": "KYC_IBAN",
        "description": "International Bank Account Number (IBAN)",
        "regex": re.compile(r"\b([A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?)\b"),
        "confidence": 0.97,
        "validator": lambda match_text: verify_iban(match_text)
    },
    {
        "category": "KYC_SWIFT_BIC",
        "description": "SWIFT / BIC Banking Code",
        "regex": re.compile(r"\b(?:SWIFT|BIC)(?:\s*Code)?\s*(?::|=|\bis\b)?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b", re.IGNORECASE),
        "confidence": 0.94
    },
    {
        "category": "KYC_BD_ETIN",
        "description": "Bangladesh Tax Identification Number (e-TIN)",
        "regex": re.compile(r"\b(?:e-?TIN|TIN|Tax\s*ID)\s*(?::|=|#|\bis\b)?\s*(\d{4}(?:[-\s]?\d{4}){2})\b", re.IGNORECASE),
        "confidence": 0.96
    },
    {
        "category": "KYC_BANK_ACCOUNT",
        "description": "Bank Account / Routing Number",
        "regex": re.compile(r"\b(?:account\s*(?:no|num|number|#)|a/c\s*(?:no)?|routing\s*(?:no|number|#))\s*(?::|=|\bis\b)?\s*(\d{8,18})\b", re.IGNORECASE),
        "confidence": 0.95
    }
]

def scan_regex_entities(text: str) -> List[Dict[str, Any]]:
    """Scans text against all deterministic regex security rules with mathematical validators."""
    matches = []
    
    for rule in PATTERNS:
        for match in rule["regex"].finditer(text):
            if match.groups() and match.group(1):
                val = match.group(1)
                start = match.start(1)
                end = match.end(1)
            else:
                val = match.group(0)
                start = match.start()
                end = match.end()
            
            # Run validator if present (e.g. Luhn algorithm for cards, NID validator)
            if "validator" in rule and not rule["validator"](val):
                continue
                
            matches.append({
                "value": val,
                "start": start,
                "end": end,
                "category": rule["category"],
                "description": rule["description"],
                "confidence": rule["confidence"]
            })
            
    # Sort matches by start position
    matches.sort(key=lambda x: x["start"])
    return matches

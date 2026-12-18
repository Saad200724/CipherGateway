import math
from typing import List, Dict, Any, Tuple

def calculate_shannon_entropy(text: str) -> float:
    """
    Calculates the Shannon Entropy of a given string.
    Formula: H(X) = -sum(P(x) * log2(P(x)))
    Higher entropy indicates higher randomness (e.g. cryptographic keys, hashed tokens).
    """
    if not text:
        return 0.0
    
    # Frequency table
    frequencies: Dict[str, int] = {}
    for char in text:
        frequencies[char] = frequencies.get(char, 0) + 1
    
    entropy: float = 0.0
    text_len = len(text)
    
    for count in frequencies.values():
        probability = count / text_len
        entropy -= probability * math.log2(probability)
        
    return round(entropy, 4)

_SECRET_QUERY_MARKERS = ("token=", "key=", "secret=", "password=", "apikey=", "api_key=", "access_token=", "auth=")
_SAFE_FILE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".docx", ".xlsx", ".exe", ".py", ".kt", ".js", ".ts", ".html", ".css", ".md", ".txt")


def _is_safe_url_or_path(token: str) -> bool:
    low = token.lower()
    # Skip normal web URLs (including markdown-wrapped links) unless they carry embedded credentials or secret query params
    if low.startswith(("http://", "https://", "www.")) or "://" in low or "http://" in low or "https://" in low:
        if "://" in low and "@" in low.split("://", 1)[1].split("/", 1)[0]:
            return False  # embedded user:pass@host
        if any(m in low for m in _SECRET_QUERY_MARKERS):
            return False
        return True
    # Skip Windows/Unix file paths & filenames
    if (len(token) >= 3 and token[0].isalpha() and token[1:3] in (":\\", ":/")) or token.startswith(("/Users/", "/home/", "/usr/", "/var/", "/opt/")):
        return True
    if "\\" in token or low.endswith(_SAFE_FILE_EXTS):
        return True
    return False


def scan_high_entropy_tokens(text: str, window_size: int = 24, entropy_threshold: float = 3.85) -> List[Dict[str, Any]]:
    """
    Scans words or sliding tokens within a string to catch high-entropy secrets 
    (e.g., API keys, random hashes, passwords) that might not match standard regex patterns.
    """
    detected_secrets: List[Dict[str, Any]] = []
    
    # Split by whitespace, punctuation, and common delimiters
    tokens = text.split()
    
    for token in tokens:
        # Strip common punctuation around token (including trailing periods and commas)
        clean_token = token.strip(" \t\n\r\"'()[]{}:;,<>=?.!")
        if _is_safe_url_or_path(clean_token):
            continue
        
        # We only care about tokens of sufficient length to avoid false positives (e.g., length >= 12)
        if len(clean_token) >= 12:
            entropy = calculate_shannon_entropy(clean_token)
            
            # Check for character variety (not just a repeated character like "aaaaaaaaaaaa")
            unique_ratio = len(set(clean_token)) / len(clean_token)
            has_letters = any(c.isalpha() for c in clean_token)
            has_digits = any(c.isdigit() for c in clean_token)
            
            # Dynamic threshold: lower threshold for mixed alphanumeric secrets (e.g. 3.65)
            thresh = 3.65 if (has_letters and has_digits and len(clean_token) >= 14) else entropy_threshold
            
            if entropy >= thresh and unique_ratio > 0.40:
                detected_secrets.append({
                    "token": clean_token,
                    "entropy": entropy,
                    "length": len(clean_token),
                    "reason": f"High Shannon Entropy ({entropy} >= {thresh})"
                })
                
    return detected_secrets

import re
import time
import uuid
from typing import Dict, Any, List, Tuple

_BN_DIGITS = "০১২৩৪৫৬৭৮৯"
_SYNTH_NAMES_EN = [
    "Arif Chowdhury", "Nadia Rahman", "Tariq Mahmud",
    "Farhana Karim", "Samiul Haque", "Mehnaz Akter",
]
_SYNTH_NAMES_BN = ["আরিফ চৌধুরী", "নাদিয়া রহমান", "তারিক মাহমুদ", "ফারহানা করিম"]


def _to_bn_digits(ascii_num: str) -> str:
    return "".join(_BN_DIGITS[int(c)] if c.isdigit() else c for c in ascii_num)


def _luhn_complete_16(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            d2 = d * 2
            total += d2 - 9 if d2 > 9 else d2
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return f"{prefix15}{check}"


def _generate_synthetic_twin(val: str, category: str, index: int) -> str:
    """
    Format-Preserving 'Ghost Twin' Synthetic Substitution:
    Emits realistic, Luhn/schema-valid decoy tokens unique per index so Cloud LLMs
    preserve exact code/SQL/JSON semantics without ever touching real user secrets.
    """
    has_bn = bool(re.search(r"[\u09E6-\u09EF]", val))
    if category == "PII_BD_PHONE":
        tail = f"{index:04d}"
        if val.startswith("+"):
            return f"+880190000{tail}"
        return f"০১৯০০০০{_to_bn_digits(tail)}" if has_bn else f"0190000{tail}"
    if category == "PII_BD_NID":
        digit_len = len(re.sub(r"\D", "", "".join(str(ord(c) - 0x09E6) if '\u09e6' <= c <= '\u09ef' else c for c in val)))
        if digit_len == 10:
            base = f"590000{index:04d}"
        elif digit_len == 17:
            base = f"1980261000000{index:04d}"
        else:
            base = f"198000000{index:04d}"
        return _to_bn_digits(base) if has_bn else base
    if category == "FINANCIAL_CARD":
        pan = _luhn_complete_16(f"40000000000{index:04d}")
        if "-" in val:
            return f"{pan[:4]}-{pan[4:8]}-{pan[8:12]}-{pan[12:]}"
        if " " in val:
            return f"{pan[:4]} {pan[4:8]} {pan[8:12]} {pan[12:]}"
        return pan
    if category == "PII_EMAIL":
        return f"user.twin{index}@example.org"
    if category == "CREDENTIAL_OPENAI":
        return f"sk-proj-ciphertwin{index:020d}"
    if category == "CREDENTIAL_AWS":
        return f"AKIACIPHERTWIN{index:06d}"
    if category == "CREDENTIAL_DB_URI":
        return f"postgresql://synth_user:synth_pass_{index}@127.0.0.1:5432/sandbox_db"
    if category == "INFRA_INTERNAL_IP":
        return f"198.51.100.{(index % 250) + 1}"
    if category == "PII_PERSON_NAME":
        if re.search(r"[\u0980-\u09FF]", val):
            base = _SYNTH_NAMES_BN[(index - 1) % len(_SYNTH_NAMES_BN)]
            return f"{base} {index}" if index > len(_SYNTH_NAMES_BN) else base
        base = _SYNTH_NAMES_EN[(index - 1) % len(_SYNTH_NAMES_EN)]
        return f"{base} {index}" if index > len(_SYNTH_NAMES_EN) else base
    if category == "KYC_IBAN":
        return f"DE89370400440532{index:06d}"
    return f"SYNTH_SEC_{index:04d}X9"

class EphemeralVault:
    """
    Zero-Knowledge Ephemeral Tokenization Vault.
    Maintains temporary in-RAM mappings between real sensitive values and cryptographic tokens.
    Data is never written to disk and is auto-flushed after TTL.
    """
    def __init__(self, default_ttl_seconds: int = 600):
        # session_id -> { "token_to_real": {}, "real_to_token": {}, "created_at": timestamp }
        self._vault: Dict[str, Dict[str, Any]] = {}
        self.default_ttl = default_ttl_seconds
        
    def create_session(self, session_id: str = None) -> str:
        sid = session_id or str(uuid.uuid4())
        self._vault[sid] = {
            "token_to_real": {},
            "real_to_token": {},
            "entity_metadata": {},
            "created_at": time.time()
        }
        return sid
        
    def cleanup_expired(self):
        """Purges sessions older than TTL from RAM."""
        now = time.time()
        expired = [sid for sid, data in self._vault.items() if now - data["created_at"] > self.default_ttl]
        for sid in expired:
            del self._vault[sid]

    def is_active_token(self, candidate: str) -> bool:
        """Returns True if candidate is a {{CIPHER_*}} token or an active Ghost Synthetic Twin in RAM."""
        if not candidate:
            return False
        if candidate.startswith("{{CIPHER_") and candidate.endswith("}}"):
            return True
        self.cleanup_expired()
        return any(candidate in s.get("token_to_real", {}) for s in self._vault.values())

    def active_tokens_spans(self, text: str) -> List[Tuple[int, int]]:
        """Finds all character spans [start, end) in text belonging to active tokens or Ghost Twins."""
        if not text:
            return []
        self.cleanup_expired()
        spans: List[Tuple[int, int]] = [(m.start(), m.end()) for m in re.finditer(r"\{\{CIPHER_[A-Z0-9_]+\}\}", text)]
        seen_tokens = set()
        for s in self._vault.values():
            for tok in s.get("token_to_real", {}).keys():
                if tok and tok not in seen_tokens and not tok.startswith("{{CIPHER_"):
                    seen_tokens.add(tok)
        for tok in sorted(seen_tokens, key=len, reverse=True):
            idx = text.find(tok)
            while idx != -1:
                spans.append((idx, idx + len(tok)))
                idx = text.find(tok, idx + len(tok))
        return spans

    def mask_text(
        self,
        text: str,
        entities: List[Dict[str, Any]],
        session_id: str,
        mode: str = "token",
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Replaces detected sensitive substrings with safe cryptographic tokens {{CIPHER_<CAT>_<N>}}
        or Format-Preserving Ghost Synthetic Twins when mode=='synthetic'.
        Records the inverse mapping for seamless de-masking.
        """
        self.cleanup_expired()
        if session_id not in self._vault:
            self.create_session(session_id)
            
        session_data = self._vault[session_id]
        use_synthetic = (mode or "token").strip().lower() in ("synthetic", "ghost")
        protected_spans = self.active_tokens_spans(text)
        
        # Normalize start and end positions for all entities before sorting
        valid_entities = []
        for e in entities:
            val = e.get("value", "")
            if not val or self.is_active_token(val):
                continue
            start = e.get("start", text.find(val))
            end = e.get("end", start + len(val) if start != -1 else -1)
            if start != -1 and not any(start < pe and end > ps for ps, pe in protected_spans):
                e_copy = dict(e)
                e_copy["start"] = start
                e_copy["end"] = end
                valid_entities.append(e_copy)

        # Sort entities strictly by ascending start position
        sorted_entities = sorted(valid_entities, key=lambda x: (x["start"], -x["end"]))
        non_overlapping = []
        last_end = -1
        for e in sorted_entities:
            if e["start"] >= last_end:
                non_overlapping.append(e)
                last_end = e["end"]
                
        # First pass: assign tokens or synthetic twins in forward order
        counter = len(session_data["token_to_real"]) + 1
        for e in non_overlapping:
            val = e["value"]
            category = e.get("category", "SECRET")
            if val not in session_data["real_to_token"]:
                token = (
                    _generate_synthetic_twin(val, category, counter)
                    if use_synthetic
                    else f"{{{{CIPHER_{category}_{counter}}}}}"
                )
                session_data["real_to_token"][val] = token
                session_data["token_to_real"][token] = val
                session_data["entity_metadata"][token] = {
                    "category": category,
                    "description": e.get("description", "Sensitive Secret"),
                    "confidence": e.get("confidence", 0.95),
                    "mode": "synthetic" if use_synthetic else "token",
                }
                counter += 1
            e["assigned_token"] = session_data["real_to_token"][val]

        # Second pass: replace from right to left so indices remain valid
        sanitized_text = text
        applied_maskings = []
        for e in reversed(non_overlapping):
            val = e["value"]
            category = e.get("category", "SECRET")
            token = e["assigned_token"]
            start = e["start"]
            end = e["end"]
            sanitized_text = sanitized_text[:start] + token + sanitized_text[end:]
            applied_maskings.append({
                "token": token,
                "original_preview": val[:3] + "..." + val[-2:] if len(val) > 6 else "***",
                "category": category,
                "description": e.get("description", "Sensitive Secret")
            })

        applied_maskings.reverse() # preserve natural forward order for logging
            
        return sanitized_text, applied_maskings

    def demask_text(self, text: str, session_id: str) -> str:
        """
        Substitutes all {{CIPHER_*}} tokens in the response text back with the real original values.
        """
        if session_id not in self._vault:
            return text
            
        session_data = self._vault[session_id]
        demasked = text
        for token, real_val in sorted(
            session_data["token_to_real"].items(), key=lambda kv: -len(kv[0])
        ):
            demasked = demasked.replace(token, real_val)
            
        return demasked

    def demask_any_session(self, text: str) -> Tuple[str, int]:
        """Restores {{CIPHER_*}} tokens or Ghost Synthetic Twins across active RAM sessions (latest first)."""
        self.cleanup_expired()
        demasked = text
        restored_count = 0
        for sid in reversed(list(self._vault.keys())):
            tmap = self._vault[sid].get("token_to_real", {})
            for token, real_val in sorted(tmap.items(), key=lambda kv: -len(kv[0])):
                if token and token in demasked:
                    demasked = demasked.replace(token, real_val)
                    restored_count += 1
        return demasked, restored_count

    def get_token_map(self, session_id: str) -> Dict[str, str]:
        """Returns the dictionary mapping tokens back to their real sensitive values for this session."""
        if session_id in self._vault:
            return dict(self._vault[session_id].get("token_to_real", {}))
        return {}

    def flush_session(self, session_id: str):
        """Immediately destroys the memory map for the session."""
        if session_id in self._vault:
            del self._vault[session_id]

# Global shared in-memory vault instance
vault_instance = EphemeralVault()

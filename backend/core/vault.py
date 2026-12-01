import time
import uuid
from typing import Dict, Any, List, Tuple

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

    def mask_text(self, text: str, entities: List[Dict[str, Any]], session_id: str) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Replaces detected sensitive substrings with safe cryptographic tokens {{CIPHER_<CAT>_<N>}}.
        Records the inverse mapping for seamless de-masking.
        """
        self.cleanup_expired()
        if session_id not in self._vault:
            self.create_session(session_id)
            
        session_data = self._vault[session_id]
        
        # Normalize start and end positions for all entities before sorting
        valid_entities = []
        for e in entities:
            val = e.get("value", "")
            if not val:
                continue
            start = e.get("start", text.find(val))
            end = e.get("end", start + len(val) if start != -1 else -1)
            if start != -1:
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
                
        # First pass: assign tokens in forward order (so earlier tokens get _1, _2, etc.)
        counter = len(session_data["token_to_real"]) + 1
        for e in non_overlapping:
            val = e["value"]
            category = e.get("category", "SECRET")
            if val not in session_data["real_to_token"]:
                token = f"{{{{CIPHER_{category}_{counter}}}}}"
                session_data["real_to_token"][val] = token
                session_data["token_to_real"][token] = val
                session_data["entity_metadata"][token] = {
                    "category": category,
                    "description": e.get("description", "Sensitive Secret"),
                    "confidence": e.get("confidence", 0.95)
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
        for token, real_val in session_data["token_to_real"].items():
            demasked = demasked.replace(token, real_val)
            
        return demasked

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

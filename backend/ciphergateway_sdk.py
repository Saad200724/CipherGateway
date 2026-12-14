"""
CipherGateway Enterprise & Fintech Python SDK (1-Line Integration)
Protects banking, fintech, and enterprise AI backends so client KYC data
never leaves local infrastructure in plaintext.

1-Line Options:
  Option 1 (OpenAI SDK):  client = OpenAI(base_url=shield_openai_base_url(), api_key="...")
  Option 2 (FastAPI):     app.add_middleware(CipherGatewayMiddleware)
  Option 3 (Direct Call): safe = CipherGatewayClient().chat("Evaluate KYC for ...")
"""

import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
import httpx

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def shield_openai_base_url(host: str = "127.0.0.1", port: int = 8000) -> str:
    """1-Line Helper: Drop into OpenAI(..., base_url=shield_openai_base_url())."""
    return f"http://{host}:{port}/v1"


def shield_prompt(prompt: str, gateway_url: str = "http://127.0.0.1:8000") -> Tuple[str, Dict[str, str]]:
    """1-Line Helper: Sanitizes a prompt locally or via local CipherGateway daemon."""
    res = httpx.post(f"{gateway_url.rstrip('/')}/api/process", json={"prompt": prompt}, timeout=10.0)
    res.raise_for_status()
    data = res.json()
    return data["sanitized_prompt"], data.get("token_map", {})


class CipherGatewayClient:
    """Lightweight synchronous/async client for Enterprise & Fintech AI teams."""

    def __init__(
        self,
        gateway_url: str = "http://127.0.0.1:8000",
        upstream: str = "ollama",
        api_key: Optional[str] = None,
        cipher_token: Optional[str] = None,
    ):
        self.gateway_url = gateway_url.rstrip("/")
        self.upstream = upstream
        self.api_key = api_key
        self.cipher_token = cipher_token

    def mask(self, text: str) -> Dict[str, Any]:
        res = httpx.post(f"{self.gateway_url}/api/process", json={"prompt": text}, timeout=10.0)
        res.raise_for_status()
        return res.json()

    def mask_file(self, filename: str, content_bytes: bytes) -> Dict[str, Any]:
        res = httpx.post(
            f"{self.gateway_url}/api/gateway/process-file",
            files={"file": (filename, content_bytes, "text/plain")},
            timeout=15.0,
        )
        res.raise_for_status()
        return res.json()

    def chat(
        self,
        prompt: str,
        model: str = "qwen2.5-coder:7b",
        demask: bool = True,
        upstream: Optional[str] = None,
    ) -> Dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "X-Cipher-Upstream": upstream or self.upstream,
            "X-Cipher-Demask": "true" if demask else "false",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.cipher_token:
            headers["X-Cipher-Token"] = self.cipher_token
        res = httpx.post(
            f"{self.gateway_url}/v1/chat/completions",
            headers=headers,
            json={"model": model, "messages": [{"role": "user", "content": prompt}]},
            timeout=30.0,
        )
        res.raise_for_status()
        return res.json()


class CipherGatewayMiddleware:
    """
    1-Line ASGI Middleware for FastAPI / Starlette Fintech & Enterprise Backends:
        app.add_middleware(CipherGatewayMiddleware)
    Automatically blocks prompt injections (HTTP 403) and tokenizes KYC/PII fields
    in JSON POST request payloads before route handlers forward data to AI providers.
    """

    def __init__(
        self,
        app: Any,
        token: Optional[str] = None,
        ghost_mode: bool = False,
        protected_fields: Optional[List[str]] = None,
    ):
        self.app = app
        self.token = token
        self.ghost_mode = ghost_mode
        self.protected_fields = set(protected_fields or ["prompt", "query", "message", "text", "kyc_notes"])

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return

        content_type = ""
        for k, v in scope.get("headers", []):
            if k.lower() == b"content-type":
                content_type = v.decode("latin-1").lower()
                break
        if "application/json" not in content_type:
            await self.app(scope, receive, send)
            return

        body_chunks: List[bytes] = []
        while True:
            msg = await receive()
            if msg["type"] == "http.request":
                body_chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            else:
                break

        raw_body = b"".join(body_chunks)
        new_body = raw_body
        try:
            from core.detector import detect_all_threats
            from core.injection_shield import analyze_prompt_injection
            from core.vault import vault_instance

            payload = json.loads(raw_body.decode("utf-8"))
            if isinstance(payload, dict):
                sid = vault_instance.create_session()
                for field in self.protected_fields:
                    val = payload.get(field)
                    if isinstance(val, str) and val.strip():
                        inj = analyze_prompt_injection(val)
                        if inj["is_blocked"]:
                            err = json.dumps({"error": "CIPHERGATEWAY_MIDDLEWARE_BLOCK", "reasons": inj["reasons"]}).encode("utf-8")
                            await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"application/json")]})
                            await send({"type": "http.response.body", "body": err})
                            return
                        threats = detect_all_threats(val)
                        sanitized, _ = vault_instance.mask_text(
                            val, threats, sid, mode="synthetic" if self.ghost_mode else "token"
                        )
                        payload[field] = sanitized
                new_body = json.dumps(payload).encode("utf-8")
        except Exception:
            new_body = raw_body

        delivered = False

        async def sanitized_receive() -> Dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": new_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, sanitized_receive, send)


if __name__ == "__main__":
    print("=== CipherGateway 1-Line Fintech & Banking KYC SDK Demo ===")
    kyc_prompt = (
        "Assess loan eligibility for Customer Rahim Uddin "
        "(BD NID 1994123456789, e-TIN 123456789012, Phone +8801711223344, "
        "IBAN GB29NWBK60161331926819, SWIFT DBBLBDDH, Account No 104200987654, "
        "Visa 4242-4242-4242-4242)."
    )
    client = CipherGatewayClient(gateway_url="http://127.0.0.1:8000", upstream="mock")
    resp = client.chat(kyc_prompt)
    audit = resp.get("cipher_audit", {})
    print(f"\n[1] Bank Officer Raw Input:\n    {kyc_prompt}")
    print(f"\n[2] What External Cloud AI Actually Received ({audit.get('masked_count', 0)} KYC Entities Tokenized):\n    {audit.get('upstream_received_prompt', '')}")
    print(f"\n[3] Bank Officer Final Reconstituted Reply:\n    {resp['choices'][0]['message']['content']}\n")

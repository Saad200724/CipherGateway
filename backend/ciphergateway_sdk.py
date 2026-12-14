"""
CipherGateway Enterprise & Fintech Python SDK (1-Line Integration)
Protects banking, fintech, and enterprise AI backends so client KYC data
never leaves local infrastructure in plaintext.

1-Line Options:
  Option 1 (OpenAI SDK):  client = OpenAI(base_url=shield_openai_base_url(), api_key="...")
  Option 2 (FastAPI):     app.add_middleware(CipherGatewayMiddleware)
  Option 3 (Direct Call): safe = CipherGatewayClient().chat("Evaluate KYC for ...")
"""

import asyncio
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


def _sanitize_middleware_text(val: str, sid: str, mode: str) -> Tuple[Optional[List[str]], str]:
    """Runs synchronous prompt injection check + DLP detection + RAM masking."""
    from core.detector import detect_all_threats
    from core.injection_shield import analyze_prompt_injection
    from core.vault import vault_instance

    inj = analyze_prompt_injection(val)
    if not isinstance(inj, dict) or "is_blocked" not in inj:
        raise ValueError("Invalid injection analysis output")
    if inj["is_blocked"]:
        return list(inj.get("reasons") or ["Blocked by CipherGateway"]), val
    threats = detect_all_threats(val)
    if not isinstance(threats, list):
        raise ValueError("Invalid DLP threat result")
    sanitized, _ = vault_instance.mask_text(val, threats, sid, mode=mode)
    if not isinstance(sanitized, str):
        raise ValueError("Invalid vault sanitized string")
    return None, sanitized


class CipherGatewayMiddleware:
    """
    1-Line ASGI Middleware for FastAPI / Starlette Fintech & Enterprise Backends:
        app.add_middleware(CipherGatewayMiddleware)
    Buffers full request body, enforces strict Fail-Closed sanitization (HTTP 403 on
    injection, timeout, error, or null result), recalculates Content-Length, and never
    forwards raw unmasked payloads downstream.
    """

    def __init__(
        self,
        app: Any,
        token: Optional[str] = None,
        ghost_mode: bool = False,
        protected_fields: Optional[List[str]] = None,
        timeout_sec: float = 4.0,
    ):
        self.app = app
        self.token = token
        self.ghost_mode = ghost_mode
        self.protected_fields = set(protected_fields or ["prompt", "query", "message", "text", "kyc_notes"])
        self.timeout_sec = timeout_sec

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

        async def _send_403(err_code: str, message: str, extra: Optional[Dict[str, Any]] = None) -> None:
            payload = {"error": err_code, "message": message}
            if extra:
                payload.update(extra)
            err_bytes = json.dumps(payload).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(err_bytes)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": err_bytes})

        def _process_buffered_json() -> Tuple[Optional[List[str]], bytes]:
            from core.vault import vault_instance

            if not raw_body:
                return None, raw_body
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                return None, raw_body
            sid = vault_instance.create_session()
            mode = "synthetic" if self.ghost_mode else "token"
            for field in self.protected_fields:
                val = payload.get(field)
                if isinstance(val, str) and val.strip():
                    blocked_reasons, sanitized = _sanitize_middleware_text(val, sid, mode)
                    if blocked_reasons is not None:
                        return blocked_reasons, b""
                    if not isinstance(sanitized, str):
                        raise ValueError("Sanitization returned null/non-string")
                    payload[field] = sanitized
            return None, json.dumps(payload).encode("utf-8")

        try:
            blocked_reasons, new_body = await asyncio.wait_for(
                asyncio.to_thread(_process_buffered_json),
                timeout=self.timeout_sec,
            )
        except Exception as exc:
            await _send_403(
                "CIPHERGATEWAY_FAIL_CLOSED_BLOCK",
                f"HTTP 403 Blocked by CipherGateway: Middleware sanitization failed or timed out ({type(exc).__name__})",
            )
            return

        if blocked_reasons is not None:
            await _send_403(
                "CIPHERGATEWAY_MIDDLEWARE_BLOCK",
                "HTTP 403 Blocked by CipherGateway: Prompt injection detected",
                {"reasons": blocked_reasons},
            )
            return

        if not isinstance(new_body, (bytes, bytearray)):
            await _send_403(
                "CIPHERGATEWAY_FAIL_CLOSED_BLOCK",
                "HTTP 403 Blocked by CipherGateway: Invalid buffered body",
            )
            return

        new_headers = [
            (k, v) for (k, v) in scope.get("headers", []) if k.lower() != b"content-length"
        ]
        new_headers.append((b"content-length", str(len(new_body)).encode("ascii")))
        mutated_scope = {**scope, "headers": new_headers}

        delivered = False

        async def sanitized_receive() -> Dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(new_body), "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(mutated_scope, sanitized_receive, send)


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

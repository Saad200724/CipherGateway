import json
import os
import time
from typing import Dict, Any, List, Optional
import httpx
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .detector import detect_all_threats
from .injection_shield import analyze_prompt_injection
from .vault import vault_instance
from .telemetry import telemetry_hub

proxy_router = APIRouter()

OLLAMA_BASE = "http://127.0.0.1:11434"
OLLAMA_UPSTREAM = f"{OLLAMA_BASE}/v1"
OPENAI_UPSTREAM = "https://api.openai.com/v1"

PROVIDER_UPSTREAMS: Dict[str, tuple] = {
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"),
    "openai": ("https://api.openai.com/v1", "gpt-4o-mini"),
    "groq": ("https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    "openrouter": ("https://openrouter.ai/api/v1", "openai/gpt-4o-mini"),
}


class InterceptRequest(BaseModel):
    prompt: str = Field(..., description="Prompt or text to analyze and sanitize")
    session_id: Optional[str] = Field(None, description="Optional session tracking ID")
    upstream_target: Optional[str] = Field("vault_only", description="Upstream LLM provider ('vault_only', 'ollama', 'gemini', 'openai', 'groq', 'openrouter', or 'mock')")
    model: Optional[str] = Field("qwen2.5-coder:7b", description="Model name to run")
    mask_mode: Optional[str] = Field("token", description="Masking mode: 'token' or 'synthetic'")
    api_key: Optional[str] = Field(None, description="Optional RAM-only upstream API key (never logged)")


class InterceptResponse(BaseModel):
    session_id: str
    original_prompt: str
    sanitized_prompt: str
    detected_threats: List[Dict[str, Any]]
    masking_count: int
    threat_level: str
    risk_score: float
    raw_ai_response: Optional[str] = None
    demasked_response: Optional[str] = None
    latency_ms: float
    status: str


async def _resolve_ollama_model(preferred: str) -> str:
    """
    Queries local Ollama tags with a fast 0.3s timeout and falls back to the first
    installed local model if the requested model is absent (offline resilience).
    """
    try:
        async with httpx.AsyncClient(timeout=0.3) as client:
            res = await client.get(f"{OLLAMA_BASE}/api/tags")
            if res.status_code == 200:
                models = [m.get("name", "") for m in res.json().get("models", []) if m.get("name")]
                if models:
                    if preferred in models:
                        return preferred
                    return models[0]
    except Exception:
        pass
    return preferred


def _resolve_upstream_url(upstream_hdr: str) -> str:
    val = (upstream_hdr or "ollama").strip()
    low = val.lower()
    if low == "mock":
        return "mock"
    if low == "ollama":
        return OLLAMA_UPSTREAM
    if low in PROVIDER_UPSTREAMS:
        return PROVIDER_UPSTREAMS[low][0]
    if val.startswith("http://") or val.startswith("https://"):
        return val.rstrip("/")
    return OLLAMA_UPSTREAM


@proxy_router.post("/api/gateway/intercept", response_model=InterceptResponse)
async def intercept_inspect(payload: InterceptRequest):
    """
    Dedicated Interactive Inspector Endpoint for Judges & Testing.
    Returns all 4 stages:
      1. Original Prompt
      2. Sanitized Masked Prompt
      3. Raw AI Response (containing tokens)
      4. De-masked Output delivered safely
    """
    start_time = time.time()
    session_id = payload.session_id or vault_instance.create_session()
    raw_text = payload.prompt

    injection_analysis = analyze_prompt_injection(raw_text)
    if injection_analysis["is_blocked"]:
        latency_ms = (time.time() - start_time) * 1000
        await telemetry_hub.record_event(
            event_type="INJECTION_BLOCKED",
            details={
                "risk_score": injection_analysis["risk_score"],
                "reasons": injection_analysis["reasons"],
                "prompt_preview": raw_text[:80],
            },
            latency_ms=latency_ms,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "CIPHERGATEWAY_INJECTION_SHIELD_TRIGGERED",
                "message": "Critical adversarial prompt injection or jailbreak payload detected.",
                "risk_score": injection_analysis["risk_score"],
                "reasons": injection_analysis["reasons"],
                "latency_ms": round(latency_ms, 2),
            },
        )

    all_threats = detect_all_threats(raw_text)
    sanitized_prompt, applied_maskings = vault_instance.mask_text(
        raw_text, all_threats, session_id, mode=payload.mask_mode or "token"
    )

    telemetry_hub.record_wiretap(
        channel=f"INTERCEPT -> {payload.upstream_target}",
        sanitized_payload=sanitized_prompt,
        metadata={"mask_count": len(applied_maskings), "session_id": session_id[:8]},
    )

    if applied_maskings:
        event_type = (
            "HIGH_ENTROPY_INTERCEPTED"
            if any(m["category"] == "HIGH_ENTROPY_SECRET" for m in applied_maskings)
            else "PII_MASKED"
        )
        await telemetry_hub.record_event(
            event_type=event_type,
            details={
                "mask_count": len(applied_maskings),
                "tokens": [m["token"] for m in applied_maskings],
                "threats": [m["description"] for m in applied_maskings],
            },
            latency_ms=(time.time() - start_time) * 1000,
        )

    raw_ai_response = ""
    target = (payload.upstream_target or "vault_only").strip().lower()
    if target in PROVIDER_UPSTREAMS:
        base_url, default_model = PROVIDER_UPSTREAMS[target]
        req_model = (payload.model or "").strip()
        chosen_model = default_model if (not req_model or req_model == "qwen2.5-coder:7b") else req_model
        key = (payload.api_key or "").strip() or os.environ.get(f"{target.upper()}_API_KEY", "")
        if not key:
            raw_ai_response = (
                f"[API Key Required] Enter your {target.upper()} API key (held strictly in RAM), "
                f"or use Vault Copy Mode to paste the sanitized prompt directly into ChatGPT / Gemini / Claude."
            )
        else:
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    res = await client.post(
                        f"{base_url}/chat/completions",
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": f"Bearer {key}",
                        },
                        json={
                            "model": chosen_model,
                            "messages": [{"role": "user", "content": sanitized_prompt}],
                            "temperature": 0.3,
                        },
                    )
                    if res.status_code == 200:
                        data = res.json()
                        raw_ai_response = data["choices"][0]["message"]["content"]
                    else:
                        raw_ai_response = f"[{target.upper()} HTTP {res.status_code}]: {res.text[:240]}"
            except Exception as exc:
                raw_ai_response = f"[{target.upper()} Network Error]: {str(exc)[:180]}"
    elif target == "ollama":
        resolved_model = await _resolve_ollama_model(payload.model or "qwen2.5-coder:7b")
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                res = await client.post(
                    f"{OLLAMA_UPSTREAM}/chat/completions",
                    json={
                        "model": resolved_model,
                        "messages": [{"role": "user", "content": sanitized_prompt}],
                        "temperature": 0.3,
                    },
                )
                if res.status_code == 200:
                    data = res.json()
                    raw_ai_response = data["choices"][0]["message"]["content"]
                else:
                    raw_ai_response = f"[Local Ollama Gateway Status {res.status_code}]: {res.text[:180]}"
        except Exception:
            raw_ai_response = (
                "[Local Vault Ready] Ollama (:11434) is offline — your sanitized prompt is ready to copy, "
                "or select Gemini / OpenAI / Groq with an API key."
            )
    elif target == "mock":
        tokens_seen = [m["token"] for m in applied_maskings]
        tokens_str = ", ".join(tokens_seen) if tokens_seen else "no sensitive tokens"
        raw_ai_response = f"Upstream verification processed sanitized payload: [{tokens_str}]. Cloud never saw raw values."
    else:
        raw_ai_response = (
            "[Vault Shielded in RAM] Safe prompt ready to copy & paste into ChatGPT, Gemini, or Claude. "
            "Paste the AI reply back into De-Mask to restore real values locally."
        )

    demasked_response = vault_instance.demask_text(raw_ai_response, session_id)
    total_latency_ms = (time.time() - start_time) * 1000

    return InterceptResponse(
        session_id=session_id,
        original_prompt=raw_text,
        sanitized_prompt=sanitized_prompt,
        detected_threats=all_threats,
        masking_count=len(applied_maskings),
        threat_level=injection_analysis["threat_level"],
        risk_score=injection_analysis["risk_score"],
        raw_ai_response=raw_ai_response,
        demasked_response=demasked_response,
        latency_ms=round(total_latency_ms, 2),
        status="SECURED",
    )


@proxy_router.post("/v1/chat/completions")
async def standard_openai_proxy(request: Request):
    """
    1-Line Enterprise & Fintech Drop-in OpenAI-Compatible Reverse Proxy.
    Supports:
      - X-Cipher-Upstream: 'ollama' (default), 'openai', 'mock', or custom https://.../v1 URL
      - X-Cipher-Demask: 'true' (default) or 'false'
      - Authorization header forwarding for cloud LLM APIs
    """
    start_time = time.time()
    body = await request.json()
    messages = body.get("messages", [])
    session_id = request.headers.get("x-cipher-session") or vault_instance.create_session()
    upstream_mode = _resolve_upstream_url(request.headers.get("x-cipher-upstream", "ollama"))
    mask_mode = request.headers.get("x-cipher-mask-mode", body.get("mask_mode", "token"))
    should_demask = request.headers.get("x-cipher-demask", "true").lower() != "false"

    modified_messages = []
    total_masked = 0
    outbound_preview_parts: List[str] = []

    for msg in messages:
        if msg.get("role") == "user":
            raw_content = msg.get("content", "")
            if isinstance(raw_content, list):
                new_parts = []
                for part in raw_content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        txt = part.get("text", "")
                        inj = analyze_prompt_injection(txt)
                        if inj["is_blocked"]:
                            latency_ms = (time.time() - start_time) * 1000
                            await telemetry_hub.record_event("INJECTION_BLOCKED", {"risk_score": inj["risk_score"]}, latency_ms)
                            return Response(
                                status_code=403,
                                content=json.dumps({"error": "CIPHERGATEWAY_BLOCK: Injection Attack Blocked", "reasons": inj["reasons"]}),
                                media_type="application/json",
                            )
                        threats = detect_all_threats(txt)
                        sanitized_txt, applied = vault_instance.mask_text(txt, threats, session_id, mode=mask_mode)
                        total_masked += len(applied)
                        outbound_preview_parts.append(sanitized_txt)
                        new_parts.append({**part, "text": sanitized_txt})
                    else:
                        new_parts.append(part)
                modified_messages.append({**msg, "content": new_parts})
            else:
                txt = str(raw_content or "")
                inj = analyze_prompt_injection(txt)
                if inj["is_blocked"]:
                    latency_ms = (time.time() - start_time) * 1000
                    await telemetry_hub.record_event("INJECTION_BLOCKED", {"risk_score": inj["risk_score"]}, latency_ms)
                    return Response(
                        status_code=403,
                        content=json.dumps({"error": "CIPHERGATEWAY_BLOCK: Injection Attack Blocked", "reasons": inj["reasons"]}),
                        media_type="application/json",
                    )
                threats = detect_all_threats(txt)
                sanitized_content, applied = vault_instance.mask_text(txt, threats, session_id, mode=mask_mode)
                total_masked += len(applied)
                outbound_preview_parts.append(sanitized_content)
                modified_messages.append({**msg, "content": sanitized_content})
        else:
            modified_messages.append(msg)

    body["messages"] = modified_messages
    outbound_summary = "\n".join(outbound_preview_parts)

    telemetry_hub.record_wiretap(
        channel=f"OPENAI_PROXY -> {upstream_mode}",
        sanitized_payload=outbound_summary,
        metadata={"mask_count": total_masked, "model": body.get("model", "auto"), "session_id": session_id[:8]},
    )

    if total_masked > 0:
        await telemetry_hub.record_event(
            event_type="PII_MASKED",
            details={"mask_count": total_masked, "model": body.get("model", "auto"), "channel": "OPENAI_PROXY"},
            latency_ms=(time.time() - start_time) * 1000,
        )

    # Deterministic offline OpenAI-compatible mock mode (useful for Fintech KYC demos without cloud API keys)
    if upstream_mode == "mock":
        token_list = list(vault_instance.get_token_map(session_id).keys())
        raw_reply = (
            f"Fintech Risk & Compliance Assessment complete. Verified sanitized entities "
            f"[{', '.join(token_list) if token_list else 'none'}] under Zero-Trust policy. "
            f"KYC onboarding recommendation: APPROVED FOR VERIFICATION."
        )
        final_reply = vault_instance.demask_text(raw_reply, session_id) if should_demask else raw_reply
        data = {
            "id": f"chatcmpl-cipher-{session_id[:8]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": body.get("model", "cipher-mock-v1"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": final_reply},
                    "finish_reason": "stop",
                }
            ],
            "cipher_audit": {
                "upstream": "mock",
                "masked_count": total_masked,
                "upstream_received_prompt": outbound_summary,
                "raw_upstream_reply": raw_reply,
            },
        }
        return Response(
            status_code=200,
            content=json.dumps(data),
            media_type="application/json",
            headers={
                "X-Cipher-Session": session_id,
                "X-Cipher-Masked-Count": str(total_masked),
                "X-Cipher-Status": "SECURED",
            },
        )

    if upstream_mode == OLLAMA_UPSTREAM:
        body["model"] = await _resolve_ollama_model(body.get("model", "qwen2.5-coder:7b"))

    forward_headers = {"Content-Type": "application/json"}
    auth_hdr = request.headers.get("authorization")
    if auth_hdr:
        forward_headers["Authorization"] = auth_hdr

    upstream_url = f"{upstream_mode}/chat/completions"
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(upstream_url, json=body, headers=forward_headers)
            data = resp.json()

            if should_demask and "choices" in data:
                for choice in data["choices"]:
                    if "message" in choice and "content" in choice["message"]:
                        choice["message"]["content"] = vault_instance.demask_text(
                            choice["message"]["content"], session_id
                        )

            latency_ms = (time.time() - start_time) * 1000
            await telemetry_hub.record_event(
                event_type="PROXY_FORWARD_SUCCESS",
                details={"model": body.get("model", "auto"), "shielded": total_masked > 0},
                latency_ms=latency_ms,
            )
            return Response(
                status_code=resp.status_code,
                content=json.dumps(data),
                media_type="application/json",
                headers={
                    "X-Cipher-Session": session_id,
                    "X-Cipher-Masked-Count": str(total_masked),
                    "X-Cipher-Status": "SECURED",
                },
            )
    except Exception as e:
        return Response(
            status_code=502,
            content=json.dumps({"error": f"Upstream LLM Unreachable: {str(e)}"}),
            media_type="application/json",
        )

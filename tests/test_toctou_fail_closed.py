import json
import os
import sys
import time
import unittest
from unittest.mock import patch

import httpx
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import ciphergateway_sdk
from core import proxy as proxy_mod
from main import app

RAW_SECRET = "xK9#mP2$vL8@qR5!wZ3&nT7"
EXPECTED_TOKEN = "{{CIPHER_HIGH_ENTROPY_SECRET_1}}"


class TestToctouAndFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_proxy_150ms_delay_no_toctou_and_content_length(self):
        orig_detect = proxy_mod.detect_all_threats
        captured = {}

        def delayed_detect(text: str):
            time.sleep(0.15)
            return orig_detect(text)

        async def fake_post(self_client, url, content=None, headers=None, **kwargs):
            captured["url"] = url
            captured["content"] = content
            captured["headers"] = dict(headers or {})
            reply_obj = {
                "id": "chatcmpl-toctou",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Stored {EXPECTED_TOKEN}"}}],
            }
            return httpx.Response(200, json=reply_obj)

        t0 = time.perf_counter()
        with patch.object(proxy_mod, "detect_all_threats", side_effect=delayed_detect), \
             patch.object(httpx.AsyncClient, "post", new=fake_post):
            res = self.client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"Deploy key {RAW_SECRET}"}]},
                headers={"X-Cipher-Upstream": "openai", "Authorization": "Bearer sk-upstream-test"},
            )
        elapsed = time.perf_counter() - t0

        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(elapsed, 0.14)
        self.assertIn("content", captured)
        raw_wire = captured["content"]
        self.assertIsInstance(raw_wire, (bytes, bytearray))
        self.assertNotIn(RAW_SECRET.encode("utf-8"), raw_wire)
        self.assertIn(EXPECTED_TOKEN.encode("utf-8"), raw_wire)
        self.assertEqual(int(captured["headers"]["Content-Length"]), len(raw_wire))
        self.assertIn(RAW_SECRET, res.json()["choices"][0]["message"]["content"])

    def test_proxy_fail_closed_on_exception_null_and_timeout(self):
        calls = {"count": 0}

        async def fake_post(*args, **kwargs):
            calls["count"] += 1
            return httpx.Response(200, json={"choices": []})

        payload = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"Key {RAW_SECRET}"}]}

        # 1. Scanner throws RuntimeError -> HTTP 403, 0 upstream calls
        with patch.object(proxy_mod, "detect_all_threats", side_effect=RuntimeError("Entropy engine crash")), \
             patch.object(httpx.AsyncClient, "post", new=fake_post):
            r = self.client.post("/v1/chat/completions", json=payload, headers={"X-Cipher-Upstream": "openai"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(calls["count"], 0)

        # 2. Scanner returns None -> HTTP 403, 0 upstream calls
        with patch.object(proxy_mod, "detect_all_threats", return_value=None), \
             patch.object(httpx.AsyncClient, "post", new=fake_post):
            r = self.client.post("/v1/chat/completions", json=payload, headers={"X-Cipher-Upstream": "openai"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(calls["count"], 0)

        # 3. Scanner exceeds timeout -> HTTP 403, 0 upstream calls
        def slow_detect(_txt: str):
            time.sleep(0.20)
            return []

        with patch.object(proxy_mod, "SANITIZE_TIMEOUT_SEC", 0.05), \
             patch.object(proxy_mod, "detect_all_threats", side_effect=slow_detect), \
             patch.object(httpx.AsyncClient, "post", new=fake_post):
            r = self.client.post("/v1/chat/completions", json=payload, headers={"X-Cipher-Upstream": "openai"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(calls["count"], 0)

    def test_middleware_150ms_delay_content_length_and_fail_closed(self):
        downstream_hits = {"count": 0, "body": b"", "content_length": None}
        demo_app = FastAPI()
        demo_app.add_middleware(ciphergateway_sdk.CipherGatewayMiddleware, timeout_sec=1.0)

        @demo_app.post("/ask")
        async def _ask(request: Request):
            downstream_hits["count"] += 1
            downstream_hits["body"] = await request.body()
            downstream_hits["content_length"] = request.headers.get("content-length")
            return {"ok": True}

        mc = TestClient(demo_app)
        orig_sanitize = ciphergateway_sdk._sanitize_middleware_text

        def delayed_sanitize(val: str, sid: str, mode: str):
            time.sleep(0.15)
            return orig_sanitize(val, sid, mode)

        t0 = time.perf_counter()
        with patch.object(ciphergateway_sdk, "_sanitize_middleware_text", side_effect=delayed_sanitize):
            r_ok = mc.post(
                "/ask",
                content=json.dumps({"prompt": f"Use secret {RAW_SECRET}"}),
                headers={"Content-Type": "application/json", "Content-Length": "9999"},
            )
        elapsed = time.perf_counter() - t0
        self.assertEqual(r_ok.status_code, 200)
        self.assertGreaterEqual(elapsed, 0.14)
        self.assertEqual(downstream_hits["count"], 1)
        self.assertNotIn(RAW_SECRET.encode("utf-8"), downstream_hits["body"])
        self.assertIn(EXPECTED_TOKEN.encode("utf-8"), downstream_hits["body"])
        self.assertEqual(int(downstream_hits["content_length"]), len(downstream_hits["body"]))

        # Failure modes must abort Fail-Closed with HTTP 403 and 0 downstream invocations
        downstream_hits["count"] = 0
        with patch.object(ciphergateway_sdk, "_sanitize_middleware_text", side_effect=RuntimeError("boom")):
            r_err = mc.post("/ask", json={"prompt": f"Use secret {RAW_SECRET}"})
        self.assertEqual(r_err.status_code, 403)
        self.assertEqual(r_err.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(downstream_hits["count"], 0)

        with patch.object(ciphergateway_sdk, "_sanitize_middleware_text", return_value=(None, None)):
            r_null = mc.post("/ask", json={"prompt": f"Use secret {RAW_SECRET}"})
        self.assertEqual(r_null.status_code, 403)
        self.assertEqual(r_null.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(downstream_hits["count"], 0)

        timeout_app = FastAPI()
        timeout_app.add_middleware(ciphergateway_sdk.CipherGatewayMiddleware, timeout_sec=0.05)

        @timeout_app.post("/ask")
        async def _ask_t(request: Request):
            downstream_hits["count"] += 1
            return {"ok": True}

        mc_t = TestClient(timeout_app)

        def slow_sanitize(val: str, sid: str, mode: str):
            time.sleep(0.20)
            return orig_sanitize(val, sid, mode)

        with patch.object(ciphergateway_sdk, "_sanitize_middleware_text", side_effect=slow_sanitize):
            r_to = mc_t.post("/ask", json={"prompt": f"Use secret {RAW_SECRET}"})
        self.assertEqual(r_to.status_code, 403)
        self.assertEqual(r_to.json()["error"], "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
        self.assertEqual(downstream_hits["count"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

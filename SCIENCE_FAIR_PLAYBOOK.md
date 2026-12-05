# CipherGateway — National Science Fest Winning Playbook

> **Tagline:** *"HTTPS for AI — Zero-Trust Cognitive & Optical Firewall before your data ever leaves your device."*

---

## 1. The 45-Second Judge Hook
*"Every day, developers, doctors, and bankers paste `.env` keys, patient NIDs, and credit card screenshots into ChatGPT or Gemini. Once that prompt leaves the device, it enters third-party cloud logs and training pipelines forever. **CipherGateway** sits between the user and any AI across **Windows, Android, Chrome, and Enterprise APIs** — intercepting sensitive text in **0.11 ms** and black-boxing credit cards or secrets in images **100% on-device in RAM**, without ever writing sensitive data to disk."*

---

## 2. Verified Benchmark Metrics (Show Judges!)
Measured on local hardware via `backend/benchmark.py`:
- **Text Threat Detection (68 cases):** **100.0% Precision**, **100.0% Recall**, **100.0% F1-Score** (`TP=53, FN=0, FP=0`)
- **Clean Baseline False Positive Rate:** **0.0%** (`12/12` normal prompts untouched)
- **Prompt Injection / Jailbreak Recall:** **100.0%** (`FP=0`)
- **RAM Vault Tokenize + De-mask Round-Trip:** **48/48 (100%)**
- **Text Processing Latency:** **0.11 ms (P50)** / **0.309 ms (P95)**
- **Vision Pipeline (Warm On-Device ONNX OCR):** Redacts credit card PANs, expiry dates, `.env` secrets, DB URIs, IPs, emails, and BD NIDs with **0 false positives** on clean presentation slides.

---

## 3. 3-Minute Live Booth Demo Script

1. **Part A — Windows Native App (`CipherGateway-Shield-Windows.exe`) — 60s**
   - Open the native Obsidian Desktop App (`Guard` tab) and point out the **Always-on-Top Floating HUD**.
   - Copy Prompt `[2]` from `demo_kit/sample_prompts.txt` (BD NID + Phone + Card + OpenAI Key + Postgres URI).
   - Paste into the **Live Inspector** (or run via `/v1/chat/completions` with `X-Cipher-Upstream: mock` — works **even with zero Wi-Fi**!):
     - Show the **Sanitized Outbound Payload** (`{{CIPHER_PII_BD_NID_1}}`, `{{CIPHER_CREDENTIAL_OPENAI_2}}`).
     - Show the **De-masked Final Response** restored locally in RAM.
   - Paste Prompt `[3]` (Jailbreak attack) -> Instant **HTTP 403 `BLOCKED_INJECTION`**.

2. **Part B — Optical Vision Firewall — 60s**
   - Drag/open `demo_kit/sample_dark_card.png` and `demo_kit/sample_env_screenshot.png` in **Vision & Files**:
     - Instant black-box redaction of PAN, API key, DB URI, Internal IP, Email, and NID.
   - Open `demo_kit/sample_clean_slide.png`:
     - **0 regions redacted** -> proves zero false positives on normal diagrams/slides.

3. **Part C — Android Zero-Effort Protection (`CipherGateway-Shield-Android-debug.apk`) — 60s**
   - Show the **Auto-Photo Storage Access / `AutoImageSentinel`**:
     - Even if a user **forgets** to open CipherGateway before uploading a card photo to Gemini/ChatGPT, `AutoImageSentinel` catches new screenshots/images in `Pictures`/`Screenshots`/`Download` and black-boxes sensitive regions **in-place** before any browser or AI app can upload them.

---

## 4. Top 10 Tough Judge Questions & Answers

1. **Q: How is this different from ChatGPT Enterprise or Copilot privacy toggles?**
   *A:* Enterprise toggles still send your raw secrets to the vendor's servers and only promise not to train on them. CipherGateway strips secrets **before** the packet leaves your device, so the cloud never sees them at all.
2. **Q: Why use Shannon Entropy alongside Regex?**
   *A:* Regex only catches known key prefixes (`sk-proj-`, `AIza`). Custom internal tokens or unknown secrets have high randomness—Shannon Entropy ($H(X) = -\sum p_i \log_2 p_i$) catches high-entropy secrets (`> 4.2 bits/char`) regardless of prefix.
3. **Q: How do you avoid false positives on normal numbers vs Credit Cards / BD NIDs?**
   *A:* Deterministic checksum & structural validation: Credit cards must pass **Luhn Mod-10** (`verify_luhn`), and Bangladeshi NIDs/phones pass strict length/prefix rules (`10/13/17` digits, `01[3-9]` mobile prefix).
4. **Q: Does CipherGateway store user secrets in a database or log file?**
   *A:* No. The `EphemeralVault` lives strictly in volatile **RAM** with short-lived session TTL and a one-click **WIPE RAM** panic button.
5. **Q: What if someone tries to bypass the filter using Base64 encoding?**
   *A:* Our detector decodes suspicious Base64 blobs in-flight and recursively scans the decoded payload for keys, PII, and injections.
6. **Q: How does Vision OCR handle tilted or dark metallic credit cards?**
   *A:* Windows uses RapidOCR (ONNX) with automatic multi-angle deskew (`-30° / 0° / +30°`), oriented polygon `cv2.fillPoly` masking, and Sobel edge PAN-band detection. Android uses a 2-pass ML Kit OCR pipeline with a `1.75x` high-contrast grayscale pass for embossed cards.
7. **Q: What happens if the venue or user has no internet?**
   *A:* All DLP, Entropy, Injection, Vision OCR, and `X-Cipher-Upstream: mock` proxy pipelines run **100% offline locally**, and can also forward to local **Ollama** models.
8. **Q: What if an Android user forgets to share their screenshot to CipherGateway?**
   *A:* `AutoImageSentinel` monitors `MediaStore` + `Pictures`/`Screenshots`/`Download` directories in the background and redacts sensitive images **in-place** before ChatGPT/Gemini/Chrome can upload them.
9. **Q: What is the performance overhead?**
   *A:* `0.11 ms` median (`0.309 ms` P95) for text prompts—imperceptible compared to LLM network latency (`500–2000 ms`).
10. **Q: Can companies integrate this without rewriting their AI apps?**
    *A:* Yes—it exposes a drop-in OpenAI-compatible `/v1/chat/completions` proxy (`http://127.0.0.1:8000/v1` on Desktop, `:8080/v1` on Android).

---

## 5. Pre-Fair Venue Checklist
- [ ] Run `backend\venv\Scripts\python.exe tests\test_gateway.py` and `tests\test_api_e2e.py` (all pass).
- [ ] Test `CipherGateway-Shield-Windows.exe` offline with `demo_kit/sample_prompts.txt` and `demo_kit/*.png`.
- [ ] On your physical Android phone, install `CipherGateway-Shield-Android-debug.apk`, enable **AI Sentinel**, **HUD Overlay**, **Auto-Photo Storage Access**, and disable Battery Optimization for CipherGateway.
- [ ] Keep `demo_kit/` open on Desktop for instant drag-and-drop during judging.

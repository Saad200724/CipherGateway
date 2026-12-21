# CipherGateway Shield
**Zero-Trust Cognitive DLP & In-Memory Optical Privacy Gateway for Generative AI**

CipherGateway Shield sits between the user's browser and public/enterprise LLMs (ChatGPT, Google Gemini, or any OpenAI-compatible endpoint). Sensitive credentials, financial cards, national IDs, contextual secrets, and visual card data are masked or optically black-boxed **in RAM** before any packet leaves the local machine—while optionally restoring tokens locally in the user's browser.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Browser["Browser Layer (Chrome MV3 Extension & SDK)"]
        U["User Input / Uploads\n(ChatGPT, Gemini, .env/.csv/.log/.json)"] --> CS["content.js / 1-Line Python SDK\n(Text, Files, Images, Screenshots)"]
        CS <--> BG["background.js Service Worker\n(CSP/PNA-Exempt Local Bridge)"]
        CS -. "Optional 2-Way De-mask\n🔒[Vault] Badge" .-> UI["AI Response View\n(User Bubble Stays Tokenized)"]
    end

    subgraph EdgeNode["Local In-Memory FastAPI Node (127.0.0.1:8000)"]
        BG <--> GW["Inspection Pipeline\n(/api/process, /process-file, /v1/chat/completions)"]
        GW --> S1["1. Adversarial Injection Shield\n(Overrides, Zero-Width, Base64, Delimiters)"]
        GW --> S2["2. Deterministic + Fintech KYC DLP\n(Luhn Cards, IBAN Mod-97, SWIFT, BD NID/e-TIN/Phone, API Keys)"]
        GW --> S3["3. Contextual NLP NER\n(Passphrases, CVV/PIN, Names, PHI, RFC1918 IPs)"]
        GW --> S4["4. Shannon Entropy Radar\n(H >= 3.65/3.85 Secret Tokens)"]
        GW --> S5["5. In-Memory Vision & Screenshot DLP\n(RapidOCR ONNX + Screenshot Secret/PII/IP + Sobel PAN + NCII)"]
        GW <--> V[("Ephemeral RAM Token Vault\nZero Disk Writes · Auto-TTL")]
        GW --> WS["SOC Telemetry · Live Wiretap · SHA-256 Audit Chain\n(/ws/telemetry · /wiretap · /audit-export)"]
    end

    Browser -- "Only {{CIPHER_*}} Tokens & Black-Boxed PNGs" --> LLM["Upstream AI\n(ChatGPT / Gemini / OpenAI / Offline Ollama)"]
```

---

## Measured Benchmark Performance (`backend/benchmark.py`)

Evaluated locally on our curated **88-case benchmark suite** (`backend/benchmark.py`: 82 labeled text cases across credentials, cards, EN + বাংলা (`০-৯`) + Banglish PII, Fintech KYC, NLP, entropy, obfuscated injections, and 18 clean negative baselines including normal URLs, file paths & support emails + 6 vision/PDF scenarios):

| Metric | Measured Result | Scope / Notes |
| :--- | :--- | :--- |
| **Text DLP Precision** | **100.0%** (`TP=59, FP=0`) | Curated 82-case suite across credentials, cards, Bangla/EN PII, Fintech KYC, NLP, entropy |
| **Text DLP Recall** | **100.0%** (`FN=0`) | Across all 59 seeded text threat entities |
| **Text DLP F1-Score** | **100.0%** | — |
| **Clean Baseline FPR** | **0.0%** (`18/18` clean) | Normal URLs, file paths, generic support emails, TLS/SQL/React snippets |
| **Injection Shield Recall** | **100.0%** (`FP=0`) | EN, Bangla, Banglish, Base64 & zero-width obfuscation attacks vs 18 clean baselines |
| **Vault Round-Trip Accuracy** | **54 / 54** | Mask $\rightarrow$ LLM token/Ghost Twin preserve $\rightarrow$ exact RAM demask |
| **Text Pipeline Latency (P50 / P95)** | **0.17 ms / 0.271 ms** | Full detection + tokenization + demask in Python |
| **Credit Card Optical Redaction** | **PASS (`~2.4s`)** | Synthetic card PNG: detected & black-boxed `CREDIT_CARD`, `CARD_EXPIRATION` |
| **Screenshot Secret/PII/IP Redact** | **PASS (`~5.7s`)** | `.env`/terminal screenshot PNG: black-boxed OpenAI key, DB URI, RFC1918 IP, email |
| **Clean Presentation Slide** | **PASS (`0.65s`)** | Warm RapidOCR ONNX: `0` false-positive redactions |
| **Smart NID QR + EXIF GPS Strip** | **PASS (`~1.8s`)** | Black-boxes NID, 21x21 QR Code & strips camera EXIF GPS Tag `34853` |
| **Confidential PDF Redactor** | **PASS (`1p / 9 boxes`)** | In-memory multi-page PDF page rendering + visual black-boxing |
| **Explicit Policy Quarantine** | **PASS (`~0.57s`)** | Triggered hard `HTTP 403` quarantine before external transmission |

*Reproduce these numbers anytime by running:*
```bash
backend\venv\Scripts\python.exe backend\benchmark.py
```

---

## Key Enterprise & Everyday Safeguards
- **Screenshot Secret / PII / IP Redaction:** Runs OCR text lines in screenshots (code editors, terminals, `.env` previews) through the unified DLP engine (`core/detector.py`) and draws permanent oriented black polygons (`cv2.fillPoly`) in RAM over API keys, database URIs, emails, SSNs, RFC1918 IPs, and Fintech KYC values.
- **File Upload Masking (`.env`, `.csv`, `.log`, `.txt`, `.json`, code/config):** `extension/content.js` intercepts file-picker, paste, and drag-and-drop uploads up to 2 MB, masks embedded secrets into `{{CIPHER_*}}` tokens via `/api/gateway/process-file` (with an automatic Edge service-worker fallback), and passes sanitized `File` objects to ChatGPT/Gemini.
- **1-Line Fintech KYC Proxy & Python SDK ([backend/ciphergateway_sdk.py](file:///c:/Users/User/Desktop/CipherGateway/backend/ciphergateway_sdk.py)):** Drop-in OpenAI/Ollama reverse proxy (`/v1/chat/completions` with `X-Cipher-Upstream`, `Authorization` forwarding, and `X-Cipher-Demask`) plus `CipherGatewayClient`, `shield_openai_base_url()`, and 1-line `CipherGatewayMiddleware` (supports IBAN Mod-97, SWIFT/BIC, BD e-TIN, Bank Account/Routing, NID, and Cards). Run the banking demo with `backend\venv\Scripts\python.exe backend\ciphergateway_sdk.py`.
- **SHA-256 Audit Chain & Live Cloud Wiretap:** Tamper-evident SHA-256 hash-chained audit export (`/api/gateway/audit-export?fmt=html|json`, zero raw secrets stored) + real-time sanitized outbound inspection feed (`/api/gateway/wiretap`) + opt-in Windows Clipboard Guard (`/api/gateway/clipboard/{on|off}`, OFF by default).

---

## TOCTOU-Free Synchronous Interception & Strict Fail-Closed Guarantees

1. **Browser Extension `MAIN`-World Network Hook (`document_start`):**
   - `extension/network_hook.js` monkey-patches `window.fetch` and `XMLHttpRequest.prototype.open` / `setRequestHeader` / `send` in `"world": "MAIN"` before any page or framework script can capture raw references.
   - Outbound `POST`/`PUT`/`PATCH` requests buffer the full body, synchronously `await` the `ISOLATED` -> `background.js` deep JSON/form/text DLP sanitization IPC (`CG_NET_SANITIZE_REQ` / `PROCESS_NETWORK_PAYLOAD`), strip stale `Content-Length`, and only then dispatch the native transport.
2. **Buffered Proxy, SDK Middleware & Android Proxy Interception:**
   - `backend/core/proxy.py` (`/v1/chat/completions`, `/api/gateway/intercept`), `backend/ciphergateway_sdk.py` (`CipherGatewayMiddleware`), and `android/.../LocalProxyServer.kt` buffer the entire incoming body before running prefix + regex/checksum + contextual NLP + Shannon entropy masking, recalculate exact byte `Content-Length`, and only then open or forward upstream requests.
3. **Zero-Tolerance Fail-Closed Policy (`HTTP 403` / Promise Rejection):**
   - Every detection and IPC bridge path runs inside a strict `try/catch` + timeout guard (`4.0s` / `4.5s`). Any engine exception, `null`/`undefined` result, malformed payload, synchronous XHR, or timeout immediately aborts transmission (`HTTP 403 Blocked by CipherGateway` or rejected `fetch` Promise / XHR `error` event)—zero fail-open passthroughs exist.
4. **150ms-Delay Verification Commands:**
   ```bash
   node tests/test_extension_toctou.js
   backend\venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

---

## Live Web App, 1-Click Downloads & Quick Start

- **Zero-Setup Web App & Live Browser Tour:** [https://cipher-gateway.nelbox.app/](https://cipher-gateway.nelbox.app/) (runs 100% in browser volatile RAM — test prompts, Ghost Twins, Tesseract OCR, jsQR, EXIF GPS strip, `.docx`/`.xlsx`/`.pdf` redaction, SHA-256 tamper proof, and B2B SDK before installing)
- **Windows 10/11 1-Click Setup Bundle:** [Download `CipherGateway-Setup-Windows.exe`](https://github.com/Saad200724/CipherGateway/releases/latest/download/CipherGateway-Setup-Windows.exe) (installs native Monochrome Desktop Sentinel `.exe`, Clipboard & `Win+Shift+S` Auto-Guard, Global Hotkeys, and auto-loads Chrome/Edge/Brave Extension 2.0)
- **Android Native Shield App (API 23+):** [Download `CipherGateway-Shield-Android-debug.apk`](https://github.com/Saad200724/CipherGateway/releases/latest/download/CipherGateway-Shield-Android-debug.apk)
- **Chrome MV3 Extension Only:** [Download `CipherGateway-Chrome-Extension.zip`](https://cipher-gateway.nelbox.app/downloads/CipherGateway-Chrome-Extension.zip)

### Option A: 1-Click Windows Native Launch
1. Run **`CipherGateway-Setup-Windows.exe`** (or `CipherGateway-Shield-Windows.exe` / `start_ciphergateway.bat`).
2. The native Windows Sentinel starts on `http://127.0.0.1:8000` (headless JSON engine) with a tray icon, always-on-top Cyber-HUD, Clipboard Guard, `Win+Shift+S` screenshot auto-redactor, and 4 interactive tabs (`Guard Hub`, `Vision & Files`, `Wiretap & Audit`, `Benchmark`).

### Option B: Manual Backend Setup (Windows / macOS / Linux)
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python desktop_app.py
# Or headless API-only node:
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

### Load the Chrome MV3 Extension (Protects 7 AI Platforms)
Supported sites: **ChatGPT**, **Google Gemini**, **Claude**, **DeepSeek**, **Perplexity**, **Grok**, and **Microsoft Copilot**.
1. Open Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder (or use the `<Browser> (CipherGateway Protected)` shortcut created by `CipherGateway-Setup-Windows.exe`).

---

## B2B Enterprise Gateway (`cg_live_...`) & 1-Line SDK
Visit [https://cipher-gateway.nelbox.app/#tour](https://cipher-gateway.nelbox.app/#tour) (**Tab 05 · B2B API & SDK**) or integrate in 1 line:
- `POST /api/b2b/tokens` — Issue tenant `cg_live_...` API tokens with tier quotas (`free`, `pro`, `enterprise`).
- `POST /api/b2b/shield` — Sanitize payloads (`mask_mode`: `"token"` or `"synthetic"` Ghost Twins) before Cloud LLM egress.
- `POST /api/b2b/demask` — Restore original secrets in RAM for authorized tenant callers.
- `CipherGatewayMiddleware(app, token="cg_live_...", ghost_mode=True)` — 1-line FastAPI ASGI middleware in [backend/ciphergateway_sdk.py](file:///c:/Users/User/Desktop/CipherGateway/backend/ciphergateway_sdk.py).

---

## REST API Reference

| Method & Path | Description |
| :--- | :--- |
| `POST /api/process` | Sanitizes a prompt, returns `{ sanitized_prompt, token_map, masking_count, detected_threats, latency_ms }` or HTTP `403` on prompt injection. |
| `POST /api/gateway/intercept` | 4-stage inspector endpoint forwarding tokenized prompts to `mock` or local `ollama` and returning `demasked_response`. |
| `POST /api/gateway/process-file` | Sanitizes uploaded config/text/code files (`.env`, `.csv`, `.log`, `.txt`, `.json`, etc.), masking secrets into `{{CIPHER_*}}` tokens before upload. |
| `POST /v1/chat/completions` | Drop-in OpenAI/Ollama reverse proxy (`base_url="http://127.0.0.1:8000/v1"`, `X-Cipher-Upstream`, `X-Cipher-Demask`, multimodal text-part masking). |
| `POST /api/gateway/process-image` | Multipart image guard: HTTP `403` on policy block; otherwise returns optically redacted PNG bytes (cards + `.env`/terminal screenshots) + `X-Cipher-Redacted` & `X-Cipher-Redaction-Count` headers. |
| `POST /api/gateway/inspect-image` | Interactive Vision Lab endpoint returning JSON with base64 original & redacted PNGs, threats, and latency. |
| `GET /api/gateway/sample-card` | Generates a synthetic corporate card PNG in-memory for 1-click Vision Lab verification. |
| `GET /api/gateway/sample-screenshot` | Generates a synthetic `.env`/terminal screenshot PNG in-memory containing API key, DB URI, private IP, and email for 1-click redaction testing. |
| `GET /api/gateway/wiretap` | Returns recent sanitized outbound payloads + channel + upstream target + mask counts for the Live Cloud Wiretap view. |
| `GET /api/gateway/audit-export` | Exports tamper-evident SHA-256 hash-chained audit logs (`fmt=json` or `fmt=html`) with zero raw secrets persisted. |
| `GET /api/gateway/clipboard` · `POST /api/gateway/clipboard/{on\|off}` | Inspects status or toggles the opt-in local Clipboard Guard (`OFF` by default). |
| `GET /health` · `GET /api/status` | Service health, adaptive hardware profile (`LITE` / `PRO`), clipboard state, and telemetry counters. |
| `WS /ws/telemetry` | Live JSON event stream for interception, redaction, and quarantine alerts. |

---

## Repository Structure

```text
CipherGateway/
├── start_ciphergateway.bat        # 1-click Windows backend + dashboard launcher
├── start_ciphergateway.sh         # Unix launch helper
├── README.md
├── backend/
│   ├── main.py                    # FastAPI app, File/Vision Lab, Wiretap & Audit routes
│   ├── engine_vision.py           # RapidOCR ONNX + Screenshot DLP + Sobel PAN + NCII guard
│   ├── ciphergateway_sdk.py       # 1-line Fintech KYC middleware & OpenAI/Ollama client SDK
│   ├── clipboard_guard.py         # Opt-in local Clipboard Guard (OFF by default)
│   ├── benchmark.py               # Verifiable 72-case Precision/Recall/Latency suite
│   ├── requirements.txt
│   ├── core/
│   │   ├── detector.py            # Unified multi-layer DLP detector (Regex+KYC+NLP+Entropy)
│   │   ├── proxy.py               # /v1/chat/completions OpenAI/Ollama proxy + telemetry wiretap
│   │   ├── regex_rules.py         # Provider keys, Fintech KYC (IBAN/SWIFT/e-TIN), Luhn cards, BD NID & phone
│   │   ├── context_nlp.py         # Contextual NLP NER (passphrases, names, PHI, IPs)
│   │   ├── entropy.py             # Shannon Entropy H(X) secret radar
│   │   ├── injection_shield.py    # Prompt injection, zero-width & Base64 obfuscation filter
│   │   ├── vault.py               # Ephemeral RAM token vault (0 disk persistence)
│   │   ├── luhn.py                # ISO/IEC 7812 Luhn, IBAN Mod-97 & BD NID checksums
│   │   ├── hardware_scaler.py     # Adaptive LITE/PRO runtime status
│   │   └── telemetry.py           # WebSocket SOC broadcaster, Wiretap buffer & SHA-256 Audit Chain
│   └── static/index.html          # Enterprise SecOps Dashboard, Vision Lab & Wiretap View
└── extension/
    ├── manifest.json              # Chrome Manifest V3 config
    ├── background.js              # Privileged service worker (Edge DLP + KYC + file/image bridge)
    ├── content.js                 # ProseMirror (ChatGPT) & Quill (Gemini) + file/image hooks
    ├── popup.html / popup.js      # Shield toggles, policy controls & live counters
    └── icons/
├── android/                       # Native Kotlin Android app (API 23+ / Android 6.0–15)
│   ├── app/src/main/java/com/ciphergateway/shield/
│   │   ├── core/                  # Regex/KYC, Contextual NLP, Shannon Entropy, Injection Shield, RAM Vault, SHA-256 Audit
│   │   ├── service/               # Accessibility Sentinel, Floating Cyber HUD, Local /v1 Proxy (:8080)
│   │   ├── vision/                # Bundled ML Kit offline OCR black-boxer & File DLP
│   │   └── MainActivity.kt        # 4-Tab SecOps Dashboard & Android Share Target
│   └── app/src/test/              # JUnit 68-case benchmark, SHA-256 audit & loopback proxy tests
└── CipherGateway-Shield-Android-debug.apk  # Ready-to-install Android APK (API 23+)
```

---

## Devpost Project Story

### Inspiration
HTTPS eliminated plaintext eavesdropping on the public web, yet developers and enterprise staff paste API keys, customer cards, clinical records, and national IDs in plaintext into cloud AI chatboxes every day. Existing cloud DLP gateways either inspect payloads *outside* the user's machine or hard-block uploads and break workflows. We wanted **"HTTPS for AI"** running strictly in local RAM before the network boundary.

### What it does
CipherGateway Shield intercepts prompts and images directly inside ChatGPT and Google Gemini (and via a drop-in `/v1/chat/completions` proxy):
- Replaces secrets, Luhn-validated cards, BD NIDs/phones, high-entropy strings, natural-language passphrases, clinical PHI, names, and internal IPs with ephemeral tokens (`{{CIPHER_*}}`).
- Quarantines prompt-injection/jailbreak attacks locally (`HTTP 403`).
- Runs cross-platform ONNX OCR (`RapidOCR`) + Sobel horizontal PAN clustering to draw permanent black boxes over credit card PANs and expiry dates **in memory** before the file reaches ChatGPT or Gemini.
- Optionally performs client-side 2-way de-masking (`🔒[Vault]`) in the browser while keeping user prompt bubbles visibly tokenized as audit proof.

### How we built it
- **Backend (`FastAPI` + Python):** Multi-layer inspection pipeline combining regex checksums (`core/regex_rules.py`, `core/luhn.py`), contextual NLP (`core/context_nlp.py`), Shannon Entropy (`core/entropy.py`), injection scoring (`core/injection_shield.py`), volatile RAM tokenization (`core/vault.py`), WebSocket SOC streaming (`core/telemetry.py`), and `RapidOCR` ONNX + OpenCV 5 Sobel/connected-component vision guard (`engine_vision.py`).
- **Browser Extension (Chrome MV3):** Manifest V3 privileged `background.js` service worker bridge + `content.js` supporting React/ProseMirror (`chatgpt.com`) and Angular/Quill (`gemini.google.com`) text sync (`execCommand` + `ClipboardEvent`), file-picker/paste/drop image interception, and non-stacking status toasts.

### Challenges we ran into
- **Web editor state desync:** ChatGPT's ProseMirror and Gemini's Angular Quill editors ignore raw `innerText`/`innerHTML` assignments when submitting. We solved this with selection + `execCommand("insertText")` + clipboard `paste` simulation and Angular button-sync handling.
- **Browser Private Network Access (PNA) & CSP:** Public HTTPS AI apps block direct `localhost` fetches; routing extension calls through a Manifest V3 background service worker plus `allow_private_network=True` CORS solved both ChatGPT and Gemini cleanly.
- **Stylized embossed card fonts & cross-platform OCR:** Windows OCR struggled with Farrington embossed card digits, and `cv2.CascadeClassifier` was removed in OpenCV 5.1. Adding cross-platform `RapidOCR` (`onnxruntime`), Sobel gradient PAN clustering, and OpenCV 5 connected-component portrait compensation resolved both without false positives on clean slides.

### Accomplishments that we're proud of
Achieving **100.0% Precision, 100.0% Recall, 0.0% Clean Baseline FPR, 100.0% Injection Shield Recall, 48/48 Vault Round-Trip Accuracy, and 0.106 ms median text latency** across our 72-case benchmark (`backend/benchmark.py`), zero disk writes for every secret, file, and image, SHA-256 tamper-evident audit logs, and a 1-line Fintech KYC Python SDK alongside ChatGPT/Gemini browser protection.

### What's next
Expanding the shared TypeScript/Python DLP core to an **Atlassian Forge & `rovo:mcp` enterprise gateway** so AI coding assistants (Cursor, Claude Desktop, Rovo) receive tokenized views of Jira/JSM/Confluence data while permitted humans retain original records.

---

## License & Commercial Dual-Licensing

- **Open-Source Community Edition (GNU AGPL-3.0):** The public CipherGateway codebase is licensed under the **GNU Affero General Public License v3.0** (see [LICENSE](LICENSE)). You are free to inspect, audit, modify, and self-host it; however, any modified version or derivative deployed as a network/SaaS service **must** disclose its complete corresponding source code under AGPL-3.0.
- **Commercial / Enterprise License:** Organizations (banks, fintechs, and SaaS vendors) seeking to embed CipherGateway into closed-source commercial products or proprietary AI gateways without AGPL-3.0 copyleft obligations may request a commercial dual-license by contacting `saadbintofayeltahsin@gmail.com`.


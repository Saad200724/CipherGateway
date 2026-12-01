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

Evaluated locally on our curated **72-case benchmark suite** (`backend/benchmark.py`: 68 labeled text cases across credentials, cards, BD PII, Fintech KYC, NLP, entropy, obfuscated injections, and 12 clean negative baselines + 4 vision scenarios):

| Metric | Measured Result | Scope / Notes |
| :--- | :--- | :--- |
| **Text DLP Precision** | **100.0%** (`TP=53, FP=0`) | Curated suite across credentials, cards, PII, Fintech KYC, NLP, entropy |
| **Text DLP Recall** | **100.0%** (`FN=0`) | Across all 53 seeded text threat entities |
| **Text DLP F1-Score** | **100.0%** | — |
| **Clean Baseline FPR** | **0.0%** (`12/12` clean) | Code snippets, TLS docs, versions, public IPs, non-name nouns |
| **Injection Shield Recall** | **100.0%** (`FP=0`) | 8 attack patterns (incl. Base64 & zero-width obfuscation) vs 12 clean baselines |
| **Vault Round-Trip Accuracy** | **48 / 48** | Mask $\rightarrow$ LLM token preserve $\rightarrow$ exact RAM demask |
| **Text Pipeline Latency (P50 / P95)** | **0.106 ms / 0.208 ms** | Full detection + tokenization + demask in Python |
| **Credit Card Optical Redaction** | **PASS (`2350.6 ms`)** | Synthetic card PNG: detected & black-boxed `CREDIT_CARD`, `CARD_EXPIRATION` |
| **Screenshot Secret/PII/IP Redact** | **PASS (`5866.02 ms`)** | `.env`/terminal screenshot PNG: black-boxed OpenAI key, DB URI, RFC1918 IP, email |
| **Clean Presentation Slide** | **PASS (`600.13 ms`)** | Warm RapidOCR ONNX: `0` false-positive redactions |
| **Explicit Policy Quarantine** | **PASS (`587.8 ms`)** | Triggered hard quarantine before external transmission |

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

## Quick Start (1-Click Windows Launch & Cross-Platform Setup)

### Option A: 1-Click Windows Launch
1. Double-click **`start_ciphergateway.bat`** (or run it from terminal).
2. It verifies/creates `backend\venv`, starts the FastAPI node on `http://127.0.0.1:8000`, and opens the **Enterprise SOC & Optical Vision Lab Dashboard**.

### Option B: Manual Setup (Windows / macOS / Linux)
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

### Load the Chrome MV3 Extension
1. Open Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.
4. Open [https://chatgpt.com](https://chatgpt.com) or [https://gemini.google.com](https://gemini.google.com) and test sensitive text prompts or card image uploads.

---

## Interactive Web SOC Dashboard & Vision Lab
Visit `http://127.0.0.1:8000/` when the server is running:
- **Quad-Stage Context Inspector:** Watch Stage 1 (Raw Ingress) $\rightarrow$ Stage 2 (Tokenized Cloud-Safe Prompt) $\rightarrow$ Stage 3 (AI Raw Reply) $\rightarrow$ Stage 4 (De-masked Output) + Shannon Entropy meter.
- **1-Click Optical Vision DLP & Card Redaction Lab:** Click **"1-Click Test Sample Credit Card"** (or upload any card/ID/slide) to compare the raw input side-by-side with the black-boxed in-memory PNG output.
- **Live SOC Event Bus:** Real-time WebSocket stream at `/ws/telemetry`.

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

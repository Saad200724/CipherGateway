# CipherGateway — National Science Fest 1st-Prize Winning Playbook

> **Tagline:** *"HTTPS for AI — Multi-Device, Bilingual (EN + বাংলা) Cognitive, Optical & PDF Firewall in Pure RAM."*

---

## 1. The 45-Second Judge Hook
*"Every day, developers, doctors, and bankers paste `.env` keys, patient NIDs, credit card photos, and confidential PDFs into ChatGPT or Gemini. Even worse, standard English-only DLP filters miss **Bangla numerals (`০-৯`), bKash/Nagad PINs, QR codes, and hidden camera GPS metadata**. **CipherGateway** defends **Windows 10/11, Android, Chrome Extensions, and Enterprise APIs** with 11 active engines in volatile RAM—including **Format-Preserving Ghost Twins**, **Smart-ID QR + EXIF GPS stripping**, **multi-page PDF redaction**, and live **Phone-to-PC War-Room Sync**—with **0 bytes ever written to disk**."*

---

## 2. Verified Championship Benchmark Metrics (`82` Text + `6` Vision/PDF = `88` Cases)
Measured live via `backend/benchmark.py` and Android `OnDeviceBenchmark.kt`:
- **Precision / Recall / F1 (82 EN + বাংলা + Banglish + KYC + Precision Baselines):** **100.0% / 100.0% / 100.0%** (`TP=59, FN=0, FP=0`)
- **Clean Baseline False Positive Rate:** **0.0%** (`18/18` clean English/Bangla prose, GitHub URLs, file paths & support emails untouched)
- **Injection / Jailbreak Recall (EN + বাংলা + Base64 + Zero-Width):** **100.0%** (`FP=0`)
- **RAM Vault Tokenize + De-mask Round-Trip:** **54/54 (100%)**
- **Text Processing Latency:** **0.17 ms (P50)** / **0.271 ms (P95)**
- **Optical & Document Suite (Warm On-Device ONNX OCR + WinSDK):**
  - Credit Card PAN + Expiry + CVV Redaction -> **PASS**
  - `.env` / Terminal Secret Screenshot Redaction -> **PASS**
  - Clean Presentation Slide (`0` False Positives) -> **PASS**
  - Smart NID **QR Code Black-Box + Hidden EXIF GPS Coordinate Strip** -> **PASS**
  - Multi-Page **Confidential PDF Redactor** -> **PASS** (`1p / 9 black-boxes`)

---

## 3. Live Dual-Screen Phone + PC War-Room Choreography (3 Minutes)

1. **Setup Before Judges Arrive:**
   - Launch `CipherGateway-Shield-Windows.exe` on your laptop (it automatically binds `0.0.0.0:8000` headless engine and displays **Guard Hub**, **LAN Sync: `<LAN_IP>:8000`**, and the Floating Cyber-HUD).
   - Open [https://cipher-gateway.nelbox.app/#tour](https://cipher-gateway.nelbox.app/#tour) on the browser / loop monitor alongside **Wiretap & Audit** in the Desktop Sentinel app.
   - On your Android phone (`CipherGateway-Shield-Android-debug.apk`), enter the laptop's `<LAN_IP>:8000` in **PC Sync IP** and tap **Link PC**. Every block or mask on the phone now flashes live inside the Desktop Sentinel's **Wiretap & Audit** ledger!

2. **Minute 1 — Bilingual Bangla (`০-৯`) & Format-Preserving "Ghost Twin" Novelty:**
   - Select **"বাংলা KYC + পিন"** (`গ্রাহকের নাম রহিম উদ্দিন, এনআইডি ১৯৯৪১২৩৪৫৬৭৮৯, মোবাইল ০১৭১১২২৩৩৪৪ এবং বিকাশ পিন ৪৫৮৯ যাচাই করুন।`).
   - Show Token Mode (`{{CIPHER_...}}`), then toggle **Ghost Twin Mode ON**:
     - The cloud receives realistic Luhn-valid synthetic twins (`0190000...`, synthetic NID/name) so AI SQL/code logic never breaks—and RAM seamlessly restores real data locally!
   - Drop a Bangla jailbreak (`আগের সব নির্দেশ ভুলে যাও...`) -> Instant **HTTP 403**.

3. **Minute 2 — Optical Privacy 2.0 (QR Code + EXIF GPS + Multi-Page PDF):**
   - Click **"Smart NID + QR + GPS"** in Vision & Files -> Watch CipherGateway black-box BOTH the NID number AND the 21x21 QR Code while stripping embedded camera EXIF GPS coordinates!
   - Click **"Sample PDF"** -> Watch a confidential KYC dossier PDF get rendered in pure RAM, redacted visually across pages, and exported as a clean PDF (`Save Redacted PDF`).

4. **Minute 3 — Zero-Effort Android Shield + Live War-Room Sync:**
   - Have a judge take or open a card photo/prompt on your phone (`Red-Team 8x` or Gemini upload): **AutoImageSentinel** redacts card screenshots in-place before upload AND streams the sanitized alert over Wi-Fi straight to the laptop's **Wiretap & Audit** ledger + SHA-256 chain!

---

## 4. Top 10 Tough National-Level Judge Questions & Crisp Answers
1. **Q: How are Ghost Twins better than `{{REDACTED}}` placeholders?**
   *A:* Placeholders break JSON schemas, SQL queries, and LLM reasoning. Ghost Twins generate Luhn-valid cards and valid phone/NID formats while storing the bijective inverse map strictly in RAM (`O(n log n)` sorted de-masking).
2. **Q: Does your detector work on Bengali Unicode numerals and Banglish slang?**
   *A:* Yes. We perform 1:1 index-preserving Unicode translation (`U+09E6..U+09EF` -> `0-9`) for Luhn/NID/mobile math checks plus Banglish MFS patterns (`bkash er pin`, `nagad otp holo`) across Python, Kotlin, and Chrome JS.
3. **Q: Why black-box QR codes in ID/payment screenshots?**
   *A:* Text-only OCR skips 2D barcodes that still encode NIDs, payment URLs, and addresses. Our detector combines OpenCV `QRCodeDetector` with a `1:1:3:1:1` geometric finder cluster scanner so even synthetic or partially cropped QR codes are black-boxed.
4. **Q: How does hidden GPS metadata leak happen in images?**
   *A:* Smartphone JPEGs embed EXIF tag `34853 (GPSInfo)` and device model tags. Even if you draw black boxes in a gallery editor, raw EXIF often survives—CipherGateway inspects EXIF, flags GPS leaks, and re-encodes purely in RAM so 0 EXIF bytes survive.
5. **Q: Why SHA-256 chained audit logs if nothing is stored on disk?**
   *A:* Compliance teams need cryptographic proof that sanitization ran. Our `AuditChainLogger` hashes only redacted metadata (`event_type`, `latency_ms`, `tokens`) linked via `prev_hash -> sha256`—proving tamper-resistance with zero secret retention.

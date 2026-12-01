# CipherGateway Shield — Android Mobile AI Firewall (Android 6.0+ / API 23–35)

On-device Zero-Trust security layer guarding **ChatGPT, Google Gemini, Claude, Grok, Perplexity, DeepSeek, Copilot, Poe, and mobile browsers** strictly in RAM.

## Included Features
1. **Universal AI App Sentinel (`CipherAccessibilityService`):** Monitors focused prompt boxes inside ChatGPT, Gemini, Claude, Grok, Perplexity, and mobile browsers (or all apps when enabled), instantly tokenizing cards, Bangladeshi NID/phone/e-TIN, IBAN/SWIFT, API keys, passphrases, internal IPs, and high-entropy secrets before transmission, while blocking prompt-injection/jailbreaks (Direct, Zero-Width Unicode, and Base64 encoded).
2. **Floating Cyberpunk HUD (`FloatingHudService`):** Draggable overlay pill showing live masked/blocked counters; tap for 1-tap `Shield Focused Input`, `Peek De-Masked Reply` (RAM-only `FLAG_SECURE` dialog), or `PANIC WIPE RAM`.
3. **Offline On-Device Vision & File DLP (`VisionRedactor` + `FileSanitizer`):** Bundled ML Kit Latin OCR + Canvas solid `#000000` black-box redaction for credit cards, `.env`/terminal screenshots, and explicit/NCII filename/OCR policy quarantine, plus Android `Share -> CipherGateway Shield` interception for images and `.env`/`.csv`/`.log`/`.txt`/`.json` files.
4. **Embedded Local `/v1` Gateway (`LocalProxyServer`):** Runs on `127.0.0.1:8080` (with optional LAN toggle for Science Fest multi-device demos) supporting `/api/process`, `/api/demask`, `/v1/chat/completions`, `/api/gateway/wiretap`, and `/api/gateway/audit-export?fmt=html|json`.
5. **Opt-In Mobile Clipboard Guard & 68-Case On-Device Benchmark:** Measure Precision, Recall, Clean FPR, Injection Recall, Vault Round-Trip, and P50/P95 CPU latency right on your Android device.

## Quick Build & Install
```powershell
cd android
.\gradlew.bat testDebugUnitTest assembleDebug
```
Install `CipherGateway-Shield-Android-debug.apk` on any Android 6.0+ phone, enable **CipherGateway Universal AI Sentinel** in Android Accessibility Settings, grant **Display over other apps**, and test live inside ChatGPT or Gemini.

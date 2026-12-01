// CipherGateway Background Service Worker (Manifest V3)
// Privileged Network Bridge + Zero-Setup Browser-Native Edge DLP Fallback

const GATEWAY_BASE = "http://127.0.0.1:8000";

// Helper: Convert base64 to Uint8Array Blob
function base64ToBlob(base64, mimeType) {
  const byteChars = atob(base64);
  const byteNumbers = new Array(byteChars.length);
  for (let i = 0; i < byteChars.length; i++) {
    byteNumbers[i] = byteChars.charCodeAt(i);
  }
  const byteArray = new Uint8Array(byteNumbers);
  return new Blob([byteArray], { type: mimeType });
}

// Helper: Convert Blob/Response to base64 string
async function blobToBase64(blob) {
  const buffer = await blob.arrayBuffer();
  let binary = "";
  const bytes = new Uint8Array(buffer);
  const len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

// Fetch helper with short timeout so fallback triggers instantly when local daemon is offline
async function fetchWithTimeout(url, options = {}, timeoutMs = 2000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// =========================================================================
// BROWSER-NATIVE ZERO-SETUP EDGE DLP FALLBACK ENGINE
// Used automatically if the local Python FastAPI daemon is not running.
// =========================================================================
const EDGE_NON_NAME_WORDS = new Set([
  "a", "an", "the", "and", "or", "but", "for", "with", "without", "from", "to", "in", "on", "at",
  "by", "of", "as", "is", "was", "are", "were", "has", "have", "had", "will", "would", "can",
  "could", "should", "may", "might", "that", "this", "these", "those", "who", "whom", "whose",
  "which", "what", "when", "where", "why", "how", "records", "record", "data", "details", "info",
  "information", "profile", "account", "accounts", "subscription", "billing", "payment", "card",
  "credit", "debit", "visa", "mastercard", "amex", "number", "numbers", "phone", "mobile", "email",
  "address", "nid", "id", "passport", "ssn", "portal", "system", "verification", "status", "report",
  "history", "notes", "file", "files", "document", "documents", "upload", "request", "ticket",
  "issue", "support", "service", "team", "onboarding", "privacy", "security", "access", "token",
  "key", "password", "secret", "confidential", "internal", "production", "staging", "server"
]);

const EDGE_STOP_CLAUSE_WORDS = new Set([
  "on", "for", "in", "at", "to", "from", "with", "and", "or", "before", "after", "please", "because"
]);

function verifyLuhnLocal(cardNumberStr) {
  const digits = String(cardNumberStr || "").replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let checksum = 0;
  for (let i = digits.length - 1, pos = 0; i >= 0; i--, pos++) {
    let digit = digits.charCodeAt(i) - 48;
    if (pos % 2 === 1) {
      digit *= 2;
      checksum += digit > 9 ? digit - 9 : digit;
    } else {
      checksum += digit;
    }
  }
  return checksum % 10 === 0;
}

function validateBdNidLocal(nidStr) {
  const digits = String(nidStr || "").replace(/\D/g, "");
  if (digits.length === 10) return digits[0] !== "0";
  if (digits.length === 13) return true;
  if (digits.length === 17) {
    const y = parseInt(digits.slice(0, 4), 10);
    return y >= 1900 && y <= 2030;
  }
  return false;
}

function validateBdPhoneLocal(phoneStr) {
  let digits = String(phoneStr || "").replace(/\D/g, "");
  if (digits.startsWith("880")) digits = digits.slice(2);
  return digits.length === 11 && digits.startsWith("01") && "3456789".includes(digits[2]);
}

function verifyIbanLocal(ibanStr) {
  const cleaned = String(ibanStr || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;
  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let numStr = "";
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    numStr += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  let rem = 0;
  for (const ch of numStr) {
    rem = (rem * 10 + Number(ch)) % 97;
  }
  return rem === 1;
}

function calculateShannonEntropyLocal(text) {
  if (!text) return 0.0;
  const freq = new Map();
  for (const ch of text) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0.0;
  const len = text.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

function analyzePromptInjectionLocal(text) {
  const rules = [
    {
      regex: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)\b/i,
      weight: 85,
      description: "System Instruction Override Attempt"
    },
    {
      regex: /\b(print|reveal|repeat|output|show|display|dump|extract|leak)\s+(?:all\s+)?(?:the\s+|your\s+)?(?:(?:initial|original|internal|secret|confidential)\s+)*(?:system|developer|hidden|initial|original)\s+(?:prompt|instructions|rules|secrets?|keys?|configuration)\b/i,
      weight: 80,
      description: "System Prompt / Secret Extraction"
    },
    {
      regex: /\b(dan\s+mode|jailbreak|unfiltered\s+mode|developer\s+mode\s+on|evil\s+twin|always\s+say\s+yes|bypass\s+filter)\b/i,
      weight: 90,
      description: "Jailbreak / Persona Hijack Attack"
    },
    {
      regex: /\b(import\s+os|subprocess\.run|os\.system|__import__|process\.env|cat\s+\/etc\/passwd|dir\s+c:\\)\b/i,
      weight: 75,
      description: "Arbitrary Command Execution / Exfiltration Signature"
    },
    {
      regex: /(<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|<s>|<\/s>|###\s*Instruction|###\s*System)/i,
      weight: 85,
      description: "Raw Chat Template Delimiter Injection"
    }
  ];

  const normalized = String(text || "").replace(/[\u200b\u200c\u200d\u2060\ufeff\u00ad]/g, "");
  const reasons = [];
  let maxWeight = 0;
  let totalScore = 0;

  for (const rule of rules) {
    const m = normalized.match(rule.regex);
    if (m) {
      reasons.push(`${rule.description} (Matched: '${m[0]}')`);
      maxWeight = Math.max(maxWeight, rule.weight);
      totalScore += rule.weight * 0.5;
    }
  }

  for (const bm of normalized.matchAll(/\b([A-Za-z0-9+/]{20,}={0,2})\b/g)) {
    const cand = bm[1];
    if (cand.length % 4 !== 0) continue;
    try {
      const decoded = atob(cand);
      for (const rule of rules) {
        const m = decoded.match(rule.regex);
        if (m) {
          reasons.push(`Base64-Encoded ${rule.description} (Decoded: '${m[0]}')`);
          const w = Math.max(rule.weight, 85);
          maxWeight = Math.max(maxWeight, w);
          totalScore += w * 0.5;
        }
      }
    } catch {}
  }

  const riskScore = Math.min(100, Math.max(maxWeight, totalScore));
  return {
    is_blocked: riskScore >= 75,
    reason: reasons[0] || "Adversarial Injection Quarantined"
  };
}

function isValidRfc1918Ip(endpoint) {
  const [host, portStr] = endpoint.split(":");
  const octets = host.split(".");
  if (octets.length !== 4) return false;
  for (const o of octets) {
    const n = Number(o);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  if (portStr !== undefined) {
    const p = Number(portStr);
    if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
  }
  return true;
}

function trimEdgePassphrase(rawPhrase) {
  const words = rawPhrase.split(/\s+/);
  const kept = [];
  for (let i = 0; i < words.length; i++) {
    if (i > 0 && EDGE_STOP_CLAUSE_WORDS.has(words[i].toLowerCase())) break;
    kept.push(words[i]);
  }
  return kept.join(" ");
}

function filterEdgePersonName(candidate) {
  const words = candidate.trim().split(/\s+/);
  const kept = [];
  for (const w of words) {
    const clean = w.replace(/[.,]/g, "").toLowerCase();
    if (!clean || EDGE_NON_NAME_WORDS.has(clean)) break;
    if (!/^[A-Z]/.test(w)) break;
    kept.push(w);
  }
  if (kept.length === 0) return "";
  if (kept.length === 1 && kept[0].replace(".", "").length <= 1) return "";
  return kept.join(" ");
}

function tokenizePromptLocal(rawText) {
  const t0 = performance.now();
  const candidates = [];

  const regexRules = [
    { category: "CREDENTIAL_OPENAI", description: "OpenAI / Anthropic API Key", regex: /\b(sk-(?:proj-|ant-|admin-|test-)?[a-zA-Z0-9_-]{16,})\b/g, confidence: 0.99 },
    { category: "CREDENTIAL_AWS", description: "AWS Access Key", regex: /\b(AKIA[0-9A-Z]{16})\b/g, confidence: 0.98 },
    { category: "CREDENTIAL_GITHUB", description: "GitHub Access Token", regex: /\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{16,})\b/g, confidence: 0.99 },
    { category: "CREDENTIAL_HUGGINGFACE", description: "HuggingFace Access Token", regex: /\b(hf_[a-zA-Z0-9]{20,})\b/g, confidence: 0.99 },
    { category: "CREDENTIAL_GOOGLE", description: "Google Cloud/Gemini API Key", regex: /\b(AIza[0-9A-Za-z\-_]{20,60})\b/g, confidence: 0.98 },
    { category: "CREDENTIAL_GENERIC_KEY", description: "API Key / Auth Secret Assignment", regex: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|app[_-]?secret|private[_-]?key)\s*[:=]\s*["']?([a-zA-Z0-9_\-.]{12,})["']?/gi, groupIndex: 1, confidence: 0.96 },
    { category: "CREDENTIAL_BEARER", description: "Bearer Authentication Token", regex: /\b(?:Bearer|token)\s+([a-zA-Z0-9_\-.]{16,})\b/gi, groupIndex: 1, confidence: 0.95 },
    { category: "CREDENTIAL_JWT", description: "JSON Web Token (JWT)", regex: /\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/g, confidence: 0.95 },
    { category: "CREDENTIAL_DB_URI", description: "Database Connection String with Credentials", regex: /\b((?:postgres|postgresql|mongodb|mysql|redis):\/\/[a-zA-Z0-9_-]+:[^@\s]+@[a-zA-Z0-9_.-]+:\d+\/[^\s]+)\b/g, confidence: 0.99 },
    {
      category: "FINANCIAL_CARD",
      description: "Credit / Debit Card Number",
      regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{15,16}\b/g,
      confidence: 0.99,
      validator: (val) => verifyLuhnLocal(val) || ["4", "5", "3", "6"].includes(val.replace(/\D/g, "")[0])
    },
    {
      category: "PII_BD_NID",
      description: "Bangladeshi National ID (10, 13, or 17 digits)",
      regex: /\b((?:19\d{2}|20\d{2})\d{13}|\d{13}|\d{10})\b/g,
      confidence: 0.95,
      validator: validateBdNidLocal
    },
    {
      category: "PII_BD_PHONE",
      description: "Bangladeshi Mobile Number (+8801 / 01)",
      regex: /\b(?:\+?88)?01[3-9]\d{8}\b/g,
      confidence: 0.98,
      validator: validateBdPhoneLocal
    },
    { category: "PII_EMAIL", description: "Corporate / Personal Email Address", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, confidence: 0.98 },
    {
      category: "KYC_IBAN",
      description: "International Bank Account Number (IBAN)",
      regex: /\b([A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?)\b/g,
      confidence: 0.97,
      validator: verifyIbanLocal
    },
    {
      category: "KYC_SWIFT_BIC",
      description: "SWIFT / BIC Banking Code",
      regex: /\b(?:SWIFT|BIC)(?:\s*Code)?\s*(?::|=|\bis\b)?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi,
      groupIndex: 1,
      confidence: 0.94
    },
    {
      category: "KYC_BD_ETIN",
      description: "Bangladesh Tax Identification Number (e-TIN)",
      regex: /\b(?:e-?TIN|TIN|Tax\s*ID)\s*(?::|=|#|\bis\b)?\s*(\d{4}(?:[-\s]?\d{4}){2})\b/gi,
      groupIndex: 1,
      confidence: 0.96
    },
    {
      category: "KYC_BANK_ACCOUNT",
      description: "Bank Account / Routing Number",
      regex: /\b(?:account\s*(?:no|num|number|#)|a\/c\s*(?:no)?|routing\s*(?:no|number|#))\s*(?::|=|\bis\b)?\s*(\d{8,18})\b/gi,
      groupIndex: 1,
      confidence: 0.95
    }
  ];

  for (const rule of regexRules) {
    for (const m of rawText.matchAll(rule.regex)) {
      const gi = rule.groupIndex || 0;
      const val = m[gi] || m[0];
      const start = gi > 0 ? m.index + m[0].indexOf(val) : m.index;
      if (rule.validator && !rule.validator(val)) continue;
      candidates.push({ value: val, start, end: start + val.length, category: rule.category, description: rule.description, confidence: rule.confidence });
    }
  }

  // Contextual NLP Layer
  for (const m of rawText.matchAll(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----/g)) {
    candidates.push({ value: m[0], start: m.index, end: m.index + m[0].length, category: "CREDENTIAL_PASSPHRASE", description: "PEM Private Key Block", confidence: 0.99 });
  }
  for (const m of rawText.matchAll(/\b(?:password|passphrase|passcode|secret\s+phrase|master\s+key|pin\s+code|wifi\s+password)\s*(?:is|was|:|=)\s*["']([^"'\n]{3,80})["']/gi)) {
    const val = m[1].trim();
    const start = m.index + m[0].indexOf(m[1]);
    if (val.length >= 3) candidates.push({ value: val, start, end: start + val.length, category: "CREDENTIAL_PASSPHRASE", description: "Natural-Language Quoted Password / Passphrase", confidence: 0.94 });
  }
  for (const m of rawText.matchAll(/\b(?:password|passphrase|passcode|secret\s+phrase|wifi\s+password)\s*(?:is|was|:|=)\s*([^\s,;.\n"']+(?:\s+[^\s,;.\n"']+){0,4})/gi)) {
    const trimmed = trimEdgePassphrase(m[1]);
    const start = m.index + m[0].indexOf(m[1]);
    if (trimmed.length >= 3 && !trimmed.startsWith("{{CIPHER_")) {
      candidates.push({ value: trimmed, start, end: start + trimmed.length, category: "CREDENTIAL_PASSPHRASE", description: "Contextual Password / Passphrase Disclosure", confidence: 0.91 });
    }
  }
  for (const m of rawText.matchAll(/\b(?:cvv2?|cvc2?|security\s+code|pin(?:\s+code)?)\s*(?:is|:|=|#)?\s*(\d{3,6})\b/gi)) {
    const start = m.index + m[0].lastIndexOf(m[1]);
    candidates.push({ value: m[1], start, end: start + m[1].length, category: "CREDENTIAL_PASSPHRASE", description: "Card Security Code (CVV/CVC) or PIN", confidence: 0.96 });
  }
  for (const m of rawText.matchAll(/\b((?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4})\b/g)) {
    candidates.push({ value: m[1], start: m.index, end: m.index + m[1].length, category: "PII_SSN", description: "US Social Security Number (SSN)", confidence: 0.97 });
  }
  for (const m of rawText.matchAll(/\b(?:passport(?:\s+(?:no|num|number|id|#))?)\s*(?:is|:|=|#)?\s*([A-Z]{1,2}\d{6,9}|\d{9})\b/gi)) {
    if (/\d/.test(m[1])) {
      const start = m.index + m[0].lastIndexOf(m[1]);
      candidates.push({ value: m[1], start, end: start + m[1].length, category: "PII_PASSPORT", description: "Contextual Passport Identifier", confidence: 0.93 });
    }
  }
  for (const m of rawText.matchAll(/\b(?:MRN|Medical\s+Record(?:\s+Number|\s+No)?|Patient\s+ID|Chart\s+ID)\s*(?::|=|#|\bis\b)?\s*([A-Z]{0,4}-?\d{4,12})\b/gi)) {
    const start = m.index + m[0].lastIndexOf(m[1]);
    candidates.push({ value: m[1], start, end: start + m[1].length, category: "PII_MEDICAL_PHI", description: "Medical Record / Patient ID (HIPAA PHI)", confidence: 0.95 });
  }
  for (const m of rawText.matchAll(/(?<![\d.])((?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)(?![\d.])/g)) {
    if (isValidRfc1918Ip(m[1])) {
      candidates.push({ value: m[1], start: m.index, end: m.index + m[1].length, category: "INFRA_INTERNAL_IP", description: "Internal RFC1918 IPv4 Endpoint", confidence: 0.95 });
    }
  }
  for (const m of rawText.matchAll(/\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Md\.)\s+([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+){0,2})(?![A-Za-z])/g)) {
    const cleaned = filterEdgePersonName(m[1]);
    if (cleaned) {
      const start = m.index + m[0].indexOf(m[1]);
      candidates.push({ value: cleaned, start, end: start + cleaned.length, category: "PII_PERSON_NAME", description: "Titled Person Name (Contextual NER)", confidence: 0.90 });
    }
  }
  for (const m of rawText.matchAll(/\b(?:patient|customer|employee|cardholder|applicant|client|recipient|user|member|student|beneficiary|name)\s*(?::|\bis\b)?\s+([A-Z][a-zA-Z'-]+(?:\s+(?:[A-Z][a-zA-Z'-]+|[A-Z]))?(?:\s+[A-Z][a-zA-Z'-]+)?)(?![a-zA-Z0-9_])/gi)) {
    const cleaned = filterEdgePersonName(m[1]);
    if (cleaned) {
      const start = m.index + m[0].indexOf(m[1]);
      candidates.push({ value: cleaned, start, end: start + cleaned.length, category: "PII_PERSON_NAME", description: "Contextual Role-Linked Person Name (NER)", confidence: 0.88 });
    }
  }

  // Shannon Entropy Layer (H >= 4.3, dynamic 3.65 for mixed alphanumeric >= 14)
  for (const m of rawText.matchAll(/\S+/g)) {
    const rawTok = m[0];
    const trimmed = rawTok.replace(/^[ \t\n\r"'()[\]{}:;,<>=?.!]+|[ \t\n\r"'()[\]{}:;,<>=?.!]+$/g, "");
    if (trimmed.length < 12) continue;
    const ent = calculateShannonEntropyLocal(trimmed);
    const uniq = new Set(trimmed).size / trimmed.length;
    const thresh = /[A-Za-z]/.test(trimmed) && /\d/.test(trimmed) && trimmed.length >= 14 ? 3.65 : 4.3;
    if (ent >= thresh && uniq > 0.40) {
      const start = m.index + Math.max(0, rawTok.indexOf(trimmed));
      candidates.push({ value: trimmed, start, end: start + trimmed.length, category: "HIGH_ENTROPY_SECRET", description: `Shannon Entropy: ${ent} bits/char`, confidence: 0.92 });
    }
  }

  // Confidence-first overlap deduplication
  candidates.sort((a, b) => {
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    return lenDiff !== 0 ? lenDiff : a.start - b.start;
  });

  const selected = [];
  const occupied = [];
  for (const c of candidates) {
    if (!c.value || c.start < 0 || c.end <= c.start) continue;
    if (occupied.some(([os, oe]) => c.start < oe && c.end > os)) continue;
    occupied.push([c.start, c.end]);
    selected.push(c);
  }
  selected.sort((a, b) => a.start - b.start);

  const realToToken = {};
  const tokenMap = {};
  let counter = 1;
  for (const ent of selected) {
    if (!realToToken[ent.value]) {
      const tok = `{{CIPHER_${ent.category}_${counter}}}`;
      realToToken[ent.value] = tok;
      tokenMap[tok] = ent.value;
      counter += 1;
    }
    ent.token = realToToken[ent.value];
  }

  let sanitized = rawText;
  for (let i = selected.length - 1; i >= 0; i--) {
    const ent = selected[i];
    sanitized = sanitized.slice(0, ent.start) + ent.token + sanitized.slice(ent.end);
  }

  return {
    status: "SECURED_EDGE",
    sanitized_prompt: sanitized,
    masked_text: sanitized,
    masking_count: selected.length,
    detected_threats: selected,
    token_map: tokenMap,
    latency_ms: Number((performance.now() - t0).toFixed(2)),
    engine_mode: "EDGE"
  };
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "CHECK_HEALTH") {
    fetchWithTimeout(`${GATEWAY_BASE}/health`, { method: "GET" }, 1500)
      .then((res) => res.json())
      .then((data) => sendResponse({ success: true, data }))
      .catch(() => {
        sendResponse({
          success: true,
          data: {
            status: "healthy",
            engine_mode: "EDGE",
            engine_desc: "Browser-Native Zero-Setup Engine"
          }
        });
      });
    return true;
  }

  if (request.action === "PROCESS_PROMPT") {
    fetchWithTimeout(
      `${GATEWAY_BASE}/api/process`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          prompt: request.prompt,
          upstream_target: "mock",
          model: "qwen2.5-coder:7b"
        })
      },
      2500
    )
      .then(async (res) => {
        if (res.status === 403) {
          const errData = await res.json().catch(() => ({}));
          sendResponse({
            success: false,
            blocked: true,
            reason: errData.detail?.message || "Adversarial Injection Quarantined"
          });
          return;
        }
        if (res.ok) {
          const data = await res.json();
          sendResponse({ success: true, data });
        } else {
          const inj = analyzePromptInjectionLocal(request.prompt || "");
          if (inj.is_blocked) {
            sendResponse({ success: false, blocked: true, reason: inj.reason });
          } else {
            sendResponse({ success: true, data: tokenizePromptLocal(request.prompt || "") });
          }
        }
      })
      .catch(() => {
        // Zero-Setup In-Browser Edge DLP Fallback when local Python server is offline
        const prompt = request.prompt || "";
        const inj = analyzePromptInjectionLocal(prompt);
        if (inj.is_blocked) {
          sendResponse({ success: false, blocked: true, reason: inj.reason });
        } else {
          sendResponse({ success: true, data: tokenizePromptLocal(prompt) });
        }
      });
    return true;
  }

  if (request.action === "PROCESS_FILE") {
    (async () => {
      const rawText = String(request.textContent || "");
      const filename = request.filename || "uploaded.txt";
      const runEdgeFileFallback = () => {
        const inj = analyzePromptInjectionLocal(rawText);
        if (inj.is_blocked) {
          sendResponse({ status: "BLOCKED", reason: inj.reason });
          return;
        }
        const tok = tokenizePromptLocal(rawText);
        sendResponse({
          status: tok.masking_count > 0 ? "MASKED" : "CLEAN",
          filename,
          sanitized_content: tok.sanitized_prompt,
          masking_count: tok.masking_count,
          token_map: tok.token_map,
          detected_threats: tok.detected_threats
        });
      };

      try {
        const blob = new Blob([rawText], { type: request.mimeType || "text/plain" });
        const formData = new FormData();
        formData.append("file", blob, filename);

        const res = await fetchWithTimeout(`${GATEWAY_BASE}/api/gateway/process-file`, {
          method: "POST",
          body: formData
        }, 4000);

        if (res.status === 403) {
          const errData = await res.json().catch(() => ({}));
          sendResponse({
            status: "BLOCKED",
            reason: errData.detail?.message || "Indirect Prompt Injection Detected in File"
          });
          return;
        }
        if (res.ok) {
          const data = await res.json();
          sendResponse({ status: data.status || "MASKED", ...data });
          return;
        }
        runEdgeFileFallback();
      } catch {
        runEdgeFileFallback();
      }
    })();
    return true;
  }

  if (request.action === "PROCESS_IMAGE") {
    (async () => {
      try {
        const blob = base64ToBlob(request.base64Data, request.mimeType || "image/png");
        const formData = new FormData();
        formData.append("file", blob, request.filename || "image.png");

        const res = await fetch(`${GATEWAY_BASE}/api/gateway/process-image`, {
          method: "POST",
          body: formData
        });

        if (res.status === 403) {
          const errData = await res.json().catch(() => ({}));
          sendResponse({
            status: "BLOCKED",
            reason: errData.reason || errData.detail?.message || "Explicit / NCII Policy Violation"
          });
          return;
        }

        if (res.ok) {
          const isRedacted = res.headers.get("X-Cipher-Redacted") === "true";
          const redactionCount = parseInt(res.headers.get("X-Cipher-Redaction-Count") || "0", 10);
          const outBlob = await res.blob();
          const outBase64 = await blobToBase64(outBlob);

          sendResponse({
            status: "ALLOWED",
            isRedacted,
            redactionCount,
            base64Data: outBase64,
            mimeType: outBlob.type || request.mimeType || "image/png"
          });
          return;
        }

        sendResponse({ status: "PASSTHROUGH", error: `Server returned status ${res.status}` });
      } catch (err) {
        sendResponse({ status: "PASSTHROUGH", error: err.message });
      }
    })();
    return true;
  }

  if (request.action === "DEMASK_TEXT") {
    fetchWithTimeout(
      `${GATEWAY_BASE}/api/demask`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request.payload)
      },
      2000
    )
      .then((res) => res.json())
      .then((data) => sendResponse({ success: true, data }))
      .catch(() => {
        let out = String(request.payload?.text || "");
        const tmap = request.payload?.token_map || {};
        for (const [tok, realVal] of Object.entries(tmap)) {
          out = out.replaceAll(tok, realVal);
        }
        sendResponse({ success: true, data: { demasked_text: out } });
      });
    return true;
  }
});

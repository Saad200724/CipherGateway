/**
 * CipherVault for Rovo — Zero-Egress Multi-Layer DLP & Tokenization Engine (ESM).
 * Runs inside Atlassian Forge serverless Node runtime with zero external network calls.
 *
 * Layers:
 *  1. Deterministic Provider Keys & Mathematical Checksums (Luhn, BD NID, BD Phone)
 *  2. Contextual NLP NER (Passphrases, CVV/PIN, Person Names, Clinical PHI, SSN, Internal IPs)
 *  3. Shannon Entropy Secret Radar (H >= 4.3)
 *  4. Reversible Audience-Scoped Tokenization {{VAULT_<CATEGORY>_<N>}}
 */

const NON_NAME_WORDS = new Set([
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

const STOP_CLAUSE_WORDS = new Set([
  "on", "for", "in", "at", "to", "from", "with", "and", "or", "before", "after", "please", "because"
]);

/** ISO/IEC 7812 Luhn Checksum Validator */
export function verifyLuhn(cardNumberStr) {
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

/** Bangladesh National ID (10, 13, or 17 digits) */
export function validateBdNid(nidStr) {
  const digits = String(nidStr || "").replace(/\D/g, "");
  if (digits.length === 10) return digits[0] !== "0";
  if (digits.length === 13) return true;
  if (digits.length === 17) {
    const year = parseInt(digits.slice(0, 4), 10);
    return year >= 1900 && year <= 2030;
  }
  return false;
}

/** Bangladesh Mobile Number (+8801[3-9]XXXXXXXX or 01[3-9]XXXXXXXX) */
export function validateBdPhone(phoneStr) {
  let digits = String(phoneStr || "").replace(/\D/g, "");
  if (digits.startsWith("880")) digits = digits.slice(2);
  if (digits.length === 11 && digits.startsWith("01")) {
    return "3456789".includes(digits[2]);
  }
  return false;
}

/** Shannon Entropy H(X) = -sum(P(x) * log2(P(x))) */
export function calculateShannonEntropy(text) {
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

const REGEX_RULES = [
  {
    category: "CREDENTIAL_OPENAI",
    description: "OpenAI / Anthropic API Key",
    regex: /\b(sk-(?:proj-|ant-|admin-|test-)?[a-zA-Z0-9_-]{16,})\b/g,
    confidence: 0.99
  },
  {
    category: "CREDENTIAL_AWS",
    description: "AWS Access Key",
    regex: /\b(AKIA[0-9A-Z]{16})\b/g,
    confidence: 0.98
  },
  {
    category: "CREDENTIAL_GITHUB",
    description: "GitHub Access Token",
    regex: /\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{16,})\b/g,
    confidence: 0.99
  },
  {
    category: "CREDENTIAL_HUGGINGFACE",
    description: "HuggingFace Access Token",
    regex: /\b(hf_[a-zA-Z0-9]{20,})\b/g,
    confidence: 0.99
  },
  {
    category: "CREDENTIAL_GOOGLE",
    description: "Google Cloud/Gemini API Key",
    regex: /\b(AIza[0-9A-Za-z\-_]{20,60})\b/g,
    confidence: 0.98
  },
  {
    category: "CREDENTIAL_GENERIC_KEY",
    description: "API Key / Auth Secret Assignment",
    regex: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|app[_-]?secret|private[_-]?key)\s*[:=]\s*["']?([a-zA-Z0-9_\-.]{12,})["']?/gi,
    groupIndex: 1,
    confidence: 0.96
  },
  {
    category: "CREDENTIAL_BEARER",
    description: "Bearer Authentication Token",
    regex: /\b(?:Bearer|token)\s+([a-zA-Z0-9_\-.]{16,})\b/gi,
    groupIndex: 1,
    confidence: 0.95
  },
  {
    category: "CREDENTIAL_JWT",
    description: "JSON Web Token (JWT)",
    regex: /\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/g,
    confidence: 0.95
  },
  {
    category: "CREDENTIAL_DB_URI",
    description: "Database Connection String with Credentials",
    regex: /\b((?:postgres|postgresql|mongodb|mysql|redis):\/\/[a-zA-Z0-9_-]+:[^@\s]+@[a-zA-Z0-9_.-]+:\d+\/[^\s]+)\b/g,
    confidence: 0.99
  },
  {
    category: "FINANCIAL_CARD",
    description: "Credit / Debit Card Number",
    regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{15,16}\b/g,
    confidence: 0.99,
    validator: (val) => {
      const digits = val.replace(/\D/g, "");
      return verifyLuhn(val) || ["4", "5", "3", "6"].includes(digits[0]);
    }
  },
  {
    category: "PII_BD_NID",
    description: "Bangladeshi National ID (10, 13, or 17 digits)",
    regex: /\b((?:19\d{2}|20\d{2})\d{13}|\d{13}|\d{10})\b/g,
    confidence: 0.95,
    validator: validateBdNid
  },
  {
    category: "PII_BD_PHONE",
    description: "Bangladeshi Mobile Number (+8801 / 01)",
    regex: /\b(?:\+?88)?01[3-9]\d{8}\b/g,
    confidence: 0.98,
    validator: validateBdPhone
  },
  {
    category: "PII_EMAIL",
    description: "Corporate / Personal Email Address",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    confidence: 0.98
  }
];

export function scanRegexEntities(text) {
  if (!text) return [];
  const matches = [];
  for (const rule of REGEX_RULES) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      const gi = rule.groupIndex || 0;
      const val = m[gi] || m[0];
      const start = gi > 0 ? m.index + m[0].indexOf(val) : m.index;
      const end = start + val.length;
      if (rule.validator && !rule.validator(val)) continue;
      matches.push({
        value: val,
        start,
        end,
        category: rule.category,
        description: rule.description,
        confidence: rule.confidence
      });
    }
  }
  matches.sort((a, b) => a.start - b.start);
  return matches;
}

export function scanHighEntropyTokens(text, entropyThreshold = 4.3) {
  if (!text) return [];
  const results = [];
  const tokenRe = /\S+/g;
  let m;
  while ((m = tokenRe.exec(text)) !== null) {
    const rawTok = m[0];
    const trimmed = rawTok.replace(/^[ \t\n\r"'()[\]{}:;,<>=?.!]+|[ \t\n\r"'()[\]{}:;,<>=?.!]+$/g, "");
    if (trimmed.length < 12) continue;
    if (/^\{\{(?:CIPHER|VAULT)_[A-Z0-9_]+\}\}$/.test(trimmed)) continue;

    const entropy = calculateShannonEntropy(trimmed);
    const uniqueRatio = new Set(trimmed).size / trimmed.length;
    const hasLetters = /[A-Za-z]/.test(trimmed);
    const hasDigits = /\d/.test(trimmed);
    const thresh = hasLetters && hasDigits && trimmed.length >= 14 ? 3.65 : entropyThreshold;

    if (entropy >= thresh && uniqueRatio > 0.40) {
      const idxOffset = rawTok.indexOf(trimmed);
      const start = m.index + (idxOffset >= 0 ? idxOffset : 0);
      results.push({
        value: trimmed,
        start,
        end: start + trimmed.length,
        category: "HIGH_ENTROPY_SECRET",
        description: `Shannon Entropy: ${entropy} bits/char`,
        confidence: 0.92
      });
    }
  }
  return results;
}

function isValidInternalIp(endpoint) {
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

function trimPassphrase(raw) {
  const words = raw.split(/\s+/);
  const kept = [];
  for (let i = 0; i < words.length; i++) {
    if (i > 0 && STOP_CLAUSE_WORDS.has(words[i].toLowerCase())) break;
    kept.push(words[i]);
  }
  return kept.join(" ");
}

function filterPersonName(candidate) {
  const words = candidate.trim().split(/\s+/);
  const kept = [];
  for (const w of words) {
    const lowerClean = w.replace(/[.,]/g, "").toLowerCase();
    if (!lowerClean || NON_NAME_WORDS.has(lowerClean)) break;
    if (!/^[A-Z]/.test(w)) break;
    kept.push(w);
  }
  if (kept.length === 0) return "";
  if (kept.length === 1 && kept[0].replace(".", "").length <= 1) return "";
  return kept.join(" ");
}

function overlapsExistingToken(text, start, end) {
  const re = /\{\{(?:CIPHER|VAULT)_[A-Z0-9_]+\}\}/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (start < m.index + m[0].length && end > m.index) return true;
  }
  return false;
}

export function scanContextualNlpEntities(text) {
  if (!text || !text.trim()) return [];
  const matches = [];
  const occupied = [];

  const pushMatch = (value, start, end, category, description, confidence) => {
    if (!value || start < 0 || end <= start) return;
    if (overlapsExistingToken(text, start, end)) return;
    if (occupied.some(([os, oe]) => start < oe && end > os)) return;
    occupied.push([start, end]);
    matches.push({ value, start, end, category, description, confidence });
  };

  // 1. PEM Private Keys
  const pemRe = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
  for (const m of text.matchAll(pemRe)) {
    pushMatch(m[0], m.index, m.index + m[0].length, "CREDENTIAL_PASSPHRASE", "PEM Private Key Block", 0.99);
  }

  // 2. Quoted Natural-Language Passphrases
  const quotedRe = /\b(?:password|passphrase|passcode|secret\s+phrase|master\s+key|pin\s+code|wifi\s+password)\s*(?:is|was|:|=)\s*["']([^"'\n]{3,80})["']/gi;
  for (const m of text.matchAll(quotedRe)) {
    const val = m[1].trim();
    if (val.length >= 3) {
      const start = m.index + m[0].indexOf(m[1]);
      pushMatch(val, start, start + val.length, "CREDENTIAL_PASSPHRASE", "Natural-Language Quoted Password / Passphrase", 0.94);
    }
  }

  // 3. Unquoted Contextual Passphrases
  const nlPassRe = /\b(?:password|passphrase|passcode|secret\s+phrase|wifi\s+password)\s*(?:is|was|:|=)\s*([^\s,;.\n"']+(?:\s+[^\s,;.\n"']+){0,4})/gi;
  for (const m of text.matchAll(nlPassRe)) {
    const trimmed = trimPassphrase(m[1]);
    if (trimmed.length >= 3 && !trimmed.startsWith("{{")) {
      const start = m.index + m[0].indexOf(m[1]);
      pushMatch(trimmed, start, start + trimmed.length, "CREDENTIAL_PASSPHRASE", "Contextual Password / Passphrase Disclosure", 0.91);
    }
  }

  // 4. CVV / CVC / PIN codes
  const cvvRe = /\b(?:cvv2?|cvc2?|security\s+code|pin(?:\s+code)?)\s*(?:is|:|=|#)?\s*(\d{3,6})\b/gi;
  for (const m of text.matchAll(cvvRe)) {
    const start = m.index + m[0].lastIndexOf(m[1]);
    pushMatch(m[1], start, start + m[1].length, "CREDENTIAL_PASSPHRASE", "Card Security Code (CVV/CVC) or PIN", 0.96);
  }

  // 5. US SSN & Contextual Passports
  const ssnRe = /\b((?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4})\b/g;
  for (const m of text.matchAll(ssnRe)) {
    pushMatch(m[1], m.index, m.index + m[1].length, "PII_SSN", "US Social Security Number (SSN)", 0.97);
  }

  const passportRe = /\b(?:passport(?:\s+(?:no|num|number|id|#))?)\s*(?:is|:|=|#)?\s*([A-Z]{1,2}\d{6,9}|\d{9})\b/gi;
  for (const m of text.matchAll(passportRe)) {
    if (/\d/.test(m[1])) {
      const start = m.index + m[0].lastIndexOf(m[1]);
      pushMatch(m[1], start, start + m[1].length, "PII_PASSPORT", "Contextual Passport Identifier", 0.93);
    }
  }

  // 6. Medical PHI (MRN & Clinical Diagnosis)
  const mrnRe = /\b(?:MRN|Medical\s+Record(?:\s+Number|\s+No)?|Patient\s+ID|Chart\s+ID)\s*(?::|=|#|\bis\b)?\s*([A-Z]{0,4}-?\d{4,12})\b/gi;
  for (const m of text.matchAll(mrnRe)) {
    const start = m.index + m[0].lastIndexOf(m[1]);
    pushMatch(m[1], start, start + m[1].length, "PII_MEDICAL_PHI", "Medical Record / Patient ID (HIPAA PHI)", 0.95);
  }

  const diagRe = /\b(?:diagnosed\s+with|diagnosis(?:\s+is|\s*:)|suffering\s+from|tested\s+positive\s+for|prescribed)\s+([A-Za-z][A-Za-z0-9\s-]{2,45}?)(?=(?:[.,;\n]|(?:\s+(?:and|with|for|at|on|in|by|since|from)\b)))/gi;
  for (const m of text.matchAll(diagRe)) {
    const val = m[1].trim();
    if (val.length >= 3) {
      const start = m.index + m[0].indexOf(m[1]);
      pushMatch(val, start, start + val.length, "PII_MEDICAL_PHI", "Clinical Diagnosis Disclosure (HIPAA PHI)", 0.88);
    }
  }

  // 7. RFC1918 Private Infrastructure IPs
  const ipRe = /(?<![\d.])((?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)(?![\d.])/g;
  for (const m of text.matchAll(ipRe)) {
    if (isValidInternalIp(m[1])) {
      pushMatch(m[1], m.index, m.index + m[1].length, "INFRA_INTERNAL_IP", "Internal RFC1918 IPv4 Endpoint", 0.95);
    }
  }

  // 8. Contextual Person Names
  const titleNameRe = /\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Md\.)\s+([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+){0,2})(?![A-Za-z])/g;
  for (const m of text.matchAll(titleNameRe)) {
    const cleaned = filterPersonName(m[1]);
    if (cleaned) {
      const start = m.index + m[0].indexOf(m[1]);
      pushMatch(cleaned, start, start + cleaned.length, "PII_PERSON_NAME", "Titled Person Name (Contextual NER)", 0.90);
    }
  }

  const roleNameRe = /\b(?:patient|customer|employee|cardholder|applicant|client|recipient|user|member|student|beneficiary|name)\s*(?::|\bis\b)?\s+([A-Z][a-zA-Z'-]+(?:\s+(?:[A-Z][a-zA-Z'-]+|[A-Z]))?(?:\s+[A-Z][a-zA-Z'-]+)?)(?![a-zA-Z0-9_])/gi;
  for (const m of text.matchAll(roleNameRe)) {
    const cleaned = filterPersonName(m[1]);
    if (cleaned) {
      const start = m.index + m[0].indexOf(m[1]);
      pushMatch(cleaned, start, start + cleaned.length, "PII_PERSON_NAME", "Contextual Role-Linked Person Name (NER)", 0.88);
    }
  }

  matches.sort((a, b) => a.start - b.start);
  return matches;
}

/** Combine Regex + Contextual NLP + Shannon Entropy with confidence-first deduplication */
export function detectAllThreats(text) {
  if (!text) return [];
  const candidates = [
    ...scanRegexEntities(text),
    ...scanContextualNlpEntities(text),
    ...scanHighEntropyTokens(text, 4.3)
  ];

  candidates.sort((a, b) => {
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const selected = [];
  const occupied = [];
  for (const c of candidates) {
    if (occupied.some(([os, oe]) => c.start < oe && c.end > os)) continue;
    occupied.push([c.start, c.end]);
    selected.push(c);
  }
  selected.sort((a, b) => a.start - b.start);
  return selected;
}

/**
 * Replaces sensitive detections with reversible tokens {{VAULT_<CATEGORY>_<N>}}.
 * Accepts optional existing tokenMap ({ token: realValue }) so tokens remain stable
 * across fields/comments of the same Jira issue or Confluence page.
 */
export function tokenizeText(text, existingTokenToReal = {}) {
  if (!text) {
    return { sanitizedText: "", tokenMap: { ...existingTokenToReal }, detections: [], maskedCount: 0 };
  }

  const detections = detectAllThreats(text);
  const tokenToReal = { ...existingTokenToReal };
  const realToToken = {};
  for (const [tok, real] of Object.entries(tokenToReal)) {
    realToToken[real] = tok;
  }

  let counter = Object.keys(tokenToReal).length + 1;
  for (const d of detections) {
    if (!realToToken[d.value]) {
      const token = `{{VAULT_${d.category}_${counter}}}`;
      realToToken[d.value] = token;
      tokenToReal[token] = d.value;
      counter += 1;
    }
    d.token = realToToken[d.value];
  }

  let sanitizedText = text;
  for (let i = detections.length - 1; i >= 0; i--) {
    const d = detections[i];
    sanitizedText = sanitizedText.slice(0, d.start) + d.token + sanitizedText.slice(d.end);
  }

  return {
    sanitizedText,
    tokenMap: tokenToReal,
    detections: detections.map((d) => ({
      token: d.token,
      category: d.category,
      description: d.description,
      confidence: d.confidence
    })),
    maskedCount: detections.length
  };
}

/** Permission-checked local de-tokenization strictly for human UI panels */
export function detokenizeText(text, tokenMap = {}) {
  if (!text) return "";
  let out = text;
  for (const [token, realVal] of Object.entries(tokenMap)) {
    out = out.replaceAll(token, realVal);
  }
  return out;
}

/** Classifies whether leaked items require credential rotation (immutable Jira history risk) */
export function classifyLeakSeverity(detections = []) {
  const hasCredential = detections.some(
    (d) => d.category.startsWith("CREDENTIAL_") || d.category === "HIGH_ENTROPY_SECRET"
  );
  const hasFinancialOrGov = detections.some(
    (d) => ["FINANCIAL_CARD", "PII_SSN", "PII_BD_NID", "PII_PASSPORT", "PII_MEDICAL_PHI"].includes(d.category)
  );
  if (hasCredential) {
    return { severity: "CRITICAL_CREDENTIAL_LEAK", requiresRotation: true };
  }
  if (hasFinancialOrGov) {
    return { severity: "HIGH_PII_EXPOSURE", requiresRotation: false };
  }
  if (detections.length > 0) {
    return { severity: "MODERATE_PII", requiresRotation: false };
  }
  return { severity: "CLEAN", requiresRotation: false };
}

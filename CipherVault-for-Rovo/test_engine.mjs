import assert from "node:assert/strict";
import {
  verifyLuhn,
  validateBdNid,
  validateBdPhone,
  calculateShannonEntropy,
  detectAllThreats,
  tokenizeText,
  detokenizeText,
  classifyLeakSeverity
} from "./src/dlp/engine.mjs";

console.log("Running CipherVault for Rovo DLP Engine Tests...");

// 1. Checksum Validators
assert.equal(verifyLuhn("4242-4242-4242-4242"), true);
assert.equal(verifyLuhn("4242-4242-4242-4243"), false);
assert.equal(validateBdNid("1994123456789"), true);
assert.equal(validateBdPhone("+8801711223344"), true);
assert.ok(calculateShannonEntropy("xK9#mP2$vL8@qR5!wZ3&nT7") >= 4.0);

// 2. Credential + Financial Card Tokenization & Reversible De-tokenization
const sampleTicket =
  "Customer Rahim Uddin called from 01711223344 regarding Visa 4242-4242-4242-4242 (CVV 892). Debug key: AKIAIOSFODNN7EXAMPLE on 10.24.8.12:6379.";
const tokResult = tokenizeText(sampleTicket);

assert.equal(tokResult.maskedCount, 6, `Expected 6 detections, got ${tokResult.maskedCount}`);
assert.ok(!tokResult.sanitizedText.includes("Rahim Uddin"));
assert.ok(!tokResult.sanitizedText.includes("01711223344"));
assert.ok(!tokResult.sanitizedText.includes("4242-4242-4242-4242"));
assert.ok(!tokResult.sanitizedText.includes("892"));
assert.ok(!tokResult.sanitizedText.includes("AKIAIOSFODNN7EXAMPLE"));
assert.ok(!tokResult.sanitizedText.includes("10.24.8.12:6379"));
assert.ok(tokResult.sanitizedText.includes("{{VAULT_CREDENTIAL_AWS_"));

// Human permission-checked reveal round-trip
const restored = detokenizeText(tokResult.sanitizedText, tokResult.tokenMap);
assert.equal(restored, sampleTicket, "Reversible detokenization must restore exact original ticket text");

// 3. Token Stability across Fields / Comments
const followUpComment = "Follow-up from 01711223344: same issue persists.";
const tok2 = tokenizeText(followUpComment, tokResult.tokenMap);
const phoneTok = Object.entries(tokResult.tokenMap).find(([, v]) => v === "01711223344")[0];
assert.ok(tok2.sanitizedText.includes(phoneTok), "Token must stay consistent across comments of the same issue");

// 4. Contextual NLP (Passphrases, Medical PHI, SSN)
const phiSample = "Patient Tanvir Ahmed (SSN 123-45-6789, MRN-884129) has password is correct horse battery.";
const phiTok = tokenizeText(phiSample);
assert.ok(!phiTok.sanitizedText.includes("Tanvir Ahmed"));
assert.ok(!phiTok.sanitizedText.includes("123-45-6789"));
assert.ok(!phiTok.sanitizedText.includes("MRN-884129"));
assert.ok(!phiTok.sanitizedText.includes("correct horse battery"));

// 5. Clean Baseline (Zero False Positives)
const cleanTicket = "Process customer subscription renewal for quarterly cloud billing using PostgreSQL index optimization.";
const cleanDetections = detectAllThreats(cleanTicket);
assert.equal(cleanDetections.length, 0, `Expected 0 false positives, got ${JSON.stringify(cleanDetections)}`);

// 6. Leak Severity & Key Rotation Classification
const credSeverity = classifyLeakSeverity(tokResult.detections);
assert.equal(credSeverity.severity, "CRITICAL_CREDENTIAL_LEAK");
assert.equal(credSeverity.requiresRotation, true);

const piiOnly = tokenizeText("Customer called from +8801711223344 regarding delivery.");
const piiSeverity = classifyLeakSeverity(piiOnly.detections);
assert.equal(piiSeverity.severity, "MODERATE_PII");
assert.equal(piiSeverity.requiresRotation, false);

console.log("ALL 6 CIPHERVAULT ENGINE ASSERTIONS PASSED CLEANLY!");

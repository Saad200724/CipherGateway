package com.ciphergateway.shield.core

data class DetectedThreat(
    val value: String,
    val start: Int,
    val end: Int,
    val category: String,
    val description: String,
    val confidence: Double = 0.95
)

data class AppliedMasking(
    val token: String,
    val originalPreview: String,
    val category: String,
    val description: String
)

data class InjectionResult(
    val isBlocked: Boolean,
    val riskScore: Double,
    val threatLevel: String,
    val reasons: List<String>
)

data class MaskResult(
    val sanitizedText: String,
    val appliedMaskings: List<AppliedMasking>,
    val detectedThreats: List<DetectedThreat>,
    val sessionId: String,
    val latencyMs: Double
)

data class AuditEntry(
    val seq: Int,
    val timestamp: String,
    val eventType: String,
    val latencyMs: Double,
    val metadata: Map<String, Any>,
    val prevHash: String,
    val sha256: String
)

data class WiretapEntry(
    val id: String,
    val timestamp: String,
    val channel: String,
    val sanitizedPayload: String,
    val maskCount: Int
)

data class BenchmarkSummary(
    val totalCases: Int,
    val tp: Int,
    val fp: Int,
    val fn: Int,
    val tnCleanCases: Int,
    val cleanTotal: Int,
    val precision: Double,
    val recall: Double,
    val f1Score: Double,
    val cleanFpr: Double,
    val injectionRecall: Double,
    val injectionFp: Int,
    val vaultRoundtripPass: Int,
    val vaultRoundtripTotal: Int,
    val p50Ms: Double,
    val p95Ms: Double,
    val failures: List<String>
)

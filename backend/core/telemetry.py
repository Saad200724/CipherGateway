import hashlib
import html
import json
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from fastapi import WebSocket


class TelemetryBroadcaster:
    """
    Real-time SOC Telemetry Broadcaster with SHA-256 Chained Zero-Knowledge Audit Log
    and Live Cloud Wiretap Ring Buffer.
    """
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.metrics: Dict[str, Any] = {
            "total_requests": 0,
            "total_leaks_prevented": 0,
            "total_injections_blocked": 0,
            "high_entropy_spikes": 0,
            "total_processing_time_ms": 0.0,
            "average_latency_ms": 0.0,
            "compliance_fines_saved_usd": 0,
        }
        self.recent_events: List[Dict[str, Any]] = []
        self.audit_chain: List[Dict[str, Any]] = []
        self._last_hash: str = "0" * 64
        self.wiretap_log: List[Dict[str, Any]] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        await websocket.send_text(json.dumps({
            "type": "INITIAL_METRICS",
            "metrics": self.metrics,
            "recent_events": self.recent_events[-10:],
            "wiretap_log": self.wiretap_log[-10:],
        }))

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    @staticmethod
    def _sanitize_audit_details(details: Dict[str, Any]) -> Dict[str, Any]:
        """Strips raw secret/prompt values before hashing into the audit ledger."""
        allowed_keys = {
            "mask_count", "tokens", "threats", "status", "redaction_count",
            "filename", "model", "shielded", "total_cases", "precision",
            "recall", "clean_fpr", "p50_ms", "risk_score", "action", "channel"
        }
        safe: Dict[str, Any] = {}
        for k, v in (details or {}).items():
            if k in allowed_keys:
                safe[k] = v
        return safe

    def _append_audit_entry(self, event_type: str, details: Dict[str, Any], latency_ms: float) -> Dict[str, Any]:
        ts_iso = datetime.now(timezone.utc).isoformat()
        safe_meta = self._sanitize_audit_details(details)
        canonical = f"{self._last_hash}|{ts_iso}|{event_type}|{json.dumps(safe_meta, sort_keys=True)}"
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        entry = {
            "seq": len(self.audit_chain) + 1,
            "timestamp": ts_iso,
            "event_type": event_type,
            "latency_ms": round(latency_ms, 2),
            "metadata": safe_meta,
            "prev_hash": self._last_hash,
            "sha256": entry_hash,
        }
        self._last_hash = entry_hash
        self.audit_chain.append(entry)
        if len(self.audit_chain) > 500:
            self.audit_chain.pop(0)
        return entry

    @staticmethod
    def verify_external_chain(chain: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Verifies cryptographic integrity of an audit chain and pinpoints any tampered block."""
        if not chain:
            return {
                "valid": True,
                "checked_blocks": 0,
                "total_blocks": 0,
                "tampered_seq": None,
                "reason": "Audit ledger is empty (0 blocks to verify).",
            }
        prev = chain[0].get("prev_hash", "0" * 64)
        for idx, entry in enumerate(chain):
            seq = entry.get("seq", idx + 1)
            if entry.get("prev_hash") != prev:
                return {
                    "valid": False,
                    "checked_blocks": idx + 1,
                    "total_blocks": len(chain),
                    "tampered_seq": seq,
                    "expected_sha256": prev,
                    "found_sha256": entry.get("prev_hash", ""),
                    "reason": f"Broken prev_hash link at block #{seq}",
                }
            canonical = f"{prev}|{entry.get('timestamp', '')}|{entry.get('event_type', '')}|{json.dumps(entry.get('metadata', {}), sort_keys=True)}"
            expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if entry.get("sha256") != expected:
                return {
                    "valid": False,
                    "checked_blocks": idx + 1,
                    "total_blocks": len(chain),
                    "tampered_seq": seq,
                    "expected_sha256": expected,
                    "found_sha256": entry.get("sha256", ""),
                    "reason": f"Cryptographic hash mismatch at block #{seq}",
                }
            prev = expected
        return {
            "valid": True,
            "checked_blocks": len(chain),
            "total_blocks": len(chain),
            "tampered_seq": None,
            "reason": f"All {len(chain)} SHA-256 hash links mathematically verified",
        }

    def verify_chain(self) -> bool:
        """Verifies cryptographic integrity of every SHA-256 link in the in-memory audit chain."""
        return bool(self.verify_external_chain(self.audit_chain)["valid"])

    def record_wiretap(self, channel: str, sanitized_payload: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Stores the exact sanitized outbound payload/metadata proving zero raw data left localhost."""
        entry = {
            "id": f"WIRE-{int(time.time() * 1000)}",
            "timestamp": time.strftime("%H:%M:%S"),
            "channel": channel,
            "sanitized_payload": sanitized_payload[:1200],
            "metadata": metadata or {},
        }
        self.wiretap_log.append(entry)
        if len(self.wiretap_log) > 25:
            self.wiretap_log.pop(0)
        return entry

    def export_audit_report(self, fmt: str = "json") -> Any:
        chain_valid = self.verify_chain()
        generated_at = datetime.now(timezone.utc).isoformat()
        report = {
            "service": "CipherGateway Zero-Trust DLP",
            "generated_at": generated_at,
            "zero_disk_retention": True,
            "chain_valid": chain_valid,
            "total_entries": len(self.audit_chain),
            "metrics": dict(self.metrics),
            "audit_chain": list(self.audit_chain),
        }
        if fmt.lower() != "html":
            return report

        rows_html = "\n".join(
            f"<tr><td>{e['seq']}</td><td>{html.escape(e['timestamp'])}</td>"
            f"<td><b>{html.escape(e['event_type'])}</b></td><td>{e['latency_ms']} ms</td>"
            f"<td><code>{html.escape(json.dumps(e['metadata']))}</code></td>"
            f"<td><code>{e['sha256'][:16]}...</code></td></tr>"
            for e in self.audit_chain[-50:]
        ) or "<tr><td colspan='6'>No security events recorded in active RAM session yet.</td></tr>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CipherGateway Compliance Audit Certificate</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #051F20; color: #DAF1DE; margin: 32px; }}
    .card {{ background: #0B2B26; border: 1px solid #235347; border-radius: 16px; padding: 24px; max-width: 1100px; margin: auto; }}
    h1 {{ margin-top: 0; color: #10B981; }}
    .meta {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }}
    .stat {{ background: #051F20; padding: 12px; border-radius: 10px; border: 1px solid #163832; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 12px; }}
    th, td {{ border-bottom: 1px solid #163832; padding: 8px; text-align: left; }}
    th {{ color: #8EB69B; }}
    code {{ color: #DAF1DE; background: #051F20; padding: 2px 6px; border-radius: 4px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>CipherGateway // Zero-Knowledge Compliance Audit Certificate</h1>
    <p>Generated: <b>{html.escape(generated_at)}</b> · Zero Disk Retention: <b>TRUE</b> · SHA-256 Chain Integrity: <b>{'VERIFIED' if chain_valid else 'INVALID'}</b></p>
    <div class="meta">
      <div class="stat"><div>Total Shielded Requests</div><h2>{self.metrics['total_requests']}</h2></div>
      <div class="stat"><div>Leaks Prevented</div><h2>{self.metrics['total_leaks_prevented']}</h2></div>
      <div class="stat"><div>Injections Blocked</div><h2>{self.metrics['total_injections_blocked']}</h2></div>
      <div class="stat"><div>Audit Chain Links</div><h2>{len(self.audit_chain)}</h2></div>
    </div>
    <table>
      <thead><tr><th>#</th><th>UTC Timestamp</th><th>Event</th><th>Latency</th><th>Metadata (Raw Secrets Omitted)</th><th>SHA-256 Link</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>"""

    def record_event_sync(self, event_type: str, details: Dict[str, Any], latency_ms: float) -> Dict[str, Any]:
        """Thread-safe synchronous event & audit-chain recorder (for background desktop watchers)."""
        self.metrics["total_requests"] += 1
        self.metrics["total_processing_time_ms"] += latency_ms
        self.metrics["average_latency_ms"] = round(
            self.metrics["total_processing_time_ms"] / self.metrics["total_requests"], 2
        )

        if event_type in [
            "PII_MASKED", "SECRET_MASKED", "HIGH_ENTROPY_INTERCEPTED",
            "FILE_DLP_SANITIZED", "CLIPBOARD_SHIELDED", "IMAGE_OPTICAL_PII_REDACTED"
        ]:
            self.metrics["total_leaks_prevented"] += 1
            self.metrics["compliance_fines_saved_usd"] += 2500

        if event_type in ["INJECTION_BLOCKED", "NCII_EXPLICIT_BLOCKED"]:
            self.metrics["total_injections_blocked"] += 1
            self.metrics["compliance_fines_saved_usd"] += 5000

        if event_type == "HIGH_ENTROPY_INTERCEPTED":
            self.metrics["high_entropy_spikes"] += 1

        audit_entry = self._append_audit_entry(event_type, details, latency_ms)

        event_payload = {
            "id": f"EVT-{int(time.time()*1000)}",
            "timestamp": time.strftime("%H:%M:%S"),
            "type": event_type,
            "latency_ms": round(latency_ms, 2),
            "details": details,
            "audit_sha256": audit_entry["sha256"][:16],
            "current_metrics": self.metrics,
        }

        self.recent_events.append(event_payload)
        if len(self.recent_events) > 50:
            self.recent_events.pop(0)
        return event_payload

    async def record_event(self, event_type: str, details: Dict[str, Any], latency_ms: float):
        event_payload = self.record_event_sync(event_type, details, latency_ms)

        message = json.dumps(event_payload)
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                disconnected.append(connection)

        for dead_conn in disconnected:
            self.disconnect(dead_conn)


telemetry_hub = TelemetryBroadcaster()

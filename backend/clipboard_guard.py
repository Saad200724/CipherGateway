"""
Lightweight System-Wide Desktop Clipboard Guard (<10MB RAM, Opt-In).
Protects native Desktop applications (ChatGPT Desktop, Claude Desktop, Cursor, Slack)
by scanning copied text on Windows/macOS/Linux when explicitly enabled.
OFF by default so normal developer copy-paste is never disturbed unexpectedly.
"""

import ctypes
import os
import sys
import threading
import time
from typing import Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.detector import detect_all_threats
from core.vault import vault_instance
from core.telemetry import telemetry_hub


def _read_clipboard_text() -> Optional[str]:
    if sys.platform == "win32":
        CF_UNICODETEXT = 13
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        user32.OpenClipboard.argtypes = [ctypes.c_void_p]
        user32.GetClipboardData.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        if not user32.OpenClipboard(None):
            return None
        try:
            handle = user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return None
            ptr = kernel32.GlobalLock(handle)
            if not ptr:
                return None
            try:
                return ctypes.wstring_at(ptr)
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        txt = root.clipboard_get()
        root.destroy()
        return txt
    except Exception:
        return None


def _write_clipboard_text(text: str) -> bool:
    if sys.platform == "win32":
        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        user32.SetClipboardData.restype = ctypes.c_void_p

        encoded = text.encode("utf-16-le") + b"\x00\x00"
        h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not h_mem:
            return False
        ptr = kernel32.GlobalLock(h_mem)
        if not ptr:
            return False
        ctypes.memmove(ptr, encoded, len(encoded))
        kernel32.GlobalUnlock(h_mem)

        if not user32.OpenClipboard(None):
            return False
        try:
            user32.EmptyClipboard()
            user32.SetClipboardData(CF_UNICODETEXT, h_mem)
            return True
        finally:
            user32.CloseClipboard()
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
        root.destroy()
        return True
    except Exception:
        return False


class ClipboardGuard:
    """Opt-in background clipboard firewall protecting native Desktop apps."""

    def __init__(self, poll_interval: float = 0.6):
        self.enabled: bool = False
        self.poll_interval = poll_interval
        self.mask_mode: str = "token"
        self.shielded_count: int = 0
        self.last_sanitized_at: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._last_seen_text: str = ""
        self._session_id: str = vault_instance.create_session()

    def start(self) -> Dict[str, object]:
        if self.enabled:
            return self.status()
        self.enabled = True
        self._stop_event.clear()
        self._last_seen_text = _read_clipboard_text() or ""
        self._thread = threading.Thread(target=self._loop, daemon=True, name="CipherClipboardGuard")
        self._thread.start()
        return self.status()

    def stop(self) -> Dict[str, object]:
        self.enabled = False
        self._stop_event.set()
        return self.status()

    def status(self) -> Dict[str, object]:
        return {
            "enabled": self.enabled,
            "shielded_count": self.shielded_count,
            "last_sanitized_at": self.last_sanitized_at,
            "platform": sys.platform,
        }

    def scan_once(self) -> int:
        """Performs a single non-blocking clipboard check & sanitization cycle."""
        cur = _read_clipboard_text()
        if not cur or cur == self._last_seen_text or "{{CIPHER_" in cur or vault_instance.is_active_token(cur):
            self._last_seen_text = cur or ""
            return 0
        threats = detect_all_threats(cur)
        if not threats:
            self._last_seen_text = cur
            return 0
        sanitized, applied = vault_instance.mask_text(cur, threats, self._session_id, mode=self.mask_mode)
        if applied and sanitized != cur and _write_clipboard_text(sanitized):
            self._last_seen_text = sanitized
            self.shielded_count += len(applied)
            self.last_sanitized_at = time.strftime("%H:%M:%S")
            telemetry_hub.record_wiretap(
                channel="DESKTOP_CLIPBOARD_GUARD",
                sanitized_payload=sanitized,
                metadata={"mask_count": len(applied)},
            )
            telemetry_hub.record_event_sync(
                "CLIPBOARD_SHIELDED",
                {
                    "mask_count": len(applied),
                    "tokens": [m["token"] for m in applied],
                    "threats": [m["description"] for m in applied],
                    "channel": "DESKTOP_CLIPBOARD_GUARD",
                },
                0.2,
            )
            return len(applied)
        return 0

    def _loop(self):
        while not self._stop_event.is_set() and self.enabled:
            try:
                self.scan_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval)


clipboard_guard = ClipboardGuard()

if __name__ == "__main__":
    print("[CipherGateway] Desktop Clipboard Guard active (Ctrl+C to stop)...")
    clipboard_guard.start()
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        clipboard_guard.stop()
        print("\nStopped.")

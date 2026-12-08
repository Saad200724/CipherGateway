"""
Windows 10/11 System-Wide AI Sentinel:
  - Active Foreground App Detection (ChatGPT Desktop, Claude, Cursor, VS Code, Chrome, Edge, Slack)
  - Global Win32 Hotkeys (No Admin Required):
      * Ctrl+Shift+S : Shield focused input box in ANY Windows app (masks secrets / blocks jailbreaks)
      * Ctrl+Shift+D : De-mask highlighted {{CIPHER_*}} AI response in RAM
      * Ctrl+Shift+X : Redact screenshot/image currently on Windows Clipboard (Win+Shift+S) via RapidOCR ONNX
  - Clipboard PNG Reader & Writer (CF_DIB)
"""

import asyncio
import ctypes
import ctypes.wintypes as wintypes
import io
import os
import sys
import threading
import time
from typing import Callable, Dict, Optional, Tuple

from PIL import Image, ImageGrab

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from clipboard_guard import _read_clipboard_text, _write_clipboard_text, clipboard_guard
from core.detector import detect_all_threats
from core.injection_shield import analyze_prompt_injection
from core.telemetry import telemetry_hub
from core.vault import vault_instance
from engine_vision import process_image_in_memory

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_NOREPEAT = 0x4000

VK_CONTROL = 0x11
VK_SHIFT = 0x10
VK_A = 0x41
VK_C = 0x43
VK_V = 0x56
VK_D = 0x44
VK_S = 0x53
VK_X = 0x58

WM_HOTKEY = 0x0312
WM_QUIT = 0x0012
CF_DIB = 8
GMEM_MOVEABLE = 0x0002
KEYEVENTF_KEYUP = 0x0002

HOTKEY_SHIELD_INPUT = 101
HOTKEY_DEMASK_REPLY = 102
HOTKEY_REDACT_CLIP_IMG = 103

ACTIVE_MASK_MODE: str = "token"


def set_active_mask_mode(mode: str) -> None:
    global ACTIVE_MASK_MODE
    ACTIVE_MASK_MODE = "synthetic" if str(mode).strip().lower() == "synthetic" else "token"
    clipboard_guard.mask_mode = ACTIVE_MASK_MODE

TARGET_APP_HINTS: Dict[str, str] = {
    "chatgpt": "ChatGPT Desktop",
    "claude": "Claude Desktop",
    "cursor": "Cursor AI",
    "visual studio code": "VS Code",
    "copilot": "Microsoft Copilot",
    "perplexity": "Perplexity",
    "gemini": "Google Gemini",
    "grok": "Grok",
    "chrome": "Google Chrome",
    "edge": "Microsoft Edge",
    "slack": "Slack",
    "discord": "Discord",
    "whatsapp": "WhatsApp",
    "notepad": "Notepad",
}


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_void_p),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("ki", KEYBDINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]


def get_foreground_app_label() -> str:
    try:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return "Desktop"
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return "Desktop"
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()
        lower = title.lower()
        for key, friendly in TARGET_APP_HINTS.items():
            if key in lower:
                return friendly
        return title[:28] if title else "Desktop"
    except Exception:
        return "Desktop"


def _send_key_combo(*vk_codes: int) -> None:
    inputs = []
    for vk in vk_codes:
        inp = INPUT()
        inp.type = 1  # INPUT_KEYBOARD
        inp.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0, time=0, dwExtraInfo=None)
        inputs.append(inp)
    for vk in reversed(vk_codes):
        inp = INPUT()
        inp.type = 1
        inp.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=None)
        inputs.append(inp)
    arr = (INPUT * len(inputs))(*inputs)
    user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))


def write_png_bytes_to_clipboard(png_bytes: bytes) -> bool:
    """Writes a PNG image onto the Windows clipboard as CF_DIB for instant Ctrl+V pasting."""
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        bmp_buf = io.BytesIO()
        img.save(bmp_buf, format="BMP")
        dib_data = bmp_buf.getvalue()[14:]  # strip 14-byte BITMAPFILEHEADER

        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        user32.SetClipboardData.restype = ctypes.c_void_p

        h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(dib_data))
        if not h_mem:
            return False
        ptr = kernel32.GlobalLock(h_mem)
        if not ptr:
            return False
        ctypes.memmove(ptr, dib_data, len(dib_data))
        kernel32.GlobalUnlock(h_mem)

        if not user32.OpenClipboard(None):
            return False
        try:
            user32.EmptyClipboard()
            user32.SetClipboardData(CF_DIB, h_mem)
            return True
        finally:
            user32.CloseClipboard()
    except Exception:
        return False


def shield_active_input_box(app_label: Optional[str] = None) -> Tuple[str, int]:
    """Selects all & copies active app text, masks/blocks in RAM, and pastes sanitized text back."""
    target = app_label or get_foreground_app_label()
    _send_key_combo(VK_CONTROL, VK_A)
    time.sleep(0.06)
    _send_key_combo(VK_CONTROL, VK_C)
    time.sleep(0.09)

    raw_text = _read_clipboard_text() or ""
    if not raw_text.strip():
        return f"No editable text captured in {target}", 0

    t0 = time.perf_counter()
    inj = analyze_prompt_injection(raw_text)
    if inj["is_blocked"]:
        dt_ms = round((time.perf_counter() - t0) * 1000, 2)
        blocked_text = "[BLOCKED BY CIPHERGATEWAY: Adversarial Prompt Injection Quarantined]"
        _write_clipboard_text(blocked_text)
        time.sleep(0.05)
        _send_key_combo(VK_CONTROL, VK_V)
        telemetry_hub.record_wiretap(f"WIN_APP ({target})", "[HTTP 403 QUARANTINED]", {"status": "BLOCKED"})
        asyncio.run(
            telemetry_hub.record_event(
                "INJECTION_BLOCKED",
                {"channel": f"WIN_APP:{target}", "risk_score": inj["risk_score"], "action": "QUARANTINED"},
                dt_ms,
            )
        )
        return f"BLOCKED Prompt Injection in {target}", -1

    threats = detect_all_threats(raw_text)
    if not threats:
        return f"Verified Clean in {target} (0 secrets)", 0

    sid = vault_instance.create_session()
    sanitized, applied = vault_instance.mask_text(raw_text, threats, sid, mode=ACTIVE_MASK_MODE)
    dt_ms = round((time.perf_counter() - t0) * 1000, 2)
    if applied and sanitized != raw_text:
        _write_clipboard_text(sanitized)
        time.sleep(0.05)
        _send_key_combo(VK_CONTROL, VK_V)
        telemetry_hub.record_wiretap(f"WIN_APP ({target})", sanitized, {"mask_count": len(applied)})
        asyncio.run(
            telemetry_hub.record_event(
                "PII_MASKED",
                {
                    "channel": f"WIN_APP:{target}",
                    "mask_count": len(applied),
                    "tokens": [m["token"] for m in applied],
                    "threats": [m["description"] for m in applied],
                },
                dt_ms,
            )
        )
        return f"Shielded {len(applied)} secrets in {target}", len(applied)
    return f"Verified Clean in {target}", 0


def demask_highlighted_reply(app_label: Optional[str] = None) -> Tuple[str, int, str]:
    """Copies highlighted text containing {{CIPHER_*}} tokens or Ghost Twins and restores real values in RAM."""
    target = app_label or get_foreground_app_label()
    _send_key_combo(VK_CONTROL, VK_C)
    time.sleep(0.09)
    raw = _read_clipboard_text() or ""
    if not raw.strip():
        return "No text selected for de-masking.", 0, raw

    restored, restored_count = vault_instance.demask_any_session(raw)
    if restored_count > 0:
        _write_clipboard_text(restored)
        return f"Restored {restored_count} items from RAM ({target})", restored_count, restored
    return "No active tokens or Ghost Twins matched in RAM.", 0, raw


def redact_clipboard_image() -> Tuple[bool, str, Optional[bytes], Optional[bytes], list, float]:
    """Reads an image from Windows Clipboard, redacts secrets in RAM via RapidOCR ONNX, and puts safe PNG back."""
    t0 = time.perf_counter()
    clip_obj = ImageGrab.grabclipboard()
    pil_img: Optional[Image.Image] = None
    if isinstance(clip_obj, Image.Image):
        pil_img = clip_obj
    elif isinstance(clip_obj, list) and clip_obj:
        first_path = clip_obj[0]
        if isinstance(first_path, str) and os.path.isfile(first_path):
            try:
                pil_img = Image.open(first_path)
            except Exception:
                pil_img = None

    if pil_img is None:
        return False, "No screenshot/image found on Windows Clipboard (press Win+Shift+S first).", None, None, [], 0.0

    raw_buf = io.BytesIO()
    pil_img.convert("RGB").save(raw_buf, format="PNG")
    raw_bytes = raw_buf.getvalue()

    is_blocked, reason, out_bytes, threats = asyncio.run(
        process_image_in_memory(raw_bytes, filename="clipboard_screenshot.png")
    )
    dt_ms = round((time.perf_counter() - t0) * 1000, 2)

    if is_blocked:
        telemetry_hub.record_wiretap("WIN_CLIPBOARD_VISION", f"[BLOCKED] {reason}", {"status": "BLOCKED"})
        return True, f"BLOCKED: {reason}", raw_bytes, None, [], dt_ms

    if threats and out_bytes:
        write_png_bytes_to_clipboard(out_bytes)
        telemetry_hub.record_wiretap(
            "WIN_CLIPBOARD_VISION",
            f"[PNG REDACTED] {len(threats)} regions black-boxed & copied to clipboard",
            {"redaction_count": len(threats)},
        )
        return False, f"Redacted {len(threats)} secret(s) — safe PNG copied to Clipboard (Ctrl+V ready)!", raw_bytes, out_bytes, threats, dt_ms

    return False, "Clipboard image verified clean (0 secrets).", raw_bytes, raw_bytes, [], dt_ms


class GlobalHotkeyManager:
    """Runs Win32 RegisterHotKey loop on a dedicated background thread."""

    def __init__(self, on_status: Optional[Callable[[str, bool], None]] = None):
        self.on_status = on_status
        self._thread: Optional[threading.Thread] = None
        self._thread_id: Optional[int] = None
        self.active: bool = False

    def start(self) -> bool:
        if self.active:
            return True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="CipherHotkeys")
        self._thread.start()
        return True

    def stop(self) -> None:
        self.active = False
        if self._thread_id:
            try:
                user32.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
            except Exception:
                pass

    def _emit(self, msg: str, is_alert: bool = False) -> None:
        if self.on_status:
            try:
                self.on_status(msg, is_alert)
            except Exception:
                pass

    def _loop(self) -> None:
        self._thread_id = kernel32.GetCurrentThreadId()
        user32.RegisterHotKey(None, HOTKEY_SHIELD_INPUT, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_S)
        user32.RegisterHotKey(None, HOTKEY_DEMASK_REPLY, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_D)
        user32.RegisterHotKey(None, HOTKEY_REDACT_CLIP_IMG, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_X)
        self.active = True

        msg = wintypes.MSG()
        while self.active and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            if msg.message == WM_HOTKEY:
                hk_id = msg.wParam
                if hk_id == HOTKEY_SHIELD_INPUT:
                    status_msg, count = shield_active_input_box()
                    self._emit(status_msg, count < 0)
                elif hk_id == HOTKEY_DEMASK_REPLY:
                    status_msg, _, _ = demask_highlighted_reply()
                    self._emit(status_msg, False)
                elif hk_id == HOTKEY_REDACT_CLIP_IMG:
                    blk, status_msg, _, _, _, _ = redact_clipboard_image()
                    self._emit(status_msg, blk)
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        for hk in (HOTKEY_SHIELD_INPUT, HOTKEY_DEMASK_REPLY, HOTKEY_REDACT_CLIP_IMG):
            try:
                user32.UnregisterHotKey(None, hk)
            except Exception:
                pass
        self.active = False


class WindowsAutoScreenshotGuard:
    """
    Zero-Effort Automatic Windows Screenshot Guard:
    Watches Win+Shift+S clipboard image captures AND Pictures/Screenshots folders
    so sensitive cards, NIDs, .env keys, or QR codes are automatically black-boxed in RAM.
    """

    def __init__(self, on_status: Optional[Callable[[str, bool], None]] = None):
        self.on_status = on_status
        self.enabled: bool = False
        self._thread: Optional[threading.Thread] = None
        self._last_clip_seq: int = 0
        self._last_written_seq: int = -1
        self._processed_files: set = set()

    def start(self) -> None:
        if self.enabled:
            return
        self.enabled = True
        try:
            self._last_clip_seq = int(user32.GetClipboardSequenceNumber())
        except Exception:
            self._last_clip_seq = 0
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="CipherWinAutoShot")
        self._thread.start()

    def stop(self) -> None:
        self.enabled = False

    def _emit(self, msg: str, is_alert: bool = False) -> None:
        if self.on_status:
            try:
                self.on_status(msg, is_alert)
            except Exception:
                pass

    @staticmethod
    def _screenshot_dirs():
        home = os.path.expanduser("~")
        return [
            os.path.join(home, "Pictures", "Screenshots"),
            os.path.join(home, "OneDrive", "Pictures", "Screenshots"),
        ]

    def _run_loop(self) -> None:
        while self.enabled:
            try:
                seq = int(user32.GetClipboardSequenceNumber())
                if seq != self._last_clip_seq and seq != self._last_written_seq:
                    self._last_clip_seq = seq
                    clip_obj = ImageGrab.grabclipboard()
                    if isinstance(clip_obj, Image.Image):
                        buf = io.BytesIO()
                        clip_obj.convert("RGB").save(buf, format="PNG")
                        blk, _rsn, out_b, threats = asyncio.run(
                            process_image_in_memory(buf.getvalue(), filename="win_snip_clipboard.png")
                        )
                        if not blk and threats and out_b:
                            if write_png_bytes_to_clipboard(out_b):
                                self._last_written_seq = int(user32.GetClipboardSequenceNumber())
                                self._last_clip_seq = self._last_written_seq
                            telemetry_hub.record_wiretap(
                                "WIN_AUTO_SCREENSHOT",
                                f"[CLIPBOARD REDACTED] {len(threats)} regions black-boxed before Ctrl+V",
                                {"redaction_count": len(threats)},
                            )
                            asyncio.run(
                                telemetry_hub.record_event(
                                    "IMAGE_OPTICAL_PII_REDACTED",
                                    {"redaction_count": len(threats), "channel": "WIN_CLIP_SCREENSHOT"},
                                    0.0,
                                )
                            )
                            self._emit(f"Auto-Redacted Clipboard Screenshot ({len(threats)})!", False)
            except Exception:
                pass

            # Watch Screenshots folders for recent captures (modified within last 15s)
            now = time.time()
            for folder in self._screenshot_dirs():
                if not os.path.isdir(folder):
                    continue
                try:
                    for name in os.listdir(folder):
                        low = name.lower()
                        if not (low.endswith(".png") or low.endswith(".jpg") or low.endswith(".jpeg")):
                            continue
                        full = os.path.join(folder, name)
                        if not os.path.isfile(full):
                            continue
                        st = os.stat(full)
                        if now - st.st_mtime > 15.0:
                            continue
                        key = (full, st.st_size)
                        if key in self._processed_files:
                            continue
                        self._processed_files.add(key)
                        with open(full, "rb") as f:
                            raw = f.read()
                        blk, _rsn, out_b, threats = asyncio.run(process_image_in_memory(raw, filename=name))
                        if not blk and threats and out_b:
                            with open(full, "wb") as wf:
                                wf.write(out_b)
                            new_st = os.stat(full)
                            self._processed_files.add((full, new_st.st_size))
                            telemetry_hub.record_wiretap(
                                "WIN_FOLDER_SCREENSHOT",
                                f"[IN-PLACE REDACTED] {name} ({len(threats)} boxes)",
                                {"redaction_count": len(threats)},
                            )
                            asyncio.run(
                                telemetry_hub.record_event(
                                    "IMAGE_OPTICAL_PII_REDACTED",
                                    {"redaction_count": len(threats), "filename": name},
                                    0.0,
                                )
                            )
                            self._emit(f"Auto-Redacted Screenshot ({name})!", False)
                except Exception:
                    pass

            time.sleep(0.9)

"""
CipherGateway Shield — Standalone Windows 10/11 Desktop Application Entrypoint.
Bundles FastAPI + Uvicorn + RapidOCR ONNX + Clipboard Guard + SOC Dashboard
into a zero-console Windows executable with System Tray & Edge App Window.
"""

import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# Ensure uvicorn/stdlib never fail under PyInstaller --noconsole when stdout/stderr are None
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

import uvicorn
from PIL import Image, ImageDraw
import pystray

from main import app
from clipboard_guard import clipboard_guard

GATEWAY_URL = "http://127.0.0.1:8000"


def _is_gateway_running() -> bool:
    try:
        with urllib.request.urlopen(f"{GATEWAY_URL}/health", timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _open_app_window() -> None:
    edge_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        shutil.which("msedge") or "",
    ]
    for edge in edge_candidates:
        if edge and os.path.exists(edge):
            try:
                subprocess.Popen([edge, f"--app={GATEWAY_URL}/", "--window-size=1280,820"])
                return
            except Exception:
                pass
    webbrowser.open(f"{GATEWAY_URL}/")


def _build_shield_image(size: int = 64) -> Image.Image:
    img = Image.new("RGBA", (size, size), (6, 11, 16, 0))
    draw = ImageDraw.Draw(img)
    s = size
    outer = [
        (s * 0.50, s * 0.08),
        (s * 0.86, s * 0.22),
        (s * 0.86, s * 0.52),
        (s * 0.50, s * 0.92),
        (s * 0.14, s * 0.52),
        (s * 0.14, s * 0.22),
    ]
    draw.polygon(outer, fill=(16, 185, 129, 255))
    inner = [
        (s * 0.50, s * 0.18),
        (s * 0.76, s * 0.28),
        (s * 0.76, s * 0.50),
        (s * 0.50, s * 0.81),
        (s * 0.24, s * 0.50),
        (s * 0.24, s * 0.28),
    ]
    draw.polygon(inner, fill=(6, 11, 16, 255))
    draw.line(
        [(s * 0.36, s * 0.51), (s * 0.46, s * 0.62), (s * 0.66, s * 0.38)],
        fill=(52, 211, 153, 255),
        width=max(3, size // 12),
    )
    return img


def _run_splash_until_ready(stop_event: threading.Event) -> None:
    try:
        import tkinter as tk
        root = tk.Tk()
        root.overrideredirect(True)
        root.attributes("-topmost", True)
        root.configure(bg="#060B10")
        w, h = 380, 140
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        root.geometry(f"{w}x{h}+{(sw - w) // 2}+{(sh - h) // 2}")

        frame = tk.Frame(root, bg="#0D151C", highlightbackground="#10B981", highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=2, pady=2)
        tk.Label(
            frame, text="CipherGateway Shield", fg="#34D399", bg="#0D151C",
            font=("Segoe UI", 15, "bold")
        ).pack(pady=(28, 6))
        tk.Label(
            frame, text="Starting Zero-Trust DLP & ONNX Vision Engine...", fg="#94A3B8", bg="#0D151C",
            font=("Segoe UI", 10)
        ).pack()

        def poll():
            if stop_event.is_set():
                root.destroy()
            else:
                root.after(120, poll)

        root.after(120, poll)
        root.mainloop()
    except Exception:
        pass


def main() -> None:
    if _is_gateway_running():
        _open_app_window()
        return

    ready_event = threading.Event()
    splash_thread = threading.Thread(target=_run_splash_until_ready, args=(ready_event,), daemon=True)
    splash_thread.start()

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=8000,
        log_config=None,
        access_log=False,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True, name="CipherUvicorn")
    server_thread.start()

    for _ in range(100):
        if _is_gateway_running():
            break
        time.sleep(0.15)

    ready_event.set()
    _open_app_window()

    def on_open(icon, item):
        _open_app_window()

    def on_toggle_clipboard(icon, item):
        if clipboard_guard.enabled:
            clipboard_guard.stop()
        else:
            clipboard_guard.start()

    def on_exit(icon, item):
        clipboard_guard.stop()
        server.should_exit = True
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Open CipherGateway Dashboard", on_open, default=True),
        pystray.MenuItem(
            "Desktop Clipboard Guard",
            on_toggle_clipboard,
            checked=lambda item: clipboard_guard.enabled,
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Running on 127.0.0.1:8000", None, enabled=False),
        pystray.MenuItem("Exit CipherGateway", on_exit),
    )

    tray = pystray.Icon("CipherGateway", _build_shield_image(64), "CipherGateway Shield (127.0.0.1:8000)", menu)
    tray.run()


if __name__ == "__main__":
    main()

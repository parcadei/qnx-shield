#!/usr/bin/env python3
"""QNX-Shield Live Telemetry Bridge (UDP -> Server-Sent Events + Control API).

Zero third-party dependencies (pure Python 3 stdlib).
Listens for JSON telemetry packets from `plant_sim` (running either on QNX 8.0 QEMU
or locally in host-sim mode) on UDP :9876, serves dashboard/index.html on HTTP :8080,
and forwards interactive fault-injection / HAM / 128B Warrant commands to `plant_sim`
on UDP :9877.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DASH_DIR = Path(__file__).resolve().parent
UDP_RX_PORT = int(os.environ.get("QNX_SHIELD_UDP_RX", "9876"))
UDP_CTRL_HOST = os.environ.get("QNX_SHIELD_CTRL_HOST", "127.0.0.1")
UDP_CTRL_PORT = int(os.environ.get("QNX_SHIELD_UDP_CTRL", "9877"))
HTTP_HOST = os.environ.get("QNX_SHIELD_HTTP_HOST", "127.0.0.1")
HTTP_PORT = int(os.environ.get("QNX_SHIELD_HTTP_PORT", "8080"))

_lock = threading.Lock()
_latest_json: str = json.dumps({"waiting": True})
_rx_packets: int = 0
_last_rx_mono: float = 0.0
_ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def udp_listener() -> None:
    global _latest_json, _rx_packets, _last_rx_mono
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_RX_PORT))
    print(f"[dashboard] Listening for QNX-Shield UDP telemetry on 0.0.0.0:{UDP_RX_PORT}", flush=True)
    while True:
        data, _ = sock.recvfrom(8192)
        txt = data.decode("utf-8", errors="ignore").strip()
        if txt.startswith("{") and txt.endswith("}"):
            with _lock:
                _latest_json = txt
                _rx_packets += 1
                _last_rx_mono = time.monotonic()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return  # Keep terminal clean during demos

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path in ("/", "/index.html"):
            html = (DASH_DIR / "index.html").read_bytes()
            self._send_bytes(200, "text/html; charset=utf-8", html)
            return

        if parsed.path == "/health":
            with _lock:
                age_ms = (
                    round((time.monotonic() - _last_rx_mono) * 1000.0, 1)
                    if _last_rx_mono > 0.0
                    else None
                )
                body = json.dumps(
                    {
                        "ok": True,
                        "rx_packets": _rx_packets,
                        "last_rx_age_ms": age_ms,
                        "udp_rx_port": UDP_RX_PORT,
                        "udp_ctrl": f"{UDP_CTRL_HOST}:{UDP_CTRL_PORT}",
                    }
                ).encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", body)
            return

        if parsed.path == "/snapshot":
            with _lock:
                payload = _latest_json.encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", payload)
            return

        if parsed.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                while True:
                    with _lock:
                        payload = _latest_json
                    self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(0.033)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        if parsed.path == "/cmd":
            qs = parse_qs(parsed.query)
            msg = qs.get("q", [""])[0].strip()
            if msg:
                _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
            body = json.dumps({"ok": True, "sent": msg}).encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", body)
            return

        self.send_response(404)
        self.end_headers()


def main() -> None:
    t = threading.Thread(target=udp_listener, daemon=True)
    t.start()
    srv = ReusableThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    print(f"[dashboard] Live UI -> http://{HTTP_HOST}:{HTTP_PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

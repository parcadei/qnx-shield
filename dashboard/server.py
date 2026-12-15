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
import math
import os
import socket
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

DASH_DIR = Path(__file__).resolve().parent
ASSETS_DIR = (DASH_DIR / "assets").resolve()
ASSET_TYPES = {
    ".bin": "application/octet-stream",
    ".json": "application/json; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".wasm": "application/wasm",
}
ROOT_DIR = DASH_DIR.parent
RECEIPTS_DIR = ROOT_DIR / "receipts"
BENCH_RECEIPT_PATH = RECEIPTS_DIR / "bench_1b_and_batch.json"
ATTACK_RECEIPT_PATH = RECEIPTS_DIR / "attack_suite_report.json"
SHM_RING_RECEIPT_PATH = RECEIPTS_DIR / "shm_ring_report.json"
BLACKBOX_RECEIPT_PATH = RECEIPTS_DIR / "blackbox_report.json"
Q32_INTERVAL_RECEIPT_PATH = RECEIPTS_DIR / "q32_interval_report.json"
SHEAF_SPRT_RECEIPT_PATH = RECEIPTS_DIR / "sheaf_sprt_report.json"
WCET_MUTANT_RECEIPT_PATH = RECEIPTS_DIR / "wcet_and_mutant_cert.json"
PQC_WARRANT_RECEIPT_PATH = RECEIPTS_DIR / "pqc_warrant_report.json"
UDP_RX_PORT = int(os.environ.get("QNX_SHIELD_UDP_RX", "9876"))
UDP_CTRL_HOST = os.environ.get("QNX_SHIELD_CTRL_HOST", "127.0.0.1")
UDP_CTRL_PORT = int(os.environ.get("QNX_SHIELD_UDP_CTRL", "9877"))
HTTP_HOST = os.environ.get("QNX_SHIELD_HTTP_HOST", "127.0.0.1")
HTTP_PORT = int(os.environ.get("QNX_SHIELD_HTTP_PORT", "8080"))

_lock = threading.Condition()
_events: deque[dict] = deque(maxlen=32)
_latest_json: str = json.dumps({"waiting": True})
_rx_packets: int = 0
_last_rx_mono: float = 0.0
_ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def _load_json_receipt(path: Path) -> tuple[dict | list | None, str | None]:
    """Read a JSON receipt from disk without fabricating values on absence/error."""
    if not path.is_file():
        return None, "missing"
    try:
        raw = path.read_text(encoding="utf-8")
        return json.loads(raw), None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"unreadable: {exc}"


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def udp_listener() -> None:
    global _latest_json, _rx_packets, _last_rx_mono
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_RX_PORT))
    print(f"[dashboard] Listening for QNX-Shield UDP telemetry on 0.0.0.0:{UDP_RX_PORT}", flush=True)
    previous = {}
    while True:
        data, _ = sock.recvfrom(8192)
        try:
            frame = json.loads(data)
            if not isinstance(frame, dict):
                continue
            t = round(float(frame.get("t", 0)), 2)
            stats = frame.get("stats", {})
            if not math.isfinite(t) or not isinstance(stats, dict):
                continue
        except (ValueError, TypeError, OverflowError, RecursionError):
            continue
        current = {
            key: stats.get(key, frame.get(key)) for key in ("ham_restarts", "w_rej", "fault", "scen")
        }
        event = frame.get("ev")
        if isinstance(event, str) and event.strip():
            messages = [event.strip()]
        else:
            messages = [
                f"{key}={value}" for key, value in current.items()
                if value is not None and key in previous and previous[key] != value
            ]
        with _lock:
            if not messages and not _events:
                messages = ["Telemetry online"]
            entries = [{"t": t, "msg": msg} for msg in messages]
            frame["events"] = (list(_events) + entries)[-16:]
            try:
                _latest_json = json.dumps(frame, allow_nan=False, separators=(",", ":"))
            except (ValueError, RecursionError):
                continue
            _events.extend(entries)
            previous = current
            _rx_packets += 1
            _last_rx_mono = time.monotonic()
            _lock.notify_all()


def _motion_command(key: str, value: object) -> str | None:
    if key == "pilot" and value == "off":
        return "pilot=off"
    if key == "drop" and value in (1, "auto", "1"):
        return "drop=1"
    if isinstance(value, str):
        fields = value.split(",")
    elif isinstance(value, (list, tuple)) and all(type(v) in (int, float) for v in value):
        fields = value
    else:
        return None
    if len(fields) not in {"pilot": (5, 6), "drive": (2, 3), "spawn": (4,), "drop": (2,)}[key]:
        return None
    try:
        numbers = [float(v) for v in fields]
    except (ValueError, OverflowError):
        return None
    if not all(math.isfinite(n) for n in numbers):
        return None
    if key == "pilot" and (any(abs(n) > 1 for n in numbers[:5]) or
                           (len(numbers) == 6 and numbers[5] not in (0, 1))):
        return None
    return key + "=" + ",".join(f"{n:.3f}" for n in numbers)


class Handler(BaseHTTPRequestHandler):
    # StreamRequestHandler applies this before writing any headers.
    disable_nagle_algorithm = True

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
        parsed = urlsplit(self.path)

        if parsed.path.startswith("/assets/"):
            name = unquote(parsed.path[len("/assets/"):])
            if not name or any(part in name for part in ("..", "/", "\\", "\0")):
                self.send_error(404)
                return
            try:
                path = (ASSETS_DIR / name).resolve(strict=True)
                if path.parent != ASSETS_DIR or not path.is_file():
                    self.send_error(404)
                    return
                body = path.read_bytes()
            except (OSError, RuntimeError, ValueError):
                self.send_error(404)
                return
            mime = ASSET_TYPES.get(path.suffix.lower(), "application/octet-stream")
            self._send_bytes(200, mime, body)
            return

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

        if parsed.path == "/api/audit":
            bench_data, bench_err = _load_json_receipt(BENCH_RECEIPT_PATH)
            attack_data, attack_err = _load_json_receipt(ATTACK_RECEIPT_PATH)
            shm_data, shm_err = _load_json_receipt(SHM_RING_RECEIPT_PATH)
            bb_data, bb_err = _load_json_receipt(BLACKBOX_RECEIPT_PATH)
            q32_data, q32_err = _load_json_receipt(Q32_INTERVAL_RECEIPT_PATH)
            sheaf_data, sheaf_err = _load_json_receipt(SHEAF_SPRT_RECEIPT_PATH)
            wcet_data, wcet_err = _load_json_receipt(WCET_MUTANT_RECEIPT_PATH)
            pqc_data, pqc_err = _load_json_receipt(PQC_WARRANT_RECEIPT_PATH)
            payload = {
                "ok": True,
                "bench_loaded": bench_data is not None,
                "attack_loaded": attack_data is not None,
                "shm_ring_loaded": shm_data is not None,
                "blackbox_loaded": bb_data is not None,
                "q32_interval_loaded": q32_data is not None,
                "sheaf_sprt_loaded": sheaf_data is not None,
                "wcet_mutant_loaded": wcet_data is not None,
                "pqc_warrant_loaded": pqc_data is not None,
                "bench_error": bench_err,
                "attack_error": attack_err,
                "shm_ring_error": shm_err,
                "blackbox_error": bb_err,
                "q32_interval_error": q32_err,
                "sheaf_sprt_error": sheaf_err,
                "wcet_mutant_error": wcet_err,
                "pqc_warrant_error": pqc_err,
                "bench": bench_data,
                "attack_suite": attack_data,
                "shm_ring": shm_data,
                "blackbox": bb_data,
                "q32_interval": q32_data,
                "sheaf_sprt": sheaf_data,
                "wcet_mutant": wcet_data,
                "pqc_warrant": pqc_data,
                "sources": {
                    "bench": "receipts/bench_1b_and_batch.json",
                    "attack_suite": "receipts/attack_suite_report.json",
                    "shm_ring": "receipts/shm_ring_report.json",
                    "blackbox": "receipts/blackbox_report.json",
                    "q32_interval": "receipts/q32_interval_report.json",
                    "sheaf_sprt": "receipts/sheaf_sprt_report.json",
                    "wcet_mutant": "receipts/wcet_and_mutant_cert.json",
                    "pqc_warrant": "receipts/pqc_warrant_report.json",
                },
            }
            body = json.dumps(payload).encode("utf-8")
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
            # wfile is unbuffered. A would-block/partial write closes just
            # this stream; EventSource reconnects at the newest snapshot.
            self.connection.setblocking(False)
            try:
                # Normally wake and write immediately (plant period >= 5 ms).
                # If a descheduled listener drains several datagrams at once,
                # publish only the latest at the next slot, not a TCP burst.
                # Condition.wait_for releases the UDP lock while waiting.
                seen = -1
                next_send = 0.0
                while True:
                    with _lock:
                        _lock.wait_for(lambda: _rx_packets != seen, timeout=10)
                        remaining = next_send - time.monotonic()
                        if remaining > 0:
                            _lock.wait_for(lambda: time.monotonic() >= next_send, timeout=remaining)
                        seen = _rx_packets
                        payload = _latest_json
                    self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    next_send = time.monotonic() + 0.005
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True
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

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path != "/api/cmd":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(min(max(length, 0), 4096)) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            body = json.dumps({"ok": False, "error": f"invalid json: {exc}"}).encode("utf-8")
            self._send_bytes(400, "application/json; charset=utf-8", body)
            return

        if not isinstance(data, dict):
            body = json.dumps({"ok": False, "error": "expected JSON object"}).encode("utf-8")
            self._send_bytes(400, "application/json; charset=utf-8", body)
            return

        sent: list[str] = []
        # Enter FREE atomically with a respawn. Separate UDP packets can
        # straddle a tick and let AUTO accelerate before the neutral axes.
        pilot = _motion_command("pilot", data.get("pilot"))
        neutral = pilot and pilot != "pilot=off" and not any(map(float, pilot.removeprefix("pilot=").split(",")))
        prefix = "free:" if neutral else ""
        if data.get("vehicle") in (0, 1, "0", "1") and not isinstance(data["vehicle"], bool):
            msg = f"{prefix}vehicle={int(data['vehicle'])}"
            _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
            sent.append(msg)
        if data.get("cond") in (0, 1, 2, "0", "1", "2") and not isinstance(data["cond"], bool):
            msg = f"cond={int(data['cond'])}"
            _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
            sent.append(msg)
        if "scenario" in data:
            try:
                val = int(data["scenario"])
                if 0 <= val <= 5:
                    msg = f"{prefix}scenario={val}"
                    _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
                    sent.append(msg)
            except (TypeError, ValueError):
                pass
        if "dyn" in data:
            try:
                val = 1 if int(data["dyn"]) != 0 else 0
                msg = f"dyn={val}"
                _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
                sent.append(msg)
            except (TypeError, ValueError):
                pass
        for key in ("fault", "mode", "kill_ai", "tamper", "reset"):
            if key in data:
                try:
                    val = int(data[key])
                    msg = f"{key}={val}"
                    if key == "reset" and val == 1:
                        msg = prefix + msg
                    _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
                    sent.append(msg)
                except (TypeError, ValueError):
                    pass
        for key in ("drive", "spawn", "drop", "pilot"):
            if key == "pilot" and any(msg.startswith("free:") for msg in sent):
                continue
            if key in data:
                msg = pilot if key == "pilot" else _motion_command(key, data[key])
                if msg:
                    _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
                    sent.append(msg)
        if "q" in data and isinstance(data["q"], str):
            msg = data["q"].strip()
            if msg:
                _ctrl_sock.sendto(msg.encode("utf-8"), (UDP_CTRL_HOST, UDP_CTRL_PORT))
                sent.append(msg)

        body = json.dumps({"ok": True, "sent": sent}).encode("utf-8")
        self._send_bytes(200, "application/json; charset=utf-8", body)


def main() -> None:
    t = threading.Thread(target=udp_listener, daemon=True)
    t.start()
    srv = ReusableThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    print(f"[dashboard] Live UI -> http://{HTTP_HOST}:{HTTP_PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

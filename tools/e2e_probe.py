"""Smallest end-to-end WinDivert verification for Windows Mobile Hotspot.

Steps:
  1. Detect the active Mobile Hotspot subnet and a connected client.
  2. Observe real per-client packets (download + upload) at NETWORK_FORWARD.
  3. Apply a real 64 Kbps token-bucket limit to that client only.
  4. Report observed throughput during normal / limited / restored phases.
  5. Restore the original state (close handle -> kernel fail-open).

Run elevated:
  python tools/e2e_probe.py --ip 192.168.137.50
"""

from __future__ import annotations

import argparse
import json
import queue
import sys
import threading
import time
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import MAX_SHAPING_DELAY_SECONDS, ensure_dirs, is_admin
from app.engine import _shutdown_recv
from app.hotspot import detect_hotspot, list_neighbors

try:
    from pydivert import Divert, Layer
except ImportError as exc:
    raise SystemExit("pydivert is not installed. Run: .venv\\Scripts\\python.exe -m pip install pydivert") from exc


def _elevate() -> None:
    import ctypes

    print("Administrator privileges are required to load the signed WinDivert driver.")
    print("Requesting UAC elevation now ...")
    params = " ".join(f'"{arg}"' for arg in sys.argv)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(ROOT), 1)
    if int(rc) <= 32:
        raise SystemExit(f"Elevation was declined or failed (ShellExecuteW={rc}).")


class TokenBucket:
    def __init__(self, bytes_per_sec: float) -> None:
        self.rate = bytes_per_sec
        self.tokens = max(1500.0, bytes_per_sec * 0.1)
        self.tokens = min(self.tokens, 65536.0)
        self.last_update = time.perf_counter()
        self.last_release = self.last_update
        self.queue: deque[tuple[float, object]] = deque()
        self.queued_bytes = 0

    def add_tokens(self, now: float) -> None:
        elapsed = min(max(0.0, now - self.last_update), 1.0)
        self.tokens = min(self.tokens + elapsed * self.rate, max(1500.0, self.rate * 0.2))
        self.last_update = now

    def schedule(self, packet: object, size: int, now: float) -> tuple[bool, float]:
        """Return (accepted, release_time)."""
        self.add_tokens(now)
        if self.tokens >= size and not self.queue:
            self.tokens -= size
            self.last_release = now
            return True, now
        release = max(now + 0.005, self.last_release + size / self.rate)
        if release - now > MAX_SHAPING_DELAY_SECONDS or len(self.queue) > 500:
            return False, release
        self.queue.append((release, packet))
        self.queued_bytes += size
        self.last_release = release
        self.tokens = 0.0
        return True, release

    def flush(self, divert: Divert, now: float) -> int:
        sent = 0
        while self.queue and self.queue[0][0] <= now:
            _, packet = self.queue.popleft()
            try:
                divert.send(packet, recalculate_checksum=False)
                sent += 1
            except Exception:
                pass
        self.queued_bytes = sum(len(p.raw) for _, p in self.queue)
        return sent


def run_probe(client_ip: str, seconds_per_phase: float = 6.0) -> dict:
    net = detect_hotspot()
    if net is None:
        raise RuntimeError("No active Windows Mobile Hotspot virtual adapter found. Turn on Mobile Hotspot first.")
    if not net.up:
        raise RuntimeError(f"Hotspot adapter {net.interface_alias} is not Up.")
    if not net.contains_ip(client_ip):
        raise RuntimeError(f"Client IP {client_ip} is outside hotspot subnet {net.cidr}.")

    neighbors = list_neighbors(net)
    print(f"Hotspot: {net.interface_alias} ({net.cidr}), gateway {net.gateway_ip}")
    print(f"ARP neighbors: {[(n.ip, n.mac) for n in neighbors]}")
    print(f"Filter: {net.filter_expression}")

    phases = [
        ("baseline_normal", None),
        ("limited_64kbps", 64 * 1000 / 8),
        ("restored_normal", None),
    ]
    report: dict = {
        "hotspot": {"interface": net.interface_alias, "cidr": net.cidr, "gateway": net.gateway_ip},
        "client_ip": client_ip,
        "neighbors": [{"ip": n.ip, "mac": n.mac, "state": n.state} for n in neighbors],
        "phases": [],
    }

    bucket: TokenBucket | None = None
    with Divert(net.filter_expression, layer=Layer.NETWORK_FORWARD) as divert:
        print("WinDivert NETWORK_FORWARD handle OPEN (real forwarding interception active).")
        # Blocking recv on its own thread only: timed receives take pydivert's
        # overlapped path, which cancels pending I/O and discards the
        # OVERLAPPED struct/shared buffer while the kernel may still write to
        # them (use-after-free -> interpreter crash 0xC0000005). The probe
        # loop below instead waits on a plain Python queue.
        packet_queue: queue.Queue = queue.Queue()

        def _receiver() -> None:
            while True:
                try:
                    packet_queue.put(divert.recv())
                except Exception:
                    return

        recv_thread = threading.Thread(target=_receiver, name="e2e-probe-recv", daemon=True)
        recv_thread.start()
        for phase_name, rate in phases:
            bucket = TokenBucket(rate) if rate else None
            start = time.perf_counter()
            end = start + seconds_per_phase
            down_bytes = up_bytes = dropped_bytes = passed_bytes = delayed_packets = sent_packets = 0
            directions: dict[str, int] = {}

            while time.perf_counter() < end:
                now = time.perf_counter()
                if bucket:
                    sent_packets += bucket.flush(divert, now)
                try:
                    packet = packet_queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                now = time.perf_counter()

                src, dst = packet.src_addr or "", packet.dst_addr or ""
                size = len(packet.raw)
                is_up = src == client_ip
                is_down = dst == client_ip
                if not (is_up or is_down):
                    divert.send(packet, recalculate_checksum=False)
                    continue
                directions[str(packet.direction)] = directions.get(str(packet.direction), 0) + 1
                if bucket:
                    accepted, _ = bucket.schedule(packet, size, now)
                    if not accepted:
                        dropped_bytes += size
                        continue
                    if bucket.queue:
                        delayed_packets += 1
                else:
                    divert.send(packet, recalculate_checksum=False)
                passed_bytes += size
                if is_up:
                    up_bytes += size
                if is_down:
                    down_bytes += size

            elapsed = max(0.001, time.perf_counter() - start)
            phase = {
                "name": phase_name,
                "limit_bps": int(rate * 8) if rate else None,
                "seconds": round(elapsed, 2),
                "down_bytes": down_bytes,
                "up_bytes": up_bytes,
                "total_bytes": down_bytes + up_bytes,
                "down_kbps": round(down_bytes * 8 / elapsed / 1000, 1),
                "up_kbps": round(up_bytes * 8 / elapsed / 1000, 1),
                "total_kbps": round((down_bytes + up_bytes) * 8 / elapsed / 1000, 1),
                "dropped_bytes": dropped_bytes,
                "delayed_packets": delayed_packets,
                "sent_packets": sent_packets,
                "win_divert_directions": directions,
            }
            report["phases"].append(phase)
            print(
                f"[{phase_name}] down={phase['down_kbps']} kbps up={phase['up_kbps']} kbps "
                f"total={phase['total_kbps']} kbps delayed={delayed_packets} dropped={dropped_bytes} B "
                f"directions={directions}"
            )
        # Stop the receiver thread, reinject anything it already captured,
        # then flush any residual queued packets before closing the handle.
        _shutdown_recv(divert)
        recv_thread.join(timeout=5.0)
        while True:
            try:
                leftover = packet_queue.get_nowait()
            except queue.Empty:
                break
            try:
                divert.send(leftover, recalculate_checksum=False)
            except Exception:
                pass
        if bucket:
            bucket.flush(divert, time.perf_counter() + 1.0)
    print("WinDivert handle CLOSED (original state restored).")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="QuotaNet minimal WinDivert end-to-end probe")
    parser.add_argument("--ip", help="Connected hotspot client IPv4 address (e.g. 192.168.137.50)")
    parser.add_argument("--seconds", type=float, default=6.0, help="Seconds per phase")
    args = parser.parse_args()

    if not is_admin():
        _elevate()
        return

    net = detect_hotspot()
    client_ip = args.ip
    if not client_ip and net:
        neighbors = list_neighbors(net)
        if neighbors:
            client_ip = neighbors[0].ip
    if not client_ip:
        raise SystemExit("No client IP found. Connect a device to Mobile Hotspot or pass --ip <address>.")

    report = run_probe(client_ip, args.seconds)
    ensure_dirs()
    out = ROOT / "data" / "e2e_probe.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Probe report saved to {out}")


if __name__ == "__main__":
    main()

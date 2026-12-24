"""Real per-device traffic accounting and speed enforcement via WinDivert.

Architecture
------------
Windows Mobile Hotspot routes client traffic through the host's NAT (ICS) over
the Wi-Fi Direct Virtual Adapter. All client <-> Internet packets pass through
WinDivert's ``WINDIVERT_LAYER_NETWORK_FORWARD`` layer. We open a single blocking
handle with a filter restricted strictly to the hotspot IPv4 subnet, so:

  * Every packet to/from a hotspot client is accounted in both directions.
  * Rules (block / token-bucket pacing) affect the actual forwarded packets.
  * The laptop's own traffic and all other interfaces are never diverted,
    delayed, or dropped.
  * Closing the handle makes Windows fail open immediately.

Status flags are explicit and never optimistic: the dashboard distinguishes
monitoring active, enforcement active, a restriction confirmed applied, and
enployment unavailable/failed.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .config import (
    MAX_SHAPING_DELAY_SECONDS,
    ONLINE_WINDOW_SECONDS,
    RATE_WINDOW_SECONDS,
    SAMPLE_INTERVAL_SECONDS,
    SESSION_IDLE_SECONDS,
    is_admin,
)
from .db import Database, local_today, minute_floor_iso, now_iso
from .hotspot import HotspotNetwork, detect_hotspot, list_neighbors, normalize_mac, resolve_hostname

try:
    from pydivert import Divert, Flag, Layer
except ImportError:  # pragma: no cover - dependency checked at startup
    Divert = None  # type: ignore[assignment]
    Flag = None  # type: ignore[assignment]
    Layer = None  # type: ignore[assignment]

logger = logging.getLogger("quotanet.engine")

# WINDIVERT_SHUTDOWN_RECV: wake a thread blocked in a synchronous recv without
# closing the handle, so queued packets can still be sent during shutdown.
_WIN_DIVERT_SHUTDOWN_RECV = 0x01


def _shutdown_recv(handle: Any) -> None:
    """Interrupt a blocking ``Divert.recv()`` on ``handle`` from another thread.

    No-op for handles without a native WinDivert handle. Never call the timed
    (overlapped) receive APIs instead: pydivert's timeout path cancels the
    overlapped operation with CancelIoEx and immediately discards the
    OVERLAPPED struct and shared receive buffer while the kernel may still
    write to them. That use-after-free corrupts the Python heap and crashes
    the process with 0xC0000005 seconds later, so this engine only ever uses
    blocking synchronous receives.
    """
    if handle is None:
        return
    try:
        impl = getattr(handle, "_impl", handle)
        native = getattr(impl, "_handle", None)
        if native:
            from pydivert import windivert_dll

            windivert_dll.WinDivertShutdown(native, _WIN_DIVERT_SHUTDOWN_RECV)
    except Exception as exc:
        logger.debug("WinDivert recv shutdown failed: %s", exc)


@dataclass(frozen=True)
class DeviceRule:
    device_id: int
    ip: str
    action: str  # 'none' | 'limit' | 'block'
    rate_bps: float = 0.0  # bytes/second (combined up+down)
    source: str = "unlimited"
    reason: str = ""


@dataclass
class TokenBucket:
    rate_bps: float
    tokens: float = field(init=False)
    last_update: float = field(init=False)
    last_release: float = field(init=False)
    queue: deque[tuple[float, Any]] = field(default_factory=deque)

    def __post_init__(self) -> None:
        now = time.perf_counter()
        self.tokens = min(max(1500.0, self.rate_bps * 0.1), 65536.0)
        self.last_update = now
        self.last_release = now

    def add_tokens(self, now: float) -> None:
        elapsed = min(max(0.0, now - self.last_update), 1.0)
        cap = min(max(1500.0, self.rate_bps * 0.2), 65536.0)
        self.tokens = min(self.tokens + elapsed * self.rate_bps, cap)
        self.last_update = now

    def schedule(self, packet: Any, meta: tuple[str, int, str], now: float) -> bool:
        """Return True if packet was accepted (sent now or queued), False if dropped.

        ``meta`` is (client_ip, size_bytes, direction) so delayed packets can be
        accounted accurately when they are eventually released.
        """
        size = meta[1]
        self.add_tokens(now)
        if self.tokens >= size and not self.queue:
            self.tokens -= size
            self.last_release = now
            return True
        release = max(now + 0.005, self.last_release + size / self.rate_bps)
        if release - now > MAX_SHAPING_DELAY_SECONDS or len(self.queue) > 500:
            return False
        self.queue.append((release, packet, meta))
        self.last_release = release
        self.tokens = 0.0
        return True

    def flush(self, divert: Any, now: float) -> list[tuple[str, int, str]]:
        """Send due packets; return their metadata so bytes can be accounted."""
        delivered: list[tuple[str, int, str]] = []
        while self.queue and self.queue[0][0] <= now:
            _, packet, meta = self.queue.popleft()
            try:
                divert.send(packet, recalculate_checksum=False)
                delivered.append(meta)
            except Exception as exc:
                logger.warning("Re-inject of shaped packet failed: %s", exc)
        return delivered


class QuotaEngine:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.net: HotspotNetwork | None = None
        self.divert: Any = None
        self._stop = threading.Event()
        # Per-handle stop event: packet/shaper/DHCP threads stop when their
        # WinDivert handle is torn down, without stopping discovery/watch loops.
        self._handle_stop = threading.Event()
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.RLock()
        # Serializes every WinDivertSend on the shared handle (inline reinjects
        # from the packet thread, delayed releases from the shaper thread, and
        # the final flush in stop()).
        self._send_lock = threading.Lock()
        self._dhcp_handle: Any = None

        self.driver_state = "stopped"
        self.driver_message = "Engine not started"
        self.monitoring_active = False
        self.enforcement_active = False

        self.rules: dict[str, DeviceRule] = {}
        self.buckets: dict[str, TokenBucket] = {}
        self._ip_to_device: dict[str, int] = {}
        self._mac_by_ip: dict[str, str] = {}
        self._last_traffic: dict[int, float] = {}
        # device_id -> {"down": deque[(perf_ts, bytes)], "up": deque[...]}
        self._rate_samples: dict[int, dict[str, deque[tuple[float, int]]]] = {}
        self._last_shaped: dict[int, str] = {}
        self._last_rule_signature: dict[int, str] = {}
        self._pending_usage: dict[int, list[int]] = {}  # device_id -> [down, up]
        # Independent accumulator for 60s traffic samples (never feeds usage).
        self._sample_pending: dict[int, list[int]] = {}  # device_id -> [down, up]
        self._packet_errors_consecutive = 0
        self._session_state: dict[int, str] = {}  # did -> online|offline (absent = unknown this run)
        self._session_since_perf: dict[int, float] = {}
        self._month_totals_cache: tuple[float, dict[int, tuple[int, int]]] = (0.0, {})
        self._dhcp_names: dict[str, str] = {}
        self._hostname_cache: dict[str, str | None] = {}

        self.stats: dict[str, int] = {
            "packets_seen": 0,
            "bytes_accounted": 0,
            "packets_shaped": 0,
            "packets_dropped": 0,
            "packets_blocked": 0,
            "send_errors": 0,
            "packet_errors": 0,
        }

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._threads:
                return
            self._stop.clear()
            self.db.ensure_period()
            # Sessions from a previous run ended when the app stopped.
            try:
                self.db.clear_sessions()
            except Exception:
                logger.exception("Failed to clear stale connection sessions")
            self.refresh_rules()

            try:
                self.net = detect_hotspot()
            except Exception as exc:
                self.net = None
                self._set_driver_state("hotspot_unavailable", f"Hotspot detection failed: {exc}")
            self._spawn("midnight-reset", self._reset_loop)
            self._spawn("hotspot-watch", self._watch_loop)
            self._spawn("sessions", self._session_loop)
            self._spawn("sampler", self._sampler_loop)
            self._ensure_discovery_locked()

            if self.net is None:
                if self.driver_state == "stopped":
                    self._set_driver_state(
                        "hotspot_unavailable",
                        "No Windows Mobile Hotspot adapter found. Enable Mobile Hotspot in Windows (monitoring will start automatically).",
                    )
                return
            if not self.net.up:
                self._set_driver_state(
                    "hotspot_unavailable",
                    f"Mobile Hotspot adapter {self.net.interface_alias} is not Up. Enable Mobile Hotspot in Windows.",
                )
                return
            if not is_admin():
                self._set_driver_state(
                    "unavailable_not_admin",
                    "Administrator privileges are required to load the WinDivert driver. Restart QuotaNet elevated.",
                )
                return
            if Divert is None:
                self._set_driver_state("unavailable_dependency", "pydivert is not installed.")
                return
        self._open_handle()

    def _ensure_discovery_locked(self) -> None:
        thread = self._threads.get("discovery")
        if self.net is not None and (thread is None or not thread.is_alive()):
            self._spawn("discovery", self._discovery_loop)

    def _open_handle(self) -> bool:
        """Open a WinDivert handle for self.net and spawn its worker threads.

        Opening happens without holding _lock (driver load can take seconds);
        assignment/spawn is locked. Returns True on success.
        """
        net = self.net
        if net is None or not net.up or Divert is None or not is_admin():
            return False
        try:
            handle = Divert(net.filter_expression, layer=Layer.NETWORK_FORWARD)
            handle.open()
        except Exception as exc:
            self._set_driver_state(
                "unavailable_driver_error",
                f"WinDivert failed to open (Administrator + signed driver required): {exc}",
            )
            logger.exception("WinDivert open failed")
            return False
        with self._lock:
            if self._stop.is_set() or self.divert is not None:
                # Stopping, or another thread already opened the handle.
                already = self.divert is not None and not self._stop.is_set()
                try:
                    handle.close()
                except Exception:
                    pass
                return already
            self.divert = handle
            self._handle_stop = threading.Event()
            handle_stop = self._handle_stop
            self._packet_errors_consecutive = 0
            self._set_driver_state(
                "active", f"WinDivert NETWORK_FORWARD handle active on hotspot subnet {net.cidr}"
            )
            self._spawn("packet-worker", self._packet_loop, handle_stop)
            self._spawn("shaper", self._shaper_loop, handle_stop)
            self._spawn("dhcp-names", self._dhcp_loop, handle_stop)
            self._ensure_discovery_locked()
        return True

    def _teardown_handle(self) -> None:
        """Stop packet/shaper/DHCP threads, flush shaped packets, close handle.

        Must NOT be called with _lock held: joins wait for threads that need it.
        """
        self._handle_stop.set()
        _shutdown_recv(self.divert)
        _shutdown_recv(self._dhcp_handle)
        for name in ("packet-worker", "shaper", "dhcp-names"):
            self._join_thread(name, timeout=5.0)
        self._dhcp_handle = None
        divert = self.divert
        self.divert = None
        if divert is not None:
            try:
                with self._lock:
                    for ip, bucket in list(self.buckets.items()):
                        with self._send_lock:
                            delivered = bucket.flush(divert, time.perf_counter() + 2.0)
                        for client_ip, size, direction in delivered:
                            target = self._ip_to_device.get(client_ip)
                            if target is not None:
                                self._account(target, direction, size, time.perf_counter())
            except Exception as exc:
                logger.warning("Error flushing queued packets on handle teardown: %s", exc)
            try:
                if divert.is_open:
                    divert.close()
            except Exception as exc:
                logger.warning("Error closing WinDivert handle: %s", exc)
        self.flush_usage()

    def _spawn(self, name: str, target: Any, *args: Any) -> None:
        thread = threading.Thread(target=target, args=args, name=f"quotanet-{name}", daemon=True)
        thread.start()
        self._threads[name] = thread

    def _join_thread(self, name: str, timeout: float = 5.0) -> None:
        thread = self._threads.pop(name, None)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def _set_driver_state(self, state: str, message: str) -> None:
        changed = self.driver_state != state or self.driver_message != message
        self.driver_state = state
        self.driver_message = message
        self.monitoring_active = state == "active"
        self.enforcement_active = state == "active"
        if changed and state != "active":
            self.db.log_event(
                "driver",
                f"Enforcement unavailable [{state}]: {message}",
                event_type="engine_unavailable",
                details={"state": state},
            )
        elif changed and state == "active":
            self.db.log_event(
                "driver",
                "WinDivert enforcement active (hotspot subnet only)",
                event_type="engine_started",
                details={"message": message},
            )

    def stop(self) -> None:
        self._stop.set()
        # Stop handle-bound threads first (wakes blocking recvs, flushes and
        # closes the handle), then the always-on loops. No lock held during
        # joins: those threads need _lock to finish.
        self._teardown_handle()
        for name in list(self._threads):
            self._join_thread(name, timeout=5.0)
        self._threads.clear()
        self.flush_usage()
        self.flush_samples()
        with self._lock:
            self._last_traffic.clear()
            self._rate_samples.clear()
            self._session_state.clear()
            self._session_since_perf.clear()
        self.monitoring_active = False
        self.enforcement_active = False
        was_active = self.driver_state == "active"
        self.driver_state = "stopped"
        self.driver_message = "Engine stopped; original network state restored"
        if was_active:
            self.db.log_event(
                "driver",
                "Engine stopped; all WinDivert handles closed (fail-open)",
                event_type="engine_stopped",
            )

    # ------------------------------------------------------------------
    # Rules & enforcement state
    # ------------------------------------------------------------------
    def refresh_rules(self) -> None:
        """Recompute per-device rules from SQLite usage and configuration."""
        with self._lock:
            self._refresh_rules_locked()

    def _refresh_rules_locked(self) -> None:
        devices = self.db.get_devices()
        new_rules: dict[str, DeviceRule] = {}
        # Rebuild identity maps from scratch: stale IP->device entries from
        # devices that changed IP must never misattribute later packets.
        new_ip_to_device: dict[str, int] = {}
        new_mac_by_ip: dict[str, str] = {}
        for dev in devices:
            ip = str(dev["ip"])
            did = int(dev["id"])
            new_ip_to_device[ip] = did
            if dev.get("mac"):
                new_mac_by_ip[ip] = str(dev["mac"])

            quota = int(dev["quota_bytes"])
            used = int(dev["total_bytes"])
            exhausted = quota > 0 and used >= quota

            if not dev["enforcement_enabled"]:
                rule = DeviceRule(did, ip, "none", source="disabled", reason="Quota enforcement disabled")
            elif dev["restriction_paused"]:
                rule = DeviceRule(did, ip, "none", source="paused", reason="Restriction temporarily paused")
            elif exhausted and dev["post_quota_action"] == "block":
                rule = DeviceRule(did, ip, "block", source="post_quota_block", reason="Daily quota exhausted — blocked")
            elif exhausted:
                kbps = max(1, int(dev["reduced_kbps"]))
                rule = DeviceRule(did, ip, "limit", kbps * 125.0, "post_quota_reduce", f"Quota exhausted — {kbps} Kbps")
            elif int(dev["normal_limit_kbps"]) > 0:
                kbps = int(dev["normal_limit_kbps"])
                rule = DeviceRule(did, ip, "limit", kbps * 125.0, "normal_limit", f"Normal limit — {kbps} Kbps")
            else:
                rule = DeviceRule(did, ip, "none", source="unlimited", reason="Unlimited (no active speed cap)")

            new_rules[ip] = rule
            self._log_rule_change(dev, rule)

            # Keep the pacing bucket (and its queued packets) when the rate
            # changes; only drain-and-drop it when limiting no longer applies.
            bucket = self.buckets.get(ip)
            if rule.action == "limit":
                if bucket is None:
                    self.buckets[ip] = TokenBucket(rule.rate_bps)
                elif abs(bucket.rate_bps - rule.rate_bps) > 0.5:
                    bucket.rate_bps = rule.rate_bps
            elif bucket is not None:
                self.buckets.pop(ip, None)
                self._drain_bucket_locked(bucket)

        self.rules = new_rules
        self._ip_to_device = new_ip_to_device
        self._mac_by_ip = new_mac_by_ip

    def _drain_bucket_locked(self, bucket: TokenBucket) -> None:
        """Send all queued packets of a discarded bucket immediately.

        Caller must hold ``self._lock`` (lock order: _lock -> _send_lock).
        """
        if not bucket.queue or self.divert is None:
            return
        with self._send_lock:
            delivered = bucket.flush(self.divert, float("inf"))
        for client_ip, size, direction in delivered:
            target = self._ip_to_device.get(client_ip)
            if target is not None:
                self._account(target, direction, size, time.perf_counter())

    def _log_rule_change(self, dev: dict[str, Any], rule: DeviceRule) -> None:
        signature = f"{rule.action}|{rule.rate_bps}|{rule.source}"
        did = int(dev["id"])
        previous = self._last_rule_signature.get(did)
        if previous == signature:
            return
        self._last_rule_signature[did] = signature
        prev_source = previous.split("|")[2] if previous else None
        exhausted_now = rule.source in ("post_quota_block", "post_quota_reduce")
        was_exhausted = prev_source in ("post_quota_block", "post_quota_reduce")
        if exhausted_now and not was_exhausted:
            self.db.log_event(
                "enforcement",
                f"Daily quota exhausted ({int(dev['total_bytes'])} / {int(dev['quota_bytes'])} bytes)",
                did,
                event_type="quota_exceeded",
                details={"used_bytes": int(dev["total_bytes"]), "quota_bytes": int(dev["quota_bytes"])},
            )
        if rule.action == "block" and prev_source != "post_quota_block":
            self.db.log_event(
                "enforcement",
                "Internet blocked after quota exhaustion",
                did,
                event_type="blocked",
                details={"reason": rule.reason, "applied": bool(self.monitoring_active)},
            )
        elif rule.action == "limit" and prev_source != rule.source:
            self.db.log_event(
                "enforcement",
                f"Speed limit applied: {rule.reason}",
                did,
                event_type="limit_applied",
                details={
                    "kbps": int(rule.rate_bps / 125) if rule.rate_bps else 0,
                    "source": rule.source,
                    "applied": bool(self.monitoring_active),
                },
            )
        if not self.monitoring_active and rule.action != "none":
            self.db.log_event(
                "enforcement",
                f"Restriction requested ({rule.reason}) but enforcement is UNAVAILABLE: {self.driver_message}",
                did,
            )
        elif self.monitoring_active and rule.action != "none":
            self.db.log_event("enforcement", f"Active enforcement state: {rule.reason}", did)
        # Routine unlimited/none states are not logged (avoids restart spam).

    def _ensure_device_for_ip(self, ip: str) -> DeviceRule | None:
        """Create/update a device record when packets appear before ARP discovery."""
        mac = None
        net = self.net
        if net and ip in self._mac_by_ip:
            mac = self._mac_by_ip[ip]
        name = self._dhcp_names.get(ip) or self._hostname_cache.get(ip)
        self.db.upsert_device(ip, mac, name)
        self.refresh_rules()
        return self.rules.get(ip)

    # ------------------------------------------------------------------
    # Packet loop
    # ------------------------------------------------------------------
    def _packet_loop(self, handle_stop: threading.Event) -> None:
        assert self.divert is not None
        divert = self.divert
        try:
            while not handle_stop.is_set():
                try:
                    # Blocking synchronous recv only. Timed receives
                    # (timeout=/recv_batch) take pydivert's overlapped path,
                    # which cancels the pending I/O and discards the
                    # OVERLAPPED struct/shared buffer while the kernel may
                    # still write to them -- a use-after-free that crashes
                    # the interpreter (0xC0000005) under live traffic.
                    # Teardown wakes this thread via _shutdown_recv().
                    packet = divert.recv()
                except Exception as exc:
                    if handle_stop.is_set():
                        break
                    self.stats["send_errors"] += 1
                    self._set_driver_state("unavailable_driver_error", f"WinDivert receive failed: {exc}")
                    logger.exception("WinDivert receive loop failed")
                    break
                self._handle_packet_safe(packet, time.perf_counter())
        finally:
            self.flush_usage()

    def _handle_packet_safe(self, packet: Any, now: float) -> None:
        """Handle one packet; never let a per-packet error kill the loop.

        On error the packet is reinjected (fail-open): monitoring must never
        take down a client's connectivity because of an accounting bug.
        Repeated consecutive failures mark enforcement unavailable honestly.
        """
        try:
            self._handle_packet(packet, now)
            self._packet_errors_consecutive = 0
        except Exception:
            self.stats["packet_errors"] += 1
            self._packet_errors_consecutive += 1
            if self._packet_errors_consecutive == 1 or self._packet_errors_consecutive % 100 == 0:
                logger.exception(
                    "Packet handling failed (consecutive=%s); reinjecting fail-open",
                    self._packet_errors_consecutive,
                )
            self._reinject(packet)
            if self._packet_errors_consecutive >= 100:
                self._set_driver_state(
                    "unavailable_driver_error",
                    "Packet handling failed repeatedly; monitoring halted (traffic reinjected fail-open).",
                )
                logger.error("Packet handling halted after 100 consecutive errors")

    def _shaper_loop(self, handle_stop: threading.Event) -> None:
        """Release delayed packets and persist usage while the packet thread
        is blocked in recv(), so pacing does not depend on new traffic."""
        last_flush = time.perf_counter()
        while not handle_stop.wait(0.005):
            self._flush_ready(time.perf_counter())
            now = time.perf_counter()
            if now - last_flush >= 0.4:
                self.flush_usage()
                last_flush = now

    def _flush_ready(self, now: float) -> None:
        divert = self.divert
        if not self.buckets or divert is None:
            return
        with self._lock:
            for ip, bucket in list(self.buckets.items()):
                with self._send_lock:
                    delivered = bucket.flush(divert, now)
                if delivered:
                    self.stats["packets_shaped"] += len(delivered)
                    did = self._ip_to_device.get(ip)
                    if did is not None:
                        self._last_shaped[did] = now_iso()
                    for client_ip, size, direction in delivered:
                        target = self._ip_to_device.get(client_ip, did)
                        if target is not None:
                            self._account(target, direction, size, now)

    def _handle_packet(self, packet: Any, now: float) -> None:
        src = packet.src_addr or ""
        dst = packet.dst_addr or ""
        size = len(packet.raw)
        with self._lock:
            self.stats["packets_seen"] += 1

        net = self.net
        if net is None:
            self._reinject(packet)
            return

        src_local = net.contains_ip(src)
        dst_local = net.contains_ip(dst)
        # Only Internet traffic to/from a hotspot client is accounted or restricted.
        if src_local == dst_local:
            self._reinject(packet)
            return

        client_ip = src if src_local else dst
        # The hotspot gateway itself is never a "device": traffic to/from the
        # ICS gateway address must not create a phantom device record.
        if client_ip == net.gateway_ip:
            self._reinject(packet)
            return
        direction = "up" if src_local else "down"
        rule = self.rules.get(client_ip)
        if rule is None:
            rule = self._ensure_device_for_ip(client_ip)
        if rule is None:
            self._reinject(packet)
            return

        did = rule.device_id
        meta = (client_ip, size, direction)
        bucket = self.buckets.get(client_ip) if rule.action == "limit" else None

        if rule.action == "block":
            with self._lock:
                self.stats["packets_blocked"] += 1
                self._last_shaped[did] = now_iso()
            return  # Drop: no traffic delivered to/from Internet.

        if bucket is not None:
            # Schedule under the same lock the shaper thread flushes with and
            # refresh_rules() replaces buckets under, so a packet can never be
            # queued into a bucket that is concurrently flushed/discarded.
            with self._lock:
                accepted = bucket.schedule(packet, meta, now)
                queued = bool(bucket.queue)
            if not accepted:
                with self._lock:
                    self.stats["packets_dropped"] += 1
                    self._last_shaped[did] = now_iso()
                return
            if queued:
                with self._lock:
                    self.stats["packets_shaped"] += 1
                    self._last_shaped[did] = now_iso()
                return

        self._reinject(packet)
        self._account(did, direction, size, now)

    def _reinject(self, packet: Any) -> None:
        divert = self.divert
        if divert is None:
            return
        try:
            with self._send_lock:
                divert.send(packet, recalculate_checksum=False)
        except Exception as exc:
            self.stats["send_errors"] += 1
            logger.warning("Packet re-injection failed: %s", exc)

    def _account(self, device_id: int, direction: str, size: int, now: float) -> None:
        with self._lock:
            pair = self._pending_usage.setdefault(device_id, [0, 0])
            sample_pair = self._sample_pending.setdefault(device_id, [0, 0])
            if direction == "down":
                pair[0] += size
                sample_pair[0] += size
            else:
                pair[1] += size
                sample_pair[1] += size
            self.stats["bytes_accounted"] += size
            self._last_traffic[device_id] = now
            self._add_rate_sample(device_id, direction, size, now)

    def _add_rate_sample(self, device_id: int, direction: str, size: int, now: float) -> None:
        per_device = self._rate_samples.setdefault(
            device_id, {"down": deque(), "up": deque()}
        )
        samples = per_device[direction if direction in ("down", "up") else "down"]
        samples.append((now, size))
        cutoff = now - RATE_WINDOW_SECONDS
        while samples and samples[0][0] < cutoff:
            samples.popleft()

    def _device_rates(self, device_id: int, now: float | None = None) -> tuple[float, float]:
        """(down_kbps, up_kbps): average over the trailing RATE_WINDOW_SECONDS."""
        moment = time.perf_counter() if now is None else now
        with self._lock:
            per_device = self._rate_samples.get(device_id)
            if not per_device:
                return (0.0, 0.0)
            cutoff = moment - RATE_WINDOW_SECONDS
            result: list[float] = []
            for direction in ("down", "up"):
                samples = per_device[direction]
                while samples and samples[0][0] < cutoff:
                    samples.popleft()
                total = sum(s for _, s in samples)
                result.append(round(total * 8 / RATE_WINDOW_SECONDS / 1000, 1))
            return (result[0], result[1])

    def flush_samples(self) -> None:
        with self._lock:
            deltas = {did: (pair[0], pair[1]) for did, pair in self._sample_pending.items()}
            self._sample_pending.clear()
        if deltas:
            try:
                self.db.add_samples(minute_floor_iso(), deltas)
            except Exception:
                logger.exception("Failed to persist traffic samples")
                with self._lock:
                    for did, (down, up) in deltas.items():
                        pair = self._sample_pending.setdefault(did, [0, 0])
                        pair[0] += down
                        pair[1] += up

    def flush_usage(self) -> None:
        with self._lock:
            deltas = {did: (pair[0], pair[1]) for did, pair in self._pending_usage.items()}
            self._pending_usage.clear()
        if deltas:
            try:
                self.db.add_usage(deltas)
            except Exception:
                logger.exception("Failed to persist usage deltas")
                with self._lock:
                    for did, (down, up) in deltas.items():
                        pair = self._pending_usage.setdefault(did, [0, 0])
                        pair[0] += down
                        pair[1] += up

    # ------------------------------------------------------------------
    # Background loops
    # ------------------------------------------------------------------
    def _discovery_loop(self) -> None:
        while not self._stop.wait(3.0):
            if self.net is None:
                continue
            try:
                neighbors = list_neighbors(self.net)
                updated = False
                for n in neighbors:
                    self._mac_by_ip[n.ip] = n.mac
                    name = self._dhcp_names.get(n.ip) or self._hostname_cache.get(n.ip)
                    if name is None and n.ip not in self._hostname_cache:
                        self._hostname_cache[n.ip] = resolve_hostname(n.ip, timeout=0.5)
                        name = self._hostname_cache[n.ip]
                    self.db.upsert_device(n.ip, n.mac, name)
                    updated = True
                if updated:
                    self.refresh_rules()
            except Exception as exc:
                logger.warning("Discovery pass failed: %s", exc)

    def _reset_loop(self) -> None:
        while not self._stop.wait(1.0):
            try:
                if self.db.ensure_period():
                    self.refresh_rules()
            except Exception:
                logger.exception("Daily reset check failed")

    def _dhcp_loop(self, handle_stop: threading.Event) -> None:
        """Best-effort DHCP hostname capture (passive sniff, cannot alter traffic)."""
        if Divert is None or Layer is None or Flag is None:
            return
        try:
            handle = Divert(
                "udp.SrcPort == 68 and udp.DstPort == 67",
                layer=Layer.NETWORK,
                flags=Flag.SNIFF | Flag.RECV_ONLY,
            )
        except Exception as exc:
            logger.debug("DHCP hostname sniff unavailable: %s", exc)
            return
        self._dhcp_handle = handle
        if handle_stop.is_set():
            # Teardown raced with this thread before it could be woken.
            _shutdown_recv(handle)
        try:
            with handle:
                while not handle_stop.is_set():
                    try:
                        # Blocking synchronous recv only (see _packet_loop):
                        # timed receives cancel overlapped I/O unsafely.
                        # Teardown wakes this thread via _shutdown_recv().
                        packet = handle.recv()
                    except Exception:
                        break
                    try:
                        self._parse_dhcp_hostname(bytes(packet.raw))
                    except Exception:
                        continue
        finally:
            if self._dhcp_handle is handle:
                self._dhcp_handle = None

    # ------------------------------------------------------------------
    # Hotspot watch / recovery, connection sessions, sampling
    # ------------------------------------------------------------------
    @staticmethod
    def _net_signature(net: HotspotNetwork | None) -> tuple[Any, ...] | None:
        if net is None:
            return None
        return (net.interface_index, net.gateway_ip, net.cidr, net.up)

    def _watch_loop(self) -> None:
        """Re-detect the hotspot periodically and recover the handle.

        Covers: hotspot enabled after launch, adapter toggled, ICS subnet
        change. Detection is a read-only PowerShell query; the expensive
        case (already active, unchanged) only re-checks every ~30 s.
        """
        tick = 0
        while not self._stop.wait(5.0):
            tick += 1
            try:
                if self.monitoring_active and tick % 6 != 0:
                    continue
                try:
                    new_net = detect_hotspot()
                except Exception as exc:
                    logger.debug("Hotspot re-detection failed: %s", exc)
                    continue
                old_sig = self._net_signature(self.net)
                new_sig = self._net_signature(new_net)
                if self.monitoring_active:
                    if new_sig == old_sig:
                        self.net = new_net
                        continue
                    logger.info("Hotspot signature changed (%s -> %s); restarting handle", old_sig, new_sig)
                    self._teardown_handle()
                    self.net = new_net
                    if new_net is not None and new_net.up:
                        if not self._open_handle():
                            self._apply_inactive_reason()
                    else:
                        self._apply_inactive_reason(new_net)
                    continue
                # Not monitoring: adopt the freshest detection and try to activate.
                self.net = new_net
                with self._lock:
                    self._ensure_discovery_locked()
                if new_net is not None and new_net.up and is_admin() and Divert is not None:
                    if self.divert is not None:
                        # Stale handle whose packet thread died; clean up first.
                        self._teardown_handle()
                    self._open_handle()
                else:
                    self._apply_inactive_reason(new_net)
            except Exception:
                logger.exception("Hotspot watch pass failed")

    def _apply_inactive_reason(self, net: HotspotNetwork | None = None) -> None:
        net = self.net if net is None else net
        if net is None:
            state, message = (
                "hotspot_unavailable",
                "No Windows Mobile Hotspot adapter found. Enable Mobile Hotspot in Windows (monitoring will start automatically).",
            )
        elif not net.up:
            state, message = (
                "hotspot_unavailable",
                f"Mobile Hotspot adapter {net.interface_alias} is not Up. Enable Mobile Hotspot in Windows.",
            )
        elif not is_admin():
            state, message = (
                "unavailable_not_admin",
                "Administrator privileges are required to load the WinDivert driver. Restart QuotaNet elevated.",
            )
        elif Divert is None:
            state, message = ("unavailable_dependency", "pydivert is not installed.")
        else:
            return
        if not self.monitoring_active:
            self._set_driver_state(state, message)

    def _session_loop(self) -> None:
        while not self._stop.wait(5.0):
            try:
                self._evaluate_sessions()
            except Exception:
                logger.exception("Session evaluation failed")

    def _evaluate_sessions(self, now: float | None = None) -> None:
        """Emit connected/returned/disconnected events from traffic activity.

        A session starts on the first accounted packet after being offline
        and ends after SESSION_IDLE_SECONDS without traffic. Persisted
        session_start lets the UI show connection duration.
        """
        moment = time.perf_counter() if now is None else now
        with self._lock:
            last_traffic = dict(self._last_traffic)
        for dev in self.db.get_devices():
            did = int(dev["id"])
            last = last_traffic.get(did)
            online = last is not None and (moment - last) <= SESSION_IDLE_SECONDS
            with self._lock:
                state = self._session_state.get(did)
                if online and state is None:
                    self._session_state[did] = "online"
                    self._session_since_perf[did] = moment
                    event_type, message = "connected", "Device connected (traffic observed)"
                elif online and state == "offline":
                    self._session_state[did] = "online"
                    self._session_since_perf[did] = moment
                    event_type, message = "returned", "Device returned to the network"
                elif not online and state == "online":
                    self._session_state[did] = "offline"
                    started_perf = self._session_since_perf.pop(did, moment)
                    event_type, message = "disconnected", "Device disconnected (no traffic)"
                    self.db.log_event(
                        "connection",
                        message,
                        did,
                        event_type=event_type,
                        details={
                            "ip": dev.get("ip"),
                            "mac": dev.get("mac"),
                            "duration_seconds": int(max(0.0, moment - started_perf)),
                        },
                    )
                    self.db.set_session_start(did, None)
                    continue
                else:
                    continue
            self.db.log_event(
                "connection",
                message,
                did,
                event_type=event_type,
                details={"ip": dev.get("ip"), "mac": dev.get("mac"), "randomized_mac": bool(dev.get("randomized_mac"))},
            )
            self.db.set_session_start(did, now_iso())

    def _sampler_loop(self) -> None:
        """Flush 60-second traffic samples; roll up samples past retention daily."""
        last_flush = time.perf_counter()
        last_rollup_date = ""
        while not self._stop.wait(1.0):
            try:
                now_perf = time.perf_counter()
                if now_perf - last_flush >= SAMPLE_INTERVAL_SECONDS:
                    self.flush_samples()
                    last_flush = now_perf
                today = local_today()
                if today != last_rollup_date:
                    last_rollup_date = today
                    try:
                        retention = int(self.db.get_setting("sample_retention_days") or 90)
                    except (TypeError, ValueError):
                        retention = 90
                    rolled = self.db.rollup_old_samples(retention)
                    if rolled:
                        self.db.log_event(
                            "maintenance",
                            f"Rolled up {rolled} traffic samples older than {retention} days into hourly aggregates",
                            event_type="samples_rolled_up",
                            details={"count": rolled, "retention_days": retention},
                        )
            except Exception:
                logger.exception("Sampler pass failed")
        self.flush_samples()

    def _parse_dhcp_hostname(self, raw: bytes) -> None:
        # IPv4/UDP/BOOTP: UDP header 8 bytes + BOOTP fixed 236 bytes
        if len(raw) < 8 + 236 or raw[0] >> 4 != 4:
            return
        ihl = (raw[0] & 0x0F) * 4
        udp = ihl
        if len(raw) < udp + 8 + 236:
            return
        src_port, dst_port = struct.unpack_from("!HH", raw, udp)
        if (src_port, dst_port) != (68, 67):
            return
        bootp = udp + 8
        if raw[bootp] != 1:  # BOOTREQUEST only
            return
        yiaddr = socket.inet_ntoa(raw[bootp + 16 : bootp + 20])
        mac = normalize_mac("-".join(f"{b:02X}" for b in raw[bootp + 28 : bootp + 34]))
        options = raw[bootp + 236 :]
        i = 0
        while i + 2 <= len(options):
            code = options[i]
            if code == 255:
                break
            length = options[i + 1]
            payload = options[i + 2 : i + 2 + length]
            if code == 12 and payload:
                hostname = payload.decode("utf-8", errors="ignore").strip().rstrip("\x00")
                if hostname:
                    self._dhcp_names[yiaddr] = hostname
                    self.db.upsert_device(yiaddr, mac or None, hostname)
                    self.refresh_rules()
                    logger.info("DHCP hostname discovered: %s -> %s (%s)", yiaddr, hostname, mac)
            i += 2 + length

    # ------------------------------------------------------------------
    # Status / API views
    # ------------------------------------------------------------------
    def _month_totals_cached(self) -> dict[int, tuple[int, int]]:
        cached_at, totals = self._month_totals_cache
        if time.perf_counter() - cached_at >= 30.0:
            totals = self.db.get_month_totals()
            self._month_totals_cache = (time.perf_counter(), totals)
        return totals

    def get_status(self) -> dict[str, Any]:
        month_down, month_up = self.db.get_month_total()
        net_down_kbps = 0.0
        net_up_kbps = 0.0
        with self._lock:
            known_ids = list(self._rate_samples.keys())
        for did in known_ids:
            down_kbps, up_kbps = self._device_rates(did)
            net_down_kbps += down_kbps
            net_up_kbps += up_kbps
        return {
            "monitoring_active": self.monitoring_active,
            "enforcement_active": self.enforcement_active,
            "driver_state": self.driver_state,
            "driver_message": self.driver_message,
            "network_down_kbps": round(net_down_kbps, 1),
            "network_up_kbps": round(net_up_kbps, 1),
            "month_down_bytes": month_down,
            "month_up_bytes": month_up,
            "month_total_bytes": month_down + month_up,
            "rate_window_seconds": RATE_WINDOW_SECONDS,
            "hotspot": (
                {
                    "interface": self.net.interface_alias,
                    "description": self.net.interface_description,
                    "interface_index": self.net.interface_index,
                    "gateway": self.net.gateway_ip,
                    "cidr": self.net.cidr,
                    "up": self.net.up,
                    "adapter_mac": self.net.adapter_mac,
                    "filter": self.net.filter_expression,
                }
                if self.net
                else None
            ),
            "period_date": local_today(),
            "last_reset_date": self.db.get_meta("last_reset_date"),
            "stats": dict(self.stats),
            "now": now_iso(),
        }

    def get_devices_view(self) -> list[dict[str, Any]]:
        devices = self.db.get_devices()
        now = time.perf_counter()
        month_totals = self._month_totals_cached()
        # Possible-duplicate hint: distinct MAC identities sharing one detected
        # hostname are likely the same physical device under MAC randomization.
        # This is a hint for manual review only — never auto-merged.
        by_name: dict[str, list[dict[str, Any]]] = {}
        for dev in devices:
            name = str(dev.get("detected_name") or "").strip().lower()
            if name:
                by_name.setdefault(name, []).append(dev)
        duplicate_ids: dict[int, list[int]] = {}
        for group in by_name.values():
            macs = {str(d.get("mac") or "") for d in group if d.get("mac")}
            if len(group) > 1 and len(macs) > 1:
                ids = [int(d["id"]) for d in group]
                for d in group:
                    duplicate_ids[int(d["id"])] = [i for i in ids if i != int(d["id"])]
        result: list[dict[str, Any]] = []
        for dev in devices:
            did = int(dev["id"])
            ip = str(dev["ip"])
            rule = self.rules.get(ip)
            desired_action = rule.action if rule else "none"
            desired_source = rule.source if rule else "unlimited"
            desired_reason = rule.reason if rule else "Unlimited (no active speed cap)"

            last = self._last_traffic.get(did)
            online = last is not None and (now - last) <= ONLINE_WINDOW_SECONDS
            seen_ever = last is not None
            status = "online" if online else ("idle" if seen_ever else "offline")

            restriction_applied = bool(self.enforcement_active and desired_action != "none")
            restriction_state = (
                "active"
                if restriction_applied
                else ("unavailable" if desired_action != "none" else "none")
            )

            down_kbps, up_kbps = self._device_rates(did, now)
            month_down, month_up = month_totals.get(did, (0, 0))

            session_seconds: int | None = None
            if dev.get("session_start"):
                try:
                    from datetime import datetime as _dt

                    started = _dt.fromisoformat(str(dev["session_start"]))
                    session_seconds = int(max(0.0, (_dt.now().astimezone() - started).total_seconds()))
                except ValueError:
                    session_seconds = None

            dev.update(
                {
                    "status": status,
                    "online": online,
                    "last_seen": dev["last_seen"],
                    "desired_action": desired_action,
                    "restriction_state": restriction_state,
                    "restriction_applied": restriction_applied,
                    "restriction_source": desired_source,
                    "restriction_reason": desired_reason,
                    "effective_kbps": int(rule.rate_bps / 125) if rule and rule.action == "limit" else None,
                    "observed_kbps": round(down_kbps + up_kbps, 1),
                    "down_kbps": down_kbps,
                    "up_kbps": up_kbps,
                    "month_down_bytes": month_down,
                    "month_up_bytes": month_up,
                    "month_total_bytes": month_down + month_up,
                    "possible_duplicate": did in duplicate_ids,
                    "duplicate_device_ids": duplicate_ids.get(did, []),
                    "connection_duration_seconds": session_seconds if online else None,
                    "last_enforcement_at": self._last_shaped.get(did),
                    "display_name": dev["custom_name"] or dev["detected_name"] or f"Device {dev['id']}",
                }
            )
            result.append(dev)
        return result

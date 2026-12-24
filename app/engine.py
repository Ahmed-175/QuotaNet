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

from .config import MAX_SHAPING_DELAY_SECONDS, ONLINE_WINDOW_SECONDS, is_admin
from .db import Database, local_today, now_iso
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
        self._threads: list[threading.Thread] = []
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
        self._rate_samples: dict[int, deque[tuple[float, int]]] = {}
        self._last_shaped: dict[int, str] = {}
        self._last_rule_signature: dict[int, str] = {}
        self._pending_usage: dict[int, list[int]] = {}  # device_id -> [down, up]
        self._dhcp_names: dict[str, str] = {}
        self._hostname_cache: dict[str, str | None] = {}

        self.stats: dict[str, int] = {
            "packets_seen": 0,
            "bytes_accounted": 0,
            "packets_shaped": 0,
            "packets_dropped": 0,
            "packets_blocked": 0,
            "send_errors": 0,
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
            self.refresh_rules()

            try:
                self.net = detect_hotspot()
            except Exception as exc:
                self.net = None
                self._set_driver_state("hotspot_unavailable", f"Hotspot detection failed: {exc}")
            self._spawn("midnight-reset", self._reset_loop)
            if self.net is not None:
                self._spawn("discovery", self._discovery_loop)
            if self.net is None:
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

            try:
                handle = Divert(self.net.filter_expression, layer=Layer.NETWORK_FORWARD)
                handle.open()
                self.divert = handle
                self._set_driver_state("active", "WinDivert NETWORK_FORWARD handle active on hotspot subnet")
            except Exception as exc:
                self._set_driver_state(
                    "unavailable_driver_error",
                    f"WinDivert failed to open (Administrator + signed driver required): {exc}",
                )
                logger.exception("WinDivert open failed")
                return

            self._spawn("packet-worker", self._packet_loop)
            self._spawn("shaper", self._shaper_loop)
            self._spawn("dhcp-names", self._dhcp_loop)

    def _spawn(self, name: str, target: Any) -> None:
        thread = threading.Thread(target=target, name=f"quotanet-{name}", daemon=True)
        thread.start()
        self._threads.append(thread)

    def _set_driver_state(self, state: str, message: str) -> None:
        changed = self.driver_state != state or self.driver_message != message
        self.driver_state = state
        self.driver_message = message
        self.monitoring_active = state == "active"
        self.enforcement_active = state == "active"
        if changed and state != "active":
            self.db.log_event("driver", f"Enforcement unavailable [{state}]: {message}")
        elif changed and state == "active":
            self.db.log_event("driver", "WinDivert enforcement active (hotspot subnet only)")

    def stop(self) -> None:
        self._stop.set()
        # Wake threads blocked in synchronous recv (send stays usable for the
        # final flush below), then wait for them to actually exit before
        # touching the handles so no thread can send/recv on a closed handle.
        _shutdown_recv(self.divert)
        _shutdown_recv(self._dhcp_handle)
        for thread in self._threads:
            thread.join(timeout=5.0)
        self._threads.clear()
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
                logger.warning("Error flushing queued packets on shutdown: %s", exc)
            try:
                if divert.is_open:
                    divert.close()
            except Exception as exc:
                logger.warning("Error closing WinDivert handle: %s", exc)
        self.flush_usage()
        self.monitoring_active = False
        self.enforcement_active = False
        if self.driver_state == "active":
            self.driver_state = "stopped"
            self.driver_message = "Engine stopped; original network state restored"
            self.db.log_event("driver", "Engine stopped; all WinDivert handles closed (fail-open)")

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
        for dev in devices:
            ip = str(dev["ip"])
            did = int(dev["id"])
            self._ip_to_device[ip] = did
            if dev.get("mac"):
                self._mac_by_ip[ip] = str(dev["mac"])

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
        if previous is None or previous != signature:
            self._last_rule_signature[did] = signature
            if not self.monitoring_active and rule.action != "none":
                self.db.log_event(
                    "enforcement",
                    f"Restriction requested ({rule.reason}) but enforcement is UNAVAILABLE: {self.driver_message}",
                    did,
                )
            else:
                self.db.log_event("enforcement", f"Active enforcement state: {rule.reason}", did)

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
    def _packet_loop(self) -> None:
        assert self.divert is not None
        divert = self.divert
        try:
            while not self._stop.is_set():
                try:
                    # Blocking synchronous recv only. Timed receives
                    # (timeout=/recv_batch) take pydivert's overlapped path,
                    # which cancels the pending I/O and discards the
                    # OVERLAPPED struct/shared buffer while the kernel may
                    # still write to them -- a use-after-free that crashes
                    # the interpreter (0xC0000005) under live traffic.
                    # stop() wakes this thread via _shutdown_recv().
                    packet = divert.recv()
                except Exception as exc:
                    if self._stop.is_set():
                        break
                    self.stats["send_errors"] += 1
                    self._set_driver_state("unavailable_driver_error", f"WinDivert receive failed: {exc}")
                    logger.exception("WinDivert receive loop failed")
                    break
                self._handle_packet(packet, time.perf_counter())
        finally:
            self.flush_usage()

    def _shaper_loop(self) -> None:
        """Release delayed packets and persist usage while the packet thread
        is blocked in recv(), so pacing does not depend on new traffic."""
        last_flush = time.perf_counter()
        while not self._stop.wait(0.005):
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
            if direction == "down":
                pair[0] += size
            else:
                pair[1] += size
            self.stats["bytes_accounted"] += size
            self._last_traffic[device_id] = now
            self._add_rate_sample(device_id, size)

    def _add_rate_sample(self, device_id: int, size: int) -> None:
        samples = self._rate_samples.setdefault(device_id, deque())
        samples.append((time.perf_counter(), size))
        cutoff = time.perf_counter() - 2.0
        while samples and samples[0][0] < cutoff:
            samples.popleft()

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

    def _dhcp_loop(self) -> None:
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
        if self._stop.is_set():
            # stop() raced with this thread before it could be woken.
            _shutdown_recv(handle)
        try:
            with handle:
                while not self._stop.is_set():
                    try:
                        # Blocking synchronous recv only (see _packet_loop):
                        # timed receives cancel overlapped I/O unsafely.
                        # stop() wakes this thread via _shutdown_recv().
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
    def get_status(self) -> dict[str, Any]:
        return {
            "monitoring_active": self.monitoring_active,
            "enforcement_active": self.enforcement_active,
            "driver_state": self.driver_state,
            "driver_message": self.driver_message,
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

            samples = self._rate_samples.get(did)
            observed_kbps = 0.0
            if samples:
                window = max(0.25, time.perf_counter() - samples[0][0])
                observed_kbps = round(sum(s for _, s in samples) * 8 / window / 1000, 1)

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
                    "observed_kbps": observed_kbps,
                    "last_enforcement_at": self._last_shaped.get(did),
                    "display_name": dev["custom_name"] or dev["detected_name"] or f"Device {dev['id']}",
                }
            )
            result.append(dev)
        return result

"""Windows 11 Mobile Hotspot (Wi-Fi Direct Virtual Adapter + ICS) discovery.

Read-only queries only: this module never enables/disables the hotspot, never
modifies ICS/NAT settings, and never touches firewall rules.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import threading
import winreg
from dataclasses import dataclass
from typing import Any

CREATE_NO_WINDOW = 0x08000000
PowerShellTimeout = 15

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5}$")


@dataclass(frozen=True)
class HotspotNetwork:
    interface_index: int
    interface_alias: str
    interface_description: str
    gateway_ip: str
    cidr: str
    subnet: ipaddress.IPv4Network
    up: bool
    adapter_mac: str = ""

    @property
    def filter_expression(self) -> str:
        """WinDivert NETWORK_FORWARD filter restricted strictly to this hotspot subnet."""
        first = int(self.subnet.network_address) + 1
        last = int(self.subnet.broadcast_address) - 1
        return (
            "ip and ("
            f"(ip.SrcAddr >= {socket.inet_ntoa(first.to_bytes(4, 'big'))} "
            f"and ip.SrcAddr <= {socket.inet_ntoa(last.to_bytes(4, 'big'))}) or "
            f"(ip.DstAddr >= {socket.inet_ntoa(first.to_bytes(4, 'big'))} "
            f"and ip.DstAddr <= {socket.inet_ntoa(last.to_bytes(4, 'big'))})"
            ")"
        )

    def contains_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        return addr in self.subnet and addr != self.subnet.network_address and addr != self.subnet.broadcast_address


@dataclass(frozen=True)
class Neighbor:
    ip: str
    mac: str
    state: str = ""


def _run_powershell(script: str, timeout: int = PowerShellTimeout) -> Any:
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = proc.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def _read_ics_scope_address() -> str | None:
    """Read the ICS/DHCP gateway address configured by Windows (read-only)."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "ScopeAddress")
            ipaddress.IPv4Address(value)
            return value
    except Exception:
        return None


def detect_hotspot() -> HotspotNetwork | None:
    """Detect the active Windows Mobile Hotspot virtual adapter and its ICS subnet."""
    script = r"""
$adapters = Get-NetAdapter | Where-Object {
    $_.DriverFileName -eq 'vwifimp.sys' -or
    $_.InterfaceDescription -like '*Wi-Fi Direct Virtual*'
} | Select-Object InterfaceIndex, Name, InterfaceDescription, Status, MacAddress, DriverFileName
$ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.PrefixOrigin -ne 'WellKnown' } |
    Select-Object InterfaceIndex, IPAddress, PrefixLength
[PSCustomObject]@{ Adapters = @($adapters); IPs = @($ips) } | ConvertTo-Json -Depth 5 -Compress
"""
    try:
        data = _run_powershell(script)
    except (subprocess.TimeoutExpired, OSError):
        data = None
    if not isinstance(data, dict):
        raise RuntimeError("Unable to query Windows network adapters (PowerShell unavailable).")

    adapters = data.get("Adapters") or []
    if isinstance(adapters, dict):
        adapters = [adapters]
    ips = data.get("IPs") or []
    if isinstance(ips, dict):
        ips = [ips]

    ip_by_index: dict[int, list[tuple[str, int]]] = {}
    for item in ips:
        try:
            ip_by_index.setdefault(int(item["InterfaceIndex"]), []).append(
                (str(item["IPAddress"]), int(item["PrefixLength"]))
            )
        except (KeyError, TypeError, ValueError):
            continue

    scope = _read_ics_scope_address()
    candidates: list[tuple[int, HotspotNetwork]] = []
    for adapter in adapters:
        try:
            idx = int(adapter["InterfaceIndex"])
        except (KeyError, TypeError, ValueError):
            continue
        up = str(adapter.get("Status", "")).lower() == "up"
        for ip_str, prefix in ip_by_index.get(idx, []):
            try:
                subnet = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
            except ValueError:
                continue
            score = 0
            if up:
                score += 10
            if scope and ip_str == scope:
                score += 20
            if prefix == 24 and ip_str.startswith("192.168."):
                score += 5
            candidates.append(
                (
                    score,
                    HotspotNetwork(
                        interface_index=idx,
                        interface_alias=str(adapter.get("Name", "")),
                        interface_description=str(adapter.get("InterfaceDescription", "")),
                        gateway_ip=ip_str,
                        cidr=f"{ip_str}/{prefix}",
                        subnet=subnet,
                        up=up,
                        adapter_mac=str(adapter.get("MacAddress", "")).upper(),
                    ),
                )
            )

    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return candidates[0][1]


def normalize_mac(mac: str) -> str:
    cleaned = mac.strip().upper().replace(":", "-")
    if not _MAC_RE.match(cleaned):
        return ""
    return cleaned.replace(":", "-")


def is_randomized_mac(mac: str) -> bool:
    """True if the MAC's locally-administered bit (0x02 of the first octet) is set.

    Modern phones/laptops use locally-administered (often randomized) MACs per
    network. Such an address cannot be treated as a stable device identity
    across connections, so QuotaNet flags it instead of pretending otherwise.
    """
    try:
        first = int(normalize_mac(mac).split("-")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02)


def _is_unicast_mac(mac: str) -> bool:
    try:
        first = int(mac.split("-")[0], 16)
    except (ValueError, IndexError):
        return False
    return not (first & 0x01) and mac not in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF")


def list_neighbors(net: HotspotNetwork) -> list[Neighbor]:
    """Read the ARP/neighbor table of the hotspot adapter (read-only).

    Note: Windows Mobile Hotspot's built-in statistics are NOT used for traffic
    accounting. Neighbor entries are used only to discover IP/MAC pairs; real
    traffic accounting and online status come from WinDivert packet capture.
    """
    script = f"""
$items = Get-NetNeighbor -InterfaceIndex {net.interface_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {{ $_.LinkLayerAddress -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' }} |
    Select-Object IPAddress, LinkLayerAddress, State
@($items) | ConvertTo-Json -Depth 3 -Compress
"""
    raw: Any = None
    try:
        raw = _run_powershell(script, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        raw = None

    items: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        items = [raw]
    elif isinstance(raw, list):
        items = [x for x in raw if isinstance(x, dict)]
    else:
        # Fallback to arp -a parsing if PowerShell returned nothing.
        try:
            proc = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=8, creationflags=CREATE_NO_WINDOW
            )
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and _MAC_RE.match(parts[1]):
                    items.append({"IPAddress": parts[0], "LinkLayerAddress": parts[1], "State": "Static"})
        except (subprocess.TimeoutExpired, OSError):
            pass

    neighbors: dict[str, Neighbor] = {}
    for item in items:
        try:
            ip = str(item.get("IPAddress", ""))
            mac = normalize_mac(str(item.get("LinkLayerAddress", "")))
            state = str(item.get("State", ""))
        except (TypeError, ValueError):
            continue
        if not net.contains_ip(ip) or ip == net.gateway_ip or not _is_unicast_mac(mac):
            continue
        neighbors[ip] = Neighbor(ip=ip, mac=mac, state=state)
    return list(neighbors.values())


def resolve_hostname(ip: str, timeout: float = 0.8) -> str | None:
    """Best-effort hostname discovery (DNS/LLMNR). Never blocks the caller."""
    result: list[str | None] = [None]

    def _lookup() -> None:
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            if name and "." in name:
                result[0] = name.split(".")[0]
        except Exception:
            pass

    thread = threading.Thread(target=_lookup, daemon=True)
    thread.start()
    thread.join(timeout)
    return result[0]

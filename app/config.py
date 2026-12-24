"""Paths, constants, and formatting helpers for QuotaNet."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOCALES_DIR = BASE_DIR / "locales"
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"
DB_PATH = DATA_DIR / "quotanet.db"
LOG_PATH = LOG_DIR / "quotanet.log"
INDEX_PATH = BASE_DIR / "index.html"

# Local-server binding: loopback only, so the dashboard is never exposed to hotspot clients.
HOST = "127.0.0.1"
PORT = 8787

# A device is considered online if we observed real packet activity within this window.
ONLINE_WINDOW_SECONDS = 90.0

# A connection session ends after this much traffic inactivity (longer than the
# display "online" window to avoid connect/disconnect flapping on idle phones).
SESSION_IDLE_SECONDS = 180.0

# Real-time speeds are the average over the trailing window of this many seconds,
# reported per direction in Kbps (bits), never mixed with byte counts.
RATE_WINDOW_SECONDS = 5.0

# Traffic samples are aggregated into 60-second buckets.
SAMPLE_INTERVAL_SECONDS = 60.0

# Maximum time a throttled packet may be held before being dropped.
# Allows short TCP bursts to be paced smoothly instead of heavily retransmitting.
MAX_SHAPING_DELAY_SECONDS = 1.5

# WinDivert driver files shipped inside the pydivert wheel.
WIN_DIVERT_LAYER = "NETWORK_FORWARD"

DEFAULT_QUOTA_MB = 1024
DEFAULT_REDUCED_KBPS = 64


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)


def format_bytes(value: int | float, binary: bool = True) -> str:
    """Human readable byte count (binary by default: KB=1024)."""
    base = 1024 if binary else 1000
    units = ["B", "KiB", "MiB", "GiB", "TiB"] if binary else ["B", "KB", "MB", "GB", "TB"]
    val = float(max(0, value))
    for unit in units[:-1]:
        if val < base:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= base
    return f"{val:.2f} {units[-1]}"


def parse_size_to_bytes(text: str) -> int:
    """Parse a human size such as '1 GB', '500 MB', '1500000000', '1.5G'."""
    s = text.strip().lower().replace(",", "").replace(" ", "")
    if not s:
        raise ValueError("Empty size")
    multipliers = {
        "b": 1,
        "k": 1024,
        "kb": 1024,
        "kib": 1024,
        "m": 1024**2,
        "mb": 1024**2,
        "mib": 1024**2,
        "g": 1024**3,
        "gb": 1024**3,
        "gib": 1024**3,
        "t": 1024**4,
        "tb": 1024**4,
        "tib": 1024**4,
    }
    for suffix in sorted(multipliers, key=len, reverse=True):
        if s.endswith(suffix):
            num = s[: -len(suffix)]
            return max(0, int(float(num) * multipliers[suffix]))
    return max(0, int(float(s)))


def is_admin() -> bool:
    """True if the current process has an elevated (Administrator) token."""
    if os.name != "nt":
        return os.geteuid() == 0  # type: ignore[attr-defined]
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

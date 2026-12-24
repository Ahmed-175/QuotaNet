"""SQLite persistence for devices, daily usage, history, and enforcement events."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime
from typing import Any, Iterable

from .config import DB_PATH, DEFAULT_QUOTA_MB, DEFAULT_REDUCED_KBPS, ensure_dirs

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT UNIQUE,
    ip TEXT NOT NULL,
    custom_name TEXT,
    detected_name TEXT,
    vendor TEXT,
    quota_bytes INTEGER NOT NULL DEFAULT 1073741824,
    normal_limit_kbps INTEGER NOT NULL DEFAULT 0,
    post_quota_action TEXT NOT NULL DEFAULT 'reduce',
    reduced_kbps INTEGER NOT NULL DEFAULT 64,
    enforcement_enabled INTEGER NOT NULL DEFAULT 1,
    restriction_paused INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    period_date TEXT NOT NULL,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    UNIQUE(device_id, period_date)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    device_id INTEGER,
    category TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_date ON usage(period_date);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def local_today() -> str:
    """Local Windows system timezone date (YYYY-MM-DD)."""
    return datetime.now().astimezone().date().isoformat()


class Database:
    def __init__(self, path: str | None = None) -> None:
        ensure_dirs()
        self.path = path or str(DB_PATH)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _rows(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def get_meta(self, key: str) -> str | None:
        rows = self._rows("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0]["value"] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self._execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def log_event(self, category: str, message: str, device_id: int | None = None) -> None:
        self._execute(
            "INSERT INTO events(ts, device_id, category, message) VALUES (?, ?, ?, ?)",
            (now_iso(), device_id, category, message),
        )

    def get_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def ensure_period(self) -> bool:
        """Idempotently start the current local-day quota period.

        Usage rows are keyed by period_date, so historical records are preserved
        and a restart never resets a period more than once.
        """
        today = local_today()
        with self._lock:
            last = self.get_meta("last_reset_date")
            if last == today:
                return False
            self.set_meta("last_reset_date", today)
            self.log_event("reset", f"Daily quota period started ({today}); previous usage archived")
            self._conn.commit()
            return True

    def upsert_device(
        self,
        ip: str,
        mac: str | None,
        detected_name: str | None = None,
        vendor: str | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        today = local_today()
        with self._lock:
            row = None
            if mac:
                row = self._conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
            if row is None:
                row = self._conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()

            if row is not None:
                did = int(row["id"])
                new_mac = mac or row["mac"]
                self._conn.execute(
                    """UPDATE devices SET mac=?, ip=?, detected_name=COALESCE(?, detected_name),
                       vendor=COALESCE(?, vendor), last_seen=?, updated_at=? WHERE id=?""",
                    (
                        new_mac,
                        ip,
                        detected_name,
                        vendor,
                        now,
                        now,
                        did,
                    ),
                )
            else:
                cur = self._conn.execute(
                    """INSERT INTO devices(mac, ip, detected_name, vendor, quota_bytes, normal_limit_kbps,
                       post_quota_action, reduced_kbps, enforcement_enabled, restriction_paused,
                       first_seen, last_seen, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'reduce', ?, 1, 0, ?, ?, ?)""",
                    (
                        mac,
                        ip,
                        detected_name,
                        vendor,
                        DEFAULT_QUOTA_MB * 1024 * 1024,
                        0,
                        DEFAULT_REDUCED_KBPS,
                        now,
                        now,
                        now,
                    ),
                )
                did = int(cur.lastrowid)
                self._conn.execute(
                    "INSERT OR IGNORE INTO usage(device_id, period_date, down_bytes, up_bytes, updated_at) VALUES (?, ?, 0, 0, ?)",
                    (did, today, now),
                )
                self.log_event(
                    "device",
                    f"Discovered device {detected_name or 'Unknown'} ({ip}, {mac or 'no MAC'})",
                    did,
                )
            # Ensure current period row exists for existing devices too.
            self._conn.execute(
                "INSERT OR IGNORE INTO usage(device_id, period_date, down_bytes, up_bytes, updated_at) VALUES (?, ?, 0, 0, ?)",
                (did, today, now),
            )
            self._conn.commit()
            return self.get_device(did)

    def _with_usage(self, row: dict[str, Any], today: str) -> dict[str, Any]:
        usage = self._rows(
            "SELECT down_bytes, up_bytes FROM usage WHERE device_id = ? AND period_date = ?",
            (row["id"], today),
        )
        down = int(usage[0]["down_bytes"]) if usage else 0
        up = int(usage[0]["up_bytes"]) if usage else 0
        row["down_bytes"] = down
        row["up_bytes"] = up
        row["total_bytes"] = down + up
        return row

    def get_device(self, device_id: int) -> dict[str, Any]:
        rows = self._rows("SELECT * FROM devices WHERE id = ?", (device_id,))
        if not rows:
            raise KeyError(f"Device {device_id} not found")
        return self._with_usage(rows[0], local_today())

    def get_devices(self) -> list[dict[str, Any]]:
        today = local_today()
        rows = self._rows("SELECT * FROM devices ORDER BY id")
        return [self._with_usage(r, today) for r in rows]

    def add_usage(self, deltas: dict[int, tuple[int, int]]) -> None:
        if not deltas:
            return
        now = now_iso()
        today = local_today()
        with self._lock:
            self._conn.executemany(
                """INSERT INTO usage(device_id, period_date, down_bytes, up_bytes, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(device_id, period_date) DO UPDATE SET
                       down_bytes = down_bytes + excluded.down_bytes,
                       up_bytes = up_bytes + excluded.up_bytes,
                       updated_at = excluded.updated_at""",
                [(did, today, down, up, now) for did, (down, up) in deltas.items() if down or up],
            )
            self._conn.executemany(
                "UPDATE devices SET last_seen = ? WHERE id = ?",
                [(now, did) for did in deltas],
            )
            self._conn.commit()

    CONFIG_FIELDS = {
        "custom_name",
        "quota_bytes",
        "normal_limit_kbps",
        "post_quota_action",
        "reduced_kbps",
        "enforcement_enabled",
        "restriction_paused",
    }

    def update_device(self, device_id: int, **changes: Any) -> dict[str, Any]:
        fields = {k: v for k, v in changes.items() if k in self.CONFIG_FIELDS}
        if not fields:
            return self.get_device(device_id)
        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{k} = ?" for k in fields)
        with self._lock:
            cur = self._execute(
                f"UPDATE devices SET {assignments} WHERE id = ?",
                (*fields.values(), device_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Device {device_id} not found")
            self.log_event("config", f"Updated settings: {', '.join(changes.keys())}", device_id)
            return self.get_device(device_id)

    def reset_device_usage(self, device_id: int) -> dict[str, Any]:
        today = local_today()
        self._execute(
            "UPDATE usage SET down_bytes = 0, up_bytes = 0, updated_at = ? WHERE device_id = ? AND period_date = ?",
            (now_iso(), device_id, today),
        )
        self.log_event("reset", "Manual daily usage reset for device", device_id)
        return self.get_device(device_id)

    def get_history(self, device_id: int, limit: int = 30) -> list[dict[str, Any]]:
        return self._rows(
            """SELECT period_date, down_bytes, up_bytes, (down_bytes + up_bytes) AS total_bytes
               FROM usage WHERE device_id = ? ORDER BY period_date DESC LIMIT ?""",
            (device_id, limit),
        )

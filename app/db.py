"""SQLite persistence for devices, daily usage, history, and enforcement events.

Schema version 1 (Phase 1) adds, additively and without touching existing rows:
  * devices.is_known / randomized_mac / session_start
  * events.event_type / details (structured events; legacy rows keep NULL)
  * traffic_samples (60-second per-device buckets) and traffic_hourly
    (rolled-up samples older than the retention window; daily `usage` rows
    are permanent and are never rolled up or deleted)
  * settings (key/value defaults)

Migrations are versioned via PRAGMA user_version and run automatically on
open. Before the first migration of a non-empty database a backup copy is
written next to the database file.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from .config import DB_PATH, DEFAULT_QUOTA_MB, DEFAULT_REDUCED_KBPS, ensure_dirs
from .hotspot import is_randomized_mac

SCHEMA_VERSION = 1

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

# Phase 1 additions, applied by _migrate() to both fresh and existing databases.
MIGRATION_1 = """
CREATE TABLE IF NOT EXISTS traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    bucket_ts TEXT NOT NULL,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    UNIQUE(device_id, bucket_ts)
);
CREATE INDEX IF NOT EXISTS idx_samples_device_ts ON traffic_samples(device_id, bucket_ts);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON traffic_samples(bucket_ts);

CREATE TABLE IF NOT EXISTS traffic_hourly (
    bucket_hour TEXT NOT NULL,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(device_id, bucket_hour)
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events(device_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(event_type, ts DESC);
"""

DEFAULT_SETTINGS = {
    "default_quota_bytes": str(DEFAULT_QUOTA_MB * 1024 * 1024),
    "default_reduced_kbps": str(DEFAULT_REDUCED_KBPS),
    "sample_retention_days": "90",
}

SETTABLE_KEYS = set(DEFAULT_SETTINGS)


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def minute_floor_iso(moment: datetime | None = None) -> str:
    dt = (moment or datetime.now().astimezone()).replace(second=0, microsecond=0)
    return dt.isoformat(timespec="seconds")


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
            self._migrate()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Migrations
    # ------------------------------------------------------------------
    def _user_version(self) -> int:
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def _backup_before_migration(self) -> None:
        """Write a backup next to the DB file before altering a live database."""
        try:
            count = self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if not count:
                return
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            dest = f"{self.path}.pre-v{SCHEMA_VERSION}-{stamp}.bak"
            backup_conn = sqlite3.connect(dest)
            try:
                self._conn.backup(backup_conn)
            finally:
                backup_conn.close()
        except Exception:
            # A failed backup must not block startup; the migration itself
            # is additive. Callers/log surface errors via the main logger.
            pass

    def _add_column_if_missing(self, table: str, column: str, definition: str) -> None:
        cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {definition}")

    def _migrate(self) -> None:
        if self._user_version() >= SCHEMA_VERSION:
            return
        self._backup_before_migration()
        # Additive columns only; existing rows keep their values (is_known
        # defaults to 1 so devices recorded before this upgrade stay known).
        self._add_column_if_missing("devices", "is_known", "is_known INTEGER NOT NULL DEFAULT 1")
        self._add_column_if_missing("devices", "randomized_mac", "randomized_mac INTEGER NOT NULL DEFAULT 0")
        self._add_column_if_missing("devices", "session_start", "session_start TEXT")
        self._add_column_if_missing("events", "event_type", "event_type TEXT")
        self._add_column_if_missing("events", "details", "details TEXT")
        self._conn.executescript(MIGRATION_1)
        # Backfill randomized_mac for pre-existing devices.
        rows = self._conn.execute("SELECT id, mac FROM devices WHERE mac IS NOT NULL").fetchall()
        for row in rows:
            self._conn.execute(
                "UPDATE devices SET randomized_mac = ? WHERE id = ?",
                (1 if is_randomized_mac(row["mac"]) else 0, int(row["id"])),
            )
        for key, value in DEFAULT_SETTINGS.items():
            self._conn.execute(
                "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (key, value)
            )
        self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self._conn.commit()

    # ------------------------------------------------------------------
    # Low-level helpers
    # ------------------------------------------------------------------
    def _rows(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    # ------------------------------------------------------------------
    # Meta & settings
    # ------------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        rows = self._rows("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0]["value"] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self._execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        rows = self._rows("SELECT value FROM settings WHERE key = ?", (key,))
        if rows:
            return rows[0]["value"]
        return DEFAULT_SETTINGS.get(key, default)

    def get_settings(self) -> dict[str, str]:
        rows = self._rows("SELECT key, value FROM settings")
        merged = dict(DEFAULT_SETTINGS)
        merged.update({r["key"]: r["value"] for r in rows})
        return merged

    def set_settings(self, values: dict[str, str]) -> dict[str, str]:
        with self._lock:
            for key, value in values.items():
                if key not in SETTABLE_KEYS:
                    continue
                self._conn.execute(
                    "INSERT INTO settings(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, str(value)),
                )
            self._conn.commit()
        return self.get_settings()

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def log_event(
        self,
        category: str,
        message: str,
        device_id: int | None = None,
        event_type: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self._execute(
            "INSERT INTO events(ts, device_id, category, message, event_type, details)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                now_iso(),
                device_id,
                category,
                message,
                event_type,
                json.dumps(details) if details is not None else None,
            ),
        )

    def get_events(
        self,
        limit: int = 100,
        device_id: int | None = None,
        event_type: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            params.append(until)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return self._rows(f"SELECT * FROM events{where} ORDER BY id DESC LIMIT ?", (*params, limit))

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
            self.log_event(
                "reset",
                f"Daily quota period started ({today}); previous usage archived",
                event_type="quota_renewed",
                details={"period_date": today},
            )
            self._conn.commit()
            return True

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------
    def upsert_device(
        self,
        ip: str,
        mac: str | None,
        detected_name: str | None = None,
        vendor: str | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        today = local_today()
        randomized = 1 if (mac and is_randomized_mac(mac)) else 0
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
                       vendor=COALESCE(?, vendor), randomized_mac=?, last_seen=?, updated_at=? WHERE id=?""",
                    (
                        new_mac,
                        ip,
                        detected_name,
                        vendor,
                        1 if (new_mac and is_randomized_mac(new_mac)) else 0,
                        now,
                        now,
                        did,
                    ),
                )
            else:
                try:
                    quota = int(self.get_setting("default_quota_bytes") or DEFAULT_QUOTA_MB * 1024 * 1024)
                except (TypeError, ValueError):
                    quota = DEFAULT_QUOTA_MB * 1024 * 1024
                try:
                    reduced = int(self.get_setting("default_reduced_kbps") or DEFAULT_REDUCED_KBPS)
                except (TypeError, ValueError):
                    reduced = DEFAULT_REDUCED_KBPS
                cur = self._conn.execute(
                    """INSERT INTO devices(mac, ip, detected_name, vendor, quota_bytes, normal_limit_kbps,
                       post_quota_action, reduced_kbps, enforcement_enabled, restriction_paused,
                       is_known, randomized_mac, first_seen, last_seen, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'reduce', ?, 1, 0, 0, ?, ?, ?, ?)""",
                    (
                        mac,
                        ip,
                        detected_name,
                        vendor,
                        quota,
                        0,
                        reduced,
                        randomized,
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
                    event_type="discovered",
                    details={
                        "ip": ip,
                        "mac": mac,
                        "randomized_mac": bool(randomized),
                        "detected_name": detected_name,
                    },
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

    def set_session_start(self, device_id: int, started_at: str | None) -> None:
        self._execute(
            "UPDATE devices SET session_start = ?, updated_at = ? WHERE id = ?",
            (started_at, now_iso(), device_id),
        )

    def clear_sessions(self) -> None:
        self._execute("UPDATE devices SET session_start = NULL WHERE session_start IS NOT NULL")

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
        "is_known",
    }

    def update_device(self, device_id: int, **changes: Any) -> dict[str, Any]:
        fields = {k: v for k, v in changes.items() if k in self.CONFIG_FIELDS}
        if not fields:
            return self.get_device(device_id)
        # Naming a device makes it known (unknown = highlight-only flag).
        if fields.get("custom_name") and "is_known" not in fields:
            fields["is_known"] = 1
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
        self.log_event(
            "reset",
            "Manual daily usage reset for device",
            device_id,
            event_type="manual_reset",
        )
        return self.get_device(device_id)

    def get_history(self, device_id: int, limit: int = 30) -> list[dict[str, Any]]:
        return self._rows(
            """SELECT period_date, down_bytes, up_bytes, (down_bytes + up_bytes) AS total_bytes
               FROM usage WHERE device_id = ? ORDER BY period_date DESC LIMIT ?""",
            (device_id, limit),
        )

    # ------------------------------------------------------------------
    # Monthly totals (derived live from the permanent daily usage rows)
    # ------------------------------------------------------------------
    def get_month_totals(self, month: str | None = None) -> dict[int, tuple[int, int]]:
        prefix = (month or local_today()[:7]) + "%"
        rows = self._rows(
            """SELECT device_id, COALESCE(SUM(down_bytes), 0) AS down, COALESCE(SUM(up_bytes), 0) AS up
               FROM usage WHERE period_date LIKE ? GROUP BY device_id""",
            (prefix,),
        )
        return {int(r["device_id"]): (int(r["down"]), int(r["up"])) for r in rows}

    def get_month_total(self, month: str | None = None) -> tuple[int, int]:
        totals = self.get_month_totals(month)
        return (
            sum(d for d, _ in totals.values()),
            sum(u for _, u in totals.values()),
        )

    # ------------------------------------------------------------------
    # Traffic samples & retention rollup
    # ------------------------------------------------------------------
    def add_samples(self, bucket_ts: str, deltas: dict[int, tuple[int, int]]) -> None:
        if not deltas:
            return
        with self._lock:
            self._conn.executemany(
                """INSERT INTO traffic_samples(device_id, bucket_ts, down_bytes, up_bytes)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(device_id, bucket_ts) DO UPDATE SET
                       down_bytes = down_bytes + excluded.down_bytes,
                       up_bytes = up_bytes + excluded.up_bytes""",
                [(did, bucket_ts, down, up) for did, (down, up) in deltas.items() if down or up],
            )
            self._conn.commit()

    def get_samples(
        self, device_id: int | None = None, since: str | None = None, until: str | None = None, limit: int = 5000
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if since is not None:
            clauses.append("bucket_ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("bucket_ts <= ?")
            params.append(until)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return self._rows(
            f"SELECT * FROM traffic_samples{where} ORDER BY bucket_ts ASC LIMIT ?", (*params, limit)
        )

    def rollup_old_samples(self, retention_days: int = 90) -> int:
        """Roll samples older than the retention window into hourly aggregates.

        Hourly rows are kept indefinitely; the permanent daily `usage` ledger
        is never touched. Returns the number of sample rows rolled up.
        Only the date/hour bucket prefix is used, so this is timezone-safe
        for the locally-stamped bucket_ts values written by the sampler.
        """
        cutoff = (datetime.now().astimezone() - timedelta(days=retention_days)).date().isoformat()
        with self._lock:
            count = self._conn.execute(
                "SELECT COUNT(*) FROM traffic_samples WHERE substr(bucket_ts, 1, 10) < ?", (cutoff,)
            ).fetchone()[0]
            if not count:
                return 0
            self._conn.execute(
                """INSERT INTO traffic_hourly(bucket_hour, device_id, down_bytes, up_bytes)
                   SELECT substr(bucket_ts, 1, 13) || ':00:00' || substr(bucket_ts, 20),
                          device_id, SUM(down_bytes), SUM(up_bytes)
                   FROM traffic_samples
                   WHERE substr(bucket_ts, 1, 10) < ?
                   GROUP BY substr(bucket_ts, 1, 13) || ':00:00' || substr(bucket_ts, 20), device_id
                   ON CONFLICT(device_id, bucket_hour) DO UPDATE SET
                       down_bytes = down_bytes + excluded.down_bytes,
                       up_bytes = up_bytes + excluded.up_bytes""",
                (cutoff,),
            )
            self._conn.execute(
                "DELETE FROM traffic_samples WHERE substr(bucket_ts, 1, 10) < ?", (cutoff,)
            )
            self._conn.commit()
            return int(count)

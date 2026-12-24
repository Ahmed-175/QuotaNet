"""Phase 1 tests (stdlib unittest, no WinDivert/admin required).

These are SIMULATED unit/API-logic tests: fake packets, fake divert handle,
temporary SQLite databases. They do not prove behaviour on a real network;
real-device verification is done separately against the running app.
Run: .venv\\Scripts\\python.exe -m unittest discover -s tests -v
"""

from __future__ import annotations

import ipaddress
import sqlite3
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path

from app.db import Database
from app.engine import QuotaEngine
from app.hotspot import HotspotNetwork, is_randomized_mac

OLD_SCHEMA = """
CREATE TABLE devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT UNIQUE, ip TEXT NOT NULL,
    custom_name TEXT, detected_name TEXT, vendor TEXT,
    quota_bytes INTEGER NOT NULL DEFAULT 1073741824,
    normal_limit_kbps INTEGER NOT NULL DEFAULT 0,
    post_quota_action TEXT NOT NULL DEFAULT 'reduce',
    reduced_kbps INTEGER NOT NULL DEFAULT 64,
    enforcement_enabled INTEGER NOT NULL DEFAULT 1,
    restriction_paused INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    period_date TEXT NOT NULL, down_bytes INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
    UNIQUE(device_id, period_date)
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, device_id INTEGER,
    category TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


@dataclass
class FakePacket:
    src_addr: str
    dst_addr: str
    size: int = 1000
    raw: bytes = field(default=b"")

    def __post_init__(self):
        if not self.raw:
            self.raw = b"x" * self.size


class FakeDivert:
    def __init__(self):
        self.sent: list = []
        self.is_open = True

    def send(self, packet, recalculate_checksum=False):
        self.sent.append(packet)

    def close(self):
        self.is_open = False


def make_net() -> HotspotNetwork:
    return HotspotNetwork(
        interface_index=42,
        interface_alias="Local Area Connection* 10",
        interface_description="Microsoft Wi-Fi Direct Virtual Adapter #2",
        gateway_ip="192.168.137.1",
        cidr="192.168.137.1/24",
        subnet=ipaddress.IPv4Network("192.168.137.0/24"),
        up=True,
        adapter_mac="86-1B-77-91-DD-59",
    )


class TempDbTestCase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.db_path = str(Path(self._tmpdir.name) / "test.db")


class MigrationTests(TempDbTestCase):
    def _build_old_db(self):
        con = sqlite3.connect(self.db_path)
        con.executescript(OLD_SCHEMA)
        now = "2026-12-24T18:00:00+02:00"
        con.execute(
            "INSERT INTO devices(mac, ip, detected_name, first_seen, last_seen, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            ("4A-48-5A-28-87-FD", "192.168.137.111", "realme-C53", now, now, now),
        )
        con.execute(
            "INSERT INTO devices(mac, ip, detected_name, first_seen, last_seen, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            ("00-1B-44-11-3A-B7", "192.168.137.50", "Desktop", now, now, now),
        )
        con.execute(
            "INSERT INTO usage(device_id, period_date, down_bytes, up_bytes, updated_at)"
            " VALUES (1, '2026-12-24', 111, 222, ?)",
            (now,),
        )
        con.execute(
            "INSERT INTO events(ts, device_id, category, message) VALUES (?, 1, 'device', 'old event')",
            (now,),
        )
        con.commit()
        con.close()

    def test_migration_preserves_data_and_backfills(self):
        self._build_old_db()
        db = Database(self.db_path)
        self.addCleanup(db.close)
        self.assertEqual(db._user_version(), 1)
        devices = {d["id"]: d for d in db.get_devices()}
        self.assertEqual(devices[1]["detected_name"], "realme-C53")
        self.assertEqual(devices[1]["is_known"], 1)  # pre-upgrade devices stay known
        self.assertEqual(devices[1]["randomized_mac"], 1)  # 0x4A & 0x02
        self.assertEqual(devices[2]["randomized_mac"], 0)  # 0x00 & 0x02 == 0
        history = db.get_history(1)
        self.assertEqual(history[0]["down_bytes"], 111)
        self.assertEqual(history[0]["up_bytes"], 222)
        tables = {r[0] for r in db._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"traffic_samples", "traffic_hourly", "settings"} <= tables)
        backups = list(Path(self._tmpdir.name).glob("*.bak"))
        self.assertEqual(len(backups), 1)  # backup written before migrating live data

    def test_new_device_after_migration_is_unknown(self):
        self._build_old_db()
        db = Database(self.db_path)
        self.addCleanup(db.close)
        dev = db.upsert_device("192.168.137.99", "00-1B-44-11-3A-B8", "NewPhone")
        self.assertEqual(dev["is_known"], 0)
        events = db.get_events(event_type="discovered", device_id=dev["id"])
        self.assertEqual(len(events), 1)

    def test_migration_is_idempotent(self):
        self._build_old_db()
        Database(self.db_path).close()
        db = Database(self.db_path)
        self.addCleanup(db.close)
        self.assertEqual(db._user_version(), 1)
        self.assertEqual(len(db.get_devices()), 2)

    def test_is_randomized_mac(self):
        self.assertTrue(is_randomized_mac("4A-48-5A-28-87-FD"))
        self.assertFalse(is_randomized_mac("00-1B-44-11-3A-B7"))
        self.assertFalse(is_randomized_mac("not-a-mac"))


class SampleRollupTests(TempDbTestCase):
    def test_rollup_moves_old_samples_to_hourly_keeps_recent_and_usage(self):
        db = Database(self.db_path)
        self.addCleanup(db.close)
        dev = db.upsert_device("192.168.137.50", "00-1B-44-11-3A-B7", "Phone")
        did = dev["id"]
        db.add_usage({did: (1000, 500)})
        db.add_samples(
            "2020-01-01T01:05:00+02:00", {did: (100, 50)}
        )
        db.add_samples("2020-01-01T01:55:00+02:00", {did: (300, 150)})
        from app.db import minute_floor_iso

        now_bucket = minute_floor_iso()
        db.add_samples(now_bucket, {did: (7, 3)})

        rolled = db.rollup_old_samples(retention_days=90)
        self.assertEqual(rolled, 2)
        hourly = db._rows("SELECT * FROM traffic_hourly WHERE device_id = ?", (did,))
        self.assertEqual(len(hourly), 1)
        self.assertEqual(hourly[0]["bucket_hour"], "2020-01-01T01:00:00+02:00")
        self.assertEqual((hourly[0]["down_bytes"], hourly[0]["up_bytes"]), (400, 200))
        remaining = db.get_samples(device_id=did)
        self.assertEqual([(r["down_bytes"], r["up_bytes"]) for r in remaining], [(7, 3)])
        # Permanent daily ledger untouched by rollup.
        self.assertEqual(db.get_history(did)[0]["total_bytes"], 1500)


class EnginePacketTests(TempDbTestCase):
    def setUp(self):
        super().setUp()
        self.db = Database(self.db_path)
        self.addCleanup(self.db.close)
        self.engine = QuotaEngine(self.db)
        self.engine.net = make_net()
        self.fake = FakeDivert()
        self.engine.divert = self.fake
        self.engine.monitoring_active = True
        dev = self.db.upsert_device("192.168.137.50", "00-1B-44-11-3A-B7", "TestPhone")
        self.did = int(dev["id"])
        self.engine.refresh_rules()

    def test_up_down_accounting_and_reinject(self):
        now = 1000.0
        self.engine._handle_packet(FakePacket("192.168.137.50", "8.8.8.8", 1000), now)
        self.engine._handle_packet(FakePacket("8.8.8.8", "192.168.137.50", 2000), now)
        self.assertEqual(self.engine._pending_usage[self.did], [2000, 1000])
        self.assertEqual(len(self.fake.sent), 2)

    def test_gateway_ip_is_never_a_device(self):
        now = 1000.0
        self.engine._handle_packet(FakePacket("8.8.8.8", "192.168.137.1", 1000), now)
        self.engine._handle_packet(FakePacket("192.168.137.1", "8.8.8.8", 1000), now)
        self.assertEqual(len(self.db.get_devices()), 1)
        self.assertEqual(self.engine._pending_usage, {})
        self.assertEqual(len(self.fake.sent), 2)  # both reinjected fail-open

    def test_client_to_client_not_counted(self):
        self.engine._handle_packet(FakePacket("192.168.137.50", "192.168.137.60", 1000), 1000.0)
        self.assertEqual(self.engine._pending_usage, {})

    def test_block_rule_drops_without_accounting(self):
        self.db.update_device(self.did, quota_bytes=100, post_quota_action="block")
        self.db.add_usage({self.did: (60, 60)})
        self.engine.refresh_rules()
        self.engine._handle_packet(FakePacket("192.168.137.50", "8.8.8.8", 1000), 1000.0)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.engine.stats["packets_blocked"], 1)
        self.assertEqual(self.engine._pending_usage, {})

    def test_limit_queues_then_flush_accounts_on_release(self):
        self.db.update_device(self.did, normal_limit_kbps=64)
        self.engine.refresh_rules()
        now = 1000.0
        # Burst allowance covers the first 1000 B packet immediately.
        self.engine._handle_packet(FakePacket("8.8.8.8", "192.168.137.50", 1000), now)
        self.assertEqual(len(self.fake.sent), 1)
        # Second packet must wait for tokens (8000 B/s -> +125 ms).
        self.engine._handle_packet(FakePacket("8.8.8.8", "192.168.137.50", 1000), now)
        self.assertEqual(len(self.fake.sent), 1)
        self.engine._flush_ready(now + 0.2)
        self.assertEqual(len(self.fake.sent), 2)
        self.assertEqual(self.engine._pending_usage[self.did], [2000, 0])

    def test_packet_error_reinjects_fail_open_and_loop_survives(self):
        def boom(ip):
            raise RuntimeError("simulated DB failure")

        self.engine._ensure_device_for_ip = boom  # type: ignore[method-assign]
        packet = FakePacket("192.168.137.77", "8.8.8.8", 500)
        self.engine._handle_packet_safe(packet, 1000.0)  # must not raise
        self.assertEqual(self.fake.sent, [packet])  # fail-open reinjection
        self.assertEqual(self.engine.stats["packet_errors"], 1)

    def test_stale_ip_map_rebuilt_on_refresh(self):
        self.assertIn("192.168.137.50", self.engine._ip_to_device)
        self.db.upsert_device("192.168.137.51", "00-1B-44-11-3A-B7", "TestPhone")
        self.engine.refresh_rules()
        self.assertNotIn("192.168.137.50", self.engine._ip_to_device)
        self.assertEqual(self.engine._ip_to_device["192.168.137.51"], self.did)

    def test_split_rates_five_second_window(self):
        now = 1000.0
        self.engine._account(self.did, "down", 5000, now)
        self.engine._account(self.did, "up", 1000, now)
        self.assertEqual(self.engine._device_rates(self.did, now + 0.1), (8.0, 1.6))
        self.assertEqual(self.engine._device_rates(self.did, now + 6.0), (0.0, 0.0))

    def test_samples_flush_independently_of_usage(self):
        now = 1000.0
        self.engine._account(self.did, "down", 3000, now)
        self.engine._account(self.did, "up", 500, now)
        self.engine.flush_samples()
        samples = self.db.get_samples(device_id=self.did)
        self.assertEqual([(s["down_bytes"], s["up_bytes"]) for s in samples], [(3000, 500)])
        self.engine.flush_usage()
        self.assertEqual(self.db.get_device(self.did)["total_bytes"], 3500)

    def test_session_transitions_connected_disconnected_returned(self):
        self.engine._last_traffic[self.did] = 1000.0
        self.engine._evaluate_sessions(now=1000.0)
        self.assertIsNotNone(self.db.get_device(self.did)["session_start"])
        self.engine._evaluate_sessions(now=1000.0 + 181.0)
        self.assertIsNone(self.db.get_device(self.did)["session_start"])
        self.engine._last_traffic[self.did] = 1400.0
        self.engine._evaluate_sessions(now=1400.0)
        kinds = [e["event_type"] for e in reversed(self.db.get_events(limit=50, device_id=self.did))]
        self.assertIn("connected", kinds)
        self.assertIn("disconnected", kinds)
        self.assertIn("returned", kinds)

    def test_month_totals_from_daily_usage(self):
        self.db.add_usage({self.did: (100000, 50000)})
        totals = self.db.get_month_totals()
        self.assertEqual(totals[self.did], (100000, 50000))


class ApiLogicTests(TempDbTestCase):
    """Endpoint-function tests with engine stubbed (no WinDivert, no HTTP).

    Importing app.main constructs the real Database once (running the same
    additive migration the server runs on startup, with backup). All reads/
    writes below are redirected to a temporary database via module globals.
    """

    def setUp(self):
        super().setUp()
        import app.main as main_module

        self.main = main_module
        self._orig_db, self._orig_engine = main_module.db, main_module.engine
        self.db = Database(self.db_path)
        self.engine = QuotaEngine(self.db)
        seed = self.db.upsert_device("192.168.137.111", "4A-48-5A-28-87-FD", "realme-C53")
        self.did = int(seed["id"])
        main_module.db = self.db
        main_module.engine = self.engine
        self.addCleanup(self._restore)

    def _restore(self):
        self.main.db = self._orig_db
        self.main.engine = self._orig_engine
        self.db.close()

    def test_devices_view_new_fields(self):
        views = self.engine.get_devices_view()
        self.assertEqual(len(views), 1)
        v = views[0]
        self.assertEqual(v["is_known"], 0)
        self.assertEqual(v["randomized_mac"], 1)
        self.assertIn("down_kbps", v)
        self.assertIn("up_kbps", v)
        self.assertIn("month_total_bytes", v)

    def test_naming_device_makes_it_known(self):
        from app.main import DeviceUpdate, update_device

        updated = update_device(self.did, DeviceUpdate(custom_name="My Phone"))
        self.assertEqual(updated["is_known"], 1)
        self.assertEqual(updated["custom_name"], "My Phone")

    def test_settings_roundtrip_and_retention(self):
        from app.main import SettingsUpdate, get_settings, update_settings

        self.assertEqual(get_settings()["sample_retention_days"], 90)
        update_settings(SettingsUpdate(sample_retention_days=30))
        self.assertEqual(get_settings()["sample_retention_days"], 30)

    def test_events_filter_by_type(self):
        from app.main import events as list_events

        discovered = list_events(event_type="discovered", device_id=self.did)
        self.assertEqual(len(discovered), 1)
        self.assertEqual(discovered[0]["device_id"], self.did)


if __name__ == "__main__":
    unittest.main()

# QuotaNet — Phase 1 Implementation Notes

Phase 1 (approved scope): fix packet-thread exception handling, hotspot
recovery, stale IP→device maps, gateway exclusion, split download/upload
speeds, 60-second traffic samples with 90-day retention rollup, connection
sessions + structured events, safe DB migration, first automated tests.
Highlight-only unknown devices (no automatic restriction). No Phase 2–5 work.

## What was implemented

### Database — migration v1 (`app/db.py`)
- Versioned via `PRAGMA user_version`; additive only (`ALTER TABLE ADD COLUMN`
  guarded by `PRAGMA table_info`, new tables via `CREATE TABLE IF NOT EXISTS`).
  A backup (`quotanet.db.pre-v1-<timestamp>.bak`) is written next to the DB
  before migrating a non-empty database. Verified on the live DB: all
  6 devices, usage rows and 125 events preserved.
- `devices.is_known` (pre-upgrade devices backfilled known=1; newly discovered
  devices start unknown=0 until named or marked known), `randomized_mac`
  (locally-administered bit, backfilled), `session_start`.
- `events.event_type` + `events.details` (JSON). Structured types now emitted:
  `discovered`, `connected`, `returned`, `disconnected`, `quota_exceeded`,
  `limit_applied`, `blocked`, `quota_renewed`, `manual_reset`,
  `engine_started`, `engine_stopped`, `engine_unavailable`,
  `samples_rolled_up`. Legacy rows keep NULL event_type; `/api/events` gained
  `device_id`/`event_type`/`since`/`until` filters.
- `traffic_samples` (60 s per-device buckets, fed by an accumulator
  independent of the daily `usage` ledger — no double counting),
  `traffic_hourly` rollup target, `settings` key/value (defaults:
  quota 1 GiB, reduced 64 Kbps, sample retention 90 days).
- Retention: samples older than `sample_retention_days` (90) are rolled into
  hourly aggregates and removed from `traffic_samples`; hourly rows and the
  permanent daily `usage` ledger are never deleted.
- Monthly totals are derived live from permanent daily rows
  (`get_month_totals()`), cached 30 s in the engine view.

### Engine (`app/engine.py`)
- **Packet-loop hardening:** `_handle_packet_safe()` wraps per-packet handling;
  on exception the packet is reinjected fail-open, the error is counted/logged,
  and 100 consecutive failures mark enforcement unavailable (honest state)
  instead of the thread dying silently while reporting "active".
- **Hotspot watch loop:** re-detects the adapter every 5 s (30 s when healthy);
  opens the WinDivert handle automatically when the hotspot appears, tears
  down and reopens it if the subnet/adapter signature changes, and cleans up
  stale handles whose packet thread died. Handle-bound threads (packet,
  shaper, DHCP) now use a per-handle stop event; teardown joins them without
  holding `_lock`, flushes shaped packets, then closes (fail-open).
- **Identity maps rebuilt** from scratch on every `refresh_rules()` (stale
  IP→device entries can no longer misattribute traffic after an IP change).
- **Gateway excluded** from packet accounting (no phantom `.1` device).
- **Split speeds:** per-direction 5 s sliding windows; devices expose
  `down_kbps`/`up_kbps` (plus legacy combined `observed_kbps`); status exposes
  `network_down_kbps`/`network_up_kbps` and `rate_window_seconds`. Bits (Kbps)
  are never mixed with byte counts in labels.
- **Connection sessions:** traffic-based state machine (unknown → connected →
  disconnected after 180 s idle → returned) emitting structured events and
  persisting `session_start`; view exposes `connection_duration_seconds`.
- **Duplicate hints:** devices sharing a detected hostname under distinct MACs
  are flagged `possible_duplicate` with `duplicate_device_ids` — a manual-review
  hint only. Devices are never auto-merged (not by hostname, never by IP alone);
  `randomized_mac` flags locally-administered MACs whose identity may change.
- Enforcement-event spam reduced: routine "Unlimited" states are no longer
  logged on every restart; transitions emit structured events.

### API / frontend (minimal, Phase 1 only)
- `PATCH /api/devices/{id}` accepts `is_known`; naming a device also marks it
  known. `GET/PUT /api/settings` (validated keys). `/api/status` adds monthly
  totals and network split speeds.
- Dashboard: badges for New/unknown, Randomized MAC, Possible duplicate;
  ↓/↑ Kbps speeds; monthly total and session duration per device; a
  "Mark as known" button for unknown devices. Both locales updated.
  No new pages yet (Phase 2).

## Verification evidence

### Simulated tests — `tests/test_phase1.py` (stdlib unittest, 20 tests, all passing)
Fake packets/divert and temporary databases; no WinDivert, admin, or real
network. Covers: migration preserves data/backfills/backup/idempotence,
unknown-device default, sample rollup to hourly (usage untouched), up/down
accounting, gateway + client↔client exclusion, block drop, token-bucket
queue-then-account-on-release, per-packet error fail-open reinjection,
stale-map rebuild, split 5 s rates, independent sample flush, session
transitions, month totals, and API-logic tests (endpoint functions with the
engine stubbed — httpx/TestClient is intentionally not a dependency).
**These prove code logic only; they are not real-network evidence.**

### Real-device verification — PASS (passive, new code running elevated) [real]
- Server restarted on Phase 1 code at 01:19:32; status shows split network
  speeds, monthly totals, `packet_errors=0`, `send_errors=0`.
- Duplicate hints live and correct: realme-C53 grouped as devices 1/3/5,
  tablet as 2/4, OPPO-A74 unique; all flagged `randomized_mac=1`.
- 60 s passive poll: per-device up/down counters moved correctly
  (e.g. tablet ↑/↓ split 3,245/77 Kbps during a burst; phones small
  background [down] + [up]); 3 `connected` session events emitted;
  `traffic_samples` rows appeared per device per minute.
- A manual_reset event for device 6 at 01:20:29 (dashboard click, not an
  automatic path) zeroed its today row (~406 MB of today detail lost from the
  daily ledger) — pre-existing manual-reset behaviour, now also recorded as a
  structured `manual_reset` event. Minute samples continue from that point.

### Real-device verification — NOT DONE (pending, recorded honestly)
- **Known-size transfer accuracy test:** a before-snapshot was taken
  (2026-12-25 01:21:18) but no known-size download/upload was performed, so
  absolute byte accuracy vs phone-side ground truth (and the not-double-counted
  check against ground truth) remains **unverified**. Protocol: fresh
  before-snapshot → transfer a ≥50 MB file of known exact size on one device →
  after-snapshot → expect delta ≈ size + ~1–5 % header overhead, not ~2×.
- **Speed-limit/block real-traffic verification:** deliberately deferred to
  Phase 4 per approval; no disruptive enforcement test was run in Phase 1.
  The token-bucket/block code paths are covered only by simulated tests.

## Known limitations carried forward
- MAC randomization: identity cannot be correlated across MAC changes;
  duplicate flags are hints for future manual merging (merge itself is a later
  phase; design preserves each identity's history until then).
- Metric = IP packet bytes incl. headers for delivered forwarded packets;
  dropped/blocked bytes are not added to usage.
- Single Python packet thread is a throughput ceiling at very high rates.
- Hotspot must be elevated for monitoring; watch loop recovers the handle
  automatically once the hotspot is up and the process is admin.
- `vendor` column still unused; manual reset still zeroes today's row
  (event-logged, samples preserved going forward within the same day only
  from reset time onward for that device's already-sampled minutes).

*Phase 1 ends here. Phase 2 (reports/charts/device details/history page),
Phase 3 (domain monitoring), Phase 4 (enforcement verification) and Phase 5
(analytics) have not been started.*

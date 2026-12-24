# QuotaNet — Phase 0 Codebase Audit & Traffic Verification

Date: 2026-12-25 · Scope: audit only, **no code modified**. Live checks were read-only
(polling the already-running elevated server). Commit/push of this document only.

Evidence classes used below: **[real]** = observed with real devices on the hotspot now,
**[db]** = read from `data/quotanet.db`, **[code]** = verified by reading source,
**[log]** = `logs/quotanet.log`, **[unverified]** = not yet proven with real traffic.

---

## 1. Current architecture (verified)

```
Phone/tablet ──Wi-Fi Direct (vwifimp)──► Windows ICS/NAT 192.168.137.1/24 ──► Internet
                     │
        QuotaNet (elevated, loopback :8787)
        ├─ app/hotspot.py   read-only PowerShell discovery: adapter, ICS scope (registry),
        │                   ARP neighbor table (Get-NetNeighbor), reverse-DNS names
        ├─ app/engine.py    pydivert NETWORK_FORWARD handle, filter = hotspot /24 only
        │                   ├─ packet thread: blocking recv → account / shape / block → reinject
        │                   ├─ shaper thread: token-bucket release + usage flush every 0.4 s
        │                   ├─ discovery thread: ARP poll every 3 s → upsert devices
        │                   ├─ DHCP sniff thread: UDP 68→67 hostnames (NETWORK, SNIFF|RECV_ONLY)
        │                   └─ midnight thread: db.ensure_period() every 1 s
        ├─ app/db.py        SQLite (WAL), single connection + RLock
        ├─ app/main.py      FastAPI, sync endpoints (threadpool), loopback only
        ├─ app/launcher.py  UAC elevation, single-instance mutex, port takeover
        └─ index.html       single-file dashboard, ar/en, polls every 2 s
```

- Stack: Python 3.12 venv, FastAPI + uvicorn + pydivert 4.0.1, SQLite, one HTML file.
  No tests exist in the repo. `requirements.txt` unchanged and sufficient so far.
- Startup: `start.bat` → `app.launcher` (UAC once) → uvicorn foreground. Never touches
  hotspot/ICS/firewall settings **[code]**. Closing handles = fail-open **[code]**.

### Database today (`data/quotanet.db`, `PRAGMA user_version = 0`, no migration framework)

| Table | Contents | Rows (2026-12-25) |
|---|---|---|
| `devices` | id, mac UNIQUE, ip, custom/detected name, vendor (never populated), quota_bytes (default 1 GiB/day), normal_limit_kbps, post_quota_action (`reduce`\|`block`), reduced_kbps (64), enforcement_enabled, restriction_paused, first/last_seen | 6 |
| `usage` | per-device per-day `down_bytes`/`up_bytes`, UNIQUE(device_id, period_date) | 9 date-rows, history preserved |
| `events` | ts, device_id, category (free text), message (free text) | 125 |
| `meta` | `last_reset_date` (idempotent midnight reset) | 1 |

### API today
`GET /` · `GET /locales/{ar,en}.json` · `GET /api/status` · `GET /api/devices` ·
`PATCH /api/devices/{id}` · `POST /api/devices/{id}/reset` ·
`GET /api/devices/{id}/history` (exists, **frontend never calls it** — verified by grep) ·
`GET /api/events?limit=` (no filters) · `POST /api/elevate` · `POST /api/shutdown` (loopback-only) ·
`POST /api/restart-engine`.

---

## 2. Traffic verification — the critical question

**Verdict: real hotspot client traffic IS intercepted and attributed per device [real].**
Opening the handle is not the only evidence:

1. **Live poll (now, elevated server since 01:08:19) [real]:** 60 s of passive observation:
   `packets_seen +13,059`, `bytes_accounted +14,686,619`, `send_errors 0`. Per-device DB deltas
   matched the counter within sampling skew (dev4 tablet +11,013,011 B down / +207,782 up;
   dev6 phone +3,547,249 down / +40,918 up; dev5 small background). Down≫up split is correct.
2. **Overnight DB history [db]:** 2026-12-24 counted 767 MB down (dev4), 667 MB (dev5),
   223 MB (dev6) through the same engine; a ~6 h 18 m continuous run is in the log (mutex held
   at 01:02) **[log]**. Midnight reset fired exactly 00:00:00 → new 2026-12-25 rows **[db]**.
3. **Internal consistency:** sum of per-device deltas ≈ `bytes_accounted` delta (±2 % at 1 ms
   HTTP-call skew during bursts) — no sign of double counting internally. Reinjected packets
   are not recaptured by the same handle (totals are plausible, not 2×).

**Not yet proven [unverified]:**
- **Absolute accuracy vs phone-side ground truth.** Metric = `len(packet.raw)` (IP bytes incl.
  headers, once per forwarded packet, dropped/throttled excess excluded because accounting
  happens on delivery). A known-size transfer test (Phase 1 protocol below) is still required.
- **Speed limiting / blocking with real traffic.** `data/e2e_probe.json` shows **0 bytes in all
  three phases** — that probe never generated traffic and the phone was idle, so it proves
  nothing about enforcement. Current run: `packets_shaped/dropped/blocked = 0`. Circumstantial
  only: dev3 exhausted its test 50 MB quota at 18:36 and was last seen 18:41 **[db]**. The code
  path (combined token bucket + drop) is plausible **[code]** but **must not be claimed working**
  until the Phase 1 real-device test passes.
- Historical crashes: `0xC0000005` exits at 18:06/18:18/18:19 on 12-24 were the pydivert
  timed-receive use-after-free, fixed in `36bed8b` (blocking recv only, since kept) **[log]**.
  No post-fix crash observed; later exits are Ctrl+C (`0xC000013A`) **[log]**.

### Network limitations (hard constraints for later phases)
- IPv4 + ICS subnet only; laptop's own traffic and client↔client traffic excluded by design **[code]**.
- If not elevated, or hotspot adapter down at launch: **no traffic monitoring at all** (ARP
  discovery still runs; counters frozen). Dashboard banner states this honestly **[code/log]**.
- Single packet thread serializes all devices in Python — fine for typical hotspot loads,
  a throughput ceiling at gigabit rates; shaping queues packets up to 1.5 s then drops (TCP pain).
- **MAC randomization is already biting [db]:** the same `realme-C53` exists as devices 1, 3, 5
  and the same `Ahmed-s-Tab-A7` as devices 2, 4 — every live MAC is locally-administered.
  Each identity gets a fresh quota. Identity cannot be correlated across MAC changes without
  client cooperation; mitigation = flag likely-randomized MACs + hostname hints, not silent merging.
- Metric counts forwarded deliveries, not attempts: blocked/dropped bytes are not added to usage.

---

## 3. What genuinely works vs incomplete/broken

### Works (evidence-backed)
Device discovery via ARP + DHCP hostname + reverse DNS **[db]** (real names above) · per-device
up/down daily accounting persisted across restarts **[db/real]** · midnight renewal keyed by local
date, history preserved **[db]** · per-device quota/limit/post-quota-action config via API+UI
**[code]** · honest "Applied vs Unavailable" gating on handle state **[code]** · fail-open close
**[code]** · bilingual single-file UI, 2 s polling, loopback-only server **[code]** ·
single-instance + UAC takeover machinery **[log]**.

### Broken / risky (fix first in Phase 1)
1. **Packet loop can die silently [code, `engine.py:403`]:** `_handle_packet()` runs *outside*
   the try block. Any exception (e.g. SQLite error in `upsert_device` for a packet-first IP)
   kills the thread while `driver_state` stays `"active"` — dashboard would lie, traffic flows
   unmonitored. Fix: per-packet try/except → reinject (fail-open), log, mark state on repeat failure.
2. **No hotspot re-detection [code]:** net/handle frozen at `start()`. Enabling the hotspot after
   launch (or an ICS subnet change) needs manual `/api/restart-engine`.
3. **Stale identity maps [code]:** `_ip_to_device`/`_mac_by_ip` only grow; never rebuilt in
   `refresh_rules()` → stale IP→device attribution possible after IP changes.
4. **Gateway phantom risk [code]:** packet path doesn't exclude gateway `.1` (discovery does);
   a packet to/from `.1` would create a gateway "device".
5. **Speed display is weak [real]:** one combined Kbps number from a 2 s sliding deque; observed
   spikes of 12.6 Mbps against ~1.7 Mbps 10 s averages. No up/down split, no peaks/averages persisted.

### Missing (to build, in the requested phase order)
Separate up/down real-time speeds · connection sessions & connect/disconnect/return events ·
60 s traffic samples (charts, peak/average speeds, peak hours) · device details view + new/unknown
flagging · monthly rollups (data exists in `usage` since 12-24; nothing aggregates it) ·
daily/monthly reports + CSV · structured, filterable history page · domain monitoring (none
exists; pydivert exposes ports/payload so DNS + TLS-SNI observation is technically feasible) ·
settings store (defaults are hardcoded in `config.py`) · any automated tests ·
hostname cache never refreshes; `vendor` column unused; manual reset zeroes today without archive
(event is logged); restart logs a per-device "Unlimited" event for every device (spam).

---

## 4. Proposed database changes (migration-safe, data-preserving)

Migrations via `PRAGMA user_version` steps in `Database.__init__`: guarded
`ALTER TABLE ADD COLUMN` (check `PRAGMA table_info`), `CREATE TABLE IF NOT EXISTS` for new
tables. **Existing tables/rows untouched except additive columns.** Ship with a backup copy
step before migrating the live DB.

| Change | Phase | Notes |
|---|---|---|
| `devices.is_known INTEGER DEFAULT 1` (backfill existing =1), `devices.randomized_mac INTEGER` (computed from locally-administered bit) | 1 | "New/unknown" highlight; existing user devices stay known |
| `devices.monthly_quota_bytes INTEGER DEFAULT 0` | 4 | 0 = none; only if user wants it |
| New `traffic_samples(id, device_id, bucket_ts, down_bytes, up_bytes)` + index `(device_id, bucket_ts)` | 1 | 60 s buckets fed by a *separate* accumulator in `_account()` (no double-count vs `usage`); drives charts/peaks/peak-hours |
| New `settings(key PK, value)` | 1 | default quota/limits/behaviour, retention, poll/sample intervals |
| `events.event_type TEXT` + `events.details TEXT` (JSON) + indexes `(device_id,ts)`, `(event_type,ts)` | 1–2 | Structured types: connected/disconnected/returned/discovered/quota_exceeded/limit_applied/blocked/renewed/...; legacy rows keep NULL |
| New `domain_observations(device_id, domain, category, confidence, first_seen, last_seen, queries)` UNIQUE(device, domain) | 3 | `confidence` = `confirmed` (DNS/SNI seen) vs `estimated` (IP-attributed) |
| New `domain_daily(date, device_id, domain, est_down, est_up, method)` | 3 | Hourly/daily estimated attribution, always labelled estimated; `'(unknown)'` bucket explicit |
| `usage` unchanged | — | Daily ledger already correct and tested by real data |

No per-packet storage anywhere. 60 s samples ≈ 1,440 rows/day/device worst case — retention
setting in Phase 2 if desired.

---

## 5. Proposed implementation plan

**Phase 1 — Reliable monitoring foundation (do first, verify, then proceed)**
1. Harden packet loop (item 1 above), rebuild IP/MAC maps per refresh, exclude gateway IP.
2. Hotspot re-detection loop: re-run detection when down; reopen handle on subnet/adapter change.
3. Split up/down speeds with fixed 5 s ring buckets per direction (labelled Kbps/Mbps, bytes vs bits never mixed).
4. Connection sessions: connected/returned/disconnected events (traffic inactivity >180 s + ARP disappearance), persisted `last_seen` already exists.
5. `traffic_samples` 60 s aggregation + `settings` table + `is_known`/`randomized_mac` flags; migration + backup.
6. **Real-device verification protocol** (needs user + phone): (a) transfer a known-size file
   down and up, compare deltas (expect ≈ payload + header overhead, *not* 2×); (b) set 64 Kbps on a
   test device during a download → observed ≤ ~64–80 Kbps and `packets_shaped>0`; (c) set block →
   phone loses internet and `packets_blocked>0`; (d) restart app mid-day → counters continue.
7. Tests from scratch: unit (token bucket, direction accounting with fake packets/divert, DB
   migration on a copy of the live schema, midnight/period logic), API tests with engine stubbed
   (no WinDivert/admin needed). Simulated results will be labelled as such, never as real-network proof.

**Phase 2 — History & reports:** daily/monthly endpoints from `usage`+`traffic_samples`
(rankings, most/least device, peak period, avg/peak speeds) · CSV export for reports & devices ·
device details view (history endpoint finally used) · filterable history page
(device/date/type) · hand-rolled canvas/SVG charts in the single `index.html` (no new deps) ·
tabbed sections (Dashboard/Devices/Traffic/Websites/Reports/History/Quota/Settings) reusing
the existing CSS/i18n (both locales).

**Phase 3 — Website monitoring (honest attribution):** parse DNS queries (UDP/53 payload) in the
packet path → clientIP+serverIP→domain cache (TTL ~5 min) persisted as observations; best-effort
TLS ClientHello SNI on TCP/443 first segments (no reassembly v1). Categorize by suffix map
(social/video/search/messaging/gaming/education/other). Attribute subsequent flow bytes by
(client, server-IP) match into `domain_daily` labelled **estimated**; unmatched = explicit
unknown bucket. Store domains only — no payloads, no content, no decryption. Expect partial
coverage: Private DNS/DoH, VPNs, shared CDN IPs will blind parts of this; UI must show confidence.

**Phase 4 — Network control verification:** repeat (6b/6c) as pass/fail gates; structured
enforcement events; optional monthly quota; settings UI wired to `settings` table.

**Phase 5 — Analytics:** projections from trailing averages (labelled estimates), peak-hour
detection from samples, anomaly heuristics (today vs trailing — never "malicious" claims).

Frontend stays one `index.html`; no framework, no Node, no new Python deps anticipated.

## 6. Risks & dependencies
- WinDivert needs admin + signed driver (existing UAC flow works) **[log]**; never use pydivert's
  timed/overlapped recv (crash history) — keep blocking recv + `WinDivertShutdown` wake-up.
- Python packet loop throughput ceiling under heavy multi-device load.
- MAC randomization caps identity quality regardless of code; encrypted DNS caps Phase 3 coverage.
- Live elevated server is currently running from the user's session; Phase 1 must be tested
  without disrupting it (separate port/DB copy for tests; no ICS/hotspot changes without approval).

## 7. Decisions needed from the user before Phase 1
1. Approve the Phase 1 scope above (foundation fixes + samples + split speeds + connection
   events + tests) before reports/websites work?
2. Real-device tests: during verification I will ask you to (a) download/upload a known-size
   file on a phone, and (b) approve temporarily limiting/blocking one test device — OK?
3. Unknown-device policy: highlight-only (new + randomized-MAC devices) — recommended — vs any
   automatic restriction for unknown devices?
4. Traffic-sample bucket: 60 s forever, or a retention limit (e.g. roll up >90 days to hourly)?

*End of Phase 0. No code was changed. Awaiting approval to proceed to Phase 1.*

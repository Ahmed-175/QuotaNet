# QuotaNet — Windows Mobile Hotspot per-device quota & speed control

Real traffic accounting and real per-device speed enforcement for devices connected to the Windows 11 Mobile Hotspot. Local-only FastAPI backend + SQLite + a single-file dashboard (`index.html`).

## Requirements & approval

* Windows 11 (64-bit), Mobile Hotspot enabled.
* Python 3.10+ (a ready `.venv` with `fastapi`, `uvicorn`, `pydivert` is included in this workspace).
* **Administrator privileges**: WinDivert loads its **signed** `WinDivert64.sys` driver (WFP/WDF, LGPL, bundled in the `pydivert` wheel) on demand via `WinDivertOpen()`. `start.bat` triggers a UAC prompt; nothing is installed silently.
* QuotaNet **never** enables/disables the hotspot, changes ICS/NAT settings, or modifies firewall rules. Closing the app closes the WinDivert handle, so Windows fails open immediately.

## Why WinDivert

Windows Mobile Hotspot runs on the `Microsoft Wi-Fi Direct Virtual Adapter` (`vwifimp.sys`) with ICS/NAT (`SharedAccess`, typically `192.168.137.1/24`). Windows exposes only aggregate interface counters; there is no built-in per-client traffic counter or bandwidth shaper for forwarded hotspot traffic. WFP kernel callout drivers would require writing/signing a driver, and Policy-based QoS does not reliably throttle forwarded NAT clients or their downloads.

WinDivert's `WINDIVERT_LAYER_NETWORK_FORWARD` sees **routed traffic passing through the host**. QuotaNet opens one blocking handle with a filter restricted strictly to the hotspot IPv4 subnet:

```
ip and ((ip.SrcAddr >= 192.168.137.1 and ip.SrcAddr <= 192.168.137.254)
     or (ip.DstAddr >= 192.168.137.1 and ip.DstAddr <= 192.168.137.254))
```

* **Accounting:** every client ↔ Internet IPv4 packet is counted in both directions; usage = Download + Upload. Hotspot statistics are never used.
* **Enforcement:** per-device token-bucket pacing (bounded delay + drop) for speed limits, or packet drop for post-quota blocking. The limit applies to combined download + upload traffic.
* **Isolation:** the laptop's own traffic and all other interfaces are never diverted, delayed, or dropped.
* **Confirmation:** the dashboard reports "Applied" only when the WinDivert forwarding handle is open and the rule is active in the worker. Otherwise it reports "Enforcement unavailable" with the exact reason.

## Run

```
start.bat
```
or from PowerShell:
```
cmd.exe /k start.bat
```
`start.bat` launches `app.launcher`, which logs lifecycle details to `logs/quotanet.log`, requests UAC elevation once when needed (preserving arguments and project directory), prevents duplicate instances, and keeps the console open on UAC cancellation or any startup/WinDivert error so full tracebacks remain visible. Open `http://127.0.0.1:8787`. The server binds to loopback only, so hotspot clients cannot reach the dashboard.

Use `start.bat --no-elevate` (or `.venv\Scripts\python.exe -m app.launcher --no-elevate`) to start without UAC (dashboard works, monitoring/enforcement reported unavailable).

## Features

* Device discovery via hotspot adapter ARP/neighbor table + passive DHCP hostname sniffing + reverse DNS; IP/MAC/display name; traffic-based online status.
* Stable identity by MAC (IP changes on the same MAC keep the same quota record). **MAC randomization limitation:** phones that present a random MAC per connection/network appear as new devices with fresh quotas; disable MAC randomization for the hotspot SSID or use a static DHCP reservation for stable identity. Phase 1 flags likely-randomized MACs and same-hostname duplicate identities (`randomized_mac`, `possible_duplicate`) as manual-review hints — devices are never auto-merged — and highlights newly discovered devices as unknown until named/marked known (highlight only, never auto-restricted).
* Per-device daily quota, optional normal speed limit, post-quota action (reduce speed or block), reduced speed, temporary pause, per-device enforcement toggle, manual usage reset.
* Automatic midnight reset using the local Windows timezone. Usage rows are keyed by local date in SQLite (`usage(device_id, period_date)`), historical days are preserved, and `meta.last_reset_date` makes resets idempotent across restarts.
* Phase 1 monitoring foundation: per-direction real-time speeds (5 s average, Kbps), connection sessions with structured events (`discovered/connected/returned/disconnected/quota_exceeded/limit_applied/blocked/quota_renewed/...`, filterable via `/api/events`), 60-second per-device traffic samples retained 90 days then rolled into hourly aggregates (daily usage is permanent), monthly totals, automatic hotspot re-detection/handle recovery, and a versioned additive DB migration with pre-migration backup. See `docs/PHASE1.md` for what is verified vs pending (known-size transfer accuracy and real-traffic enforcement tests are still pending; enforcement verification is Phase 4).
* Enforcement events, reset events, driver state, and config changes logged to SQLite and `logs/quotanet.log`.
* Bilingual dashboard (Arabic/English) with a header language toggle; strings live in `locales/ar.json` / `locales/en.json`, served at `/locales/{lang}.json`, and the choice persists in the browser.

## Tests

```
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Stdlib `unittest` only (no extra dependencies, no admin/WinDivert needed): simulated tests with fake packets and temporary databases covering migration, accounting direction, gateway exclusion, block/limit paths, split rates, samples/rollup, sessions, and API logic. Simulated results are not real-network verification — see `docs/PHASE0_AUDIT.md` and `docs/PHASE1.md`.

## Minimal end-to-end verification

```
.venv\Scripts\python.exe tools\e2e_probe.py --ip <phone-ip>
```
Requests elevation, opens a `NETWORK_FORWARD` handle, measures baseline traffic, applies a real 64 Kbps token-bucket limit for 5s, restores normal flow for 5s, writes `data/e2e_probe.json`, and closes the handle cleanly. Connect a phone to Mobile Hotspot before running for live verification.

## Known limitations

* IPv4 only (WinDivert filter and DHCP hostname parsing target IPv4; Windows Mobile Hotspot ICS assigns IPv4 leases).
* User-mode packet pacing adds some CPU overhead under heavy multi-device load; it is designed for typical hotspot device counts and post-quota throttling, not multi-gigabit routing.
* If a client uses MAC randomization, its identity cannot be correlated across MAC changes without cooperation from the client.

# HoneyShield VPN — Prompt 5 Performance, Optimization & Leak-Regression Report

**Test Date:** 2026-12-23 / 2026-12-24  
**Host Environment:** Windows 11 (`Microsoft Windows NT 10.0.26300.0`), 16 logical CPUs, `Realtek Gaming 2.5GbE Family Controller` (`100 Mbps` Ethernet link)  
**Engine & Tunnel Profile:** Route B (`wireguard.dll` WireGuardNT 0.10.1 kernel driver via `HoneyShieldService` LocalSystem), `HoneyShieldTest2-US-FREE-33` (US Free exit server, redacted `[redacted]:51820`), release binaries (`honeyshield-service.exe`, `honeyshield-ui.exe` with `--features custom-protocol`).

> Every figure in this document is directly measured on hardware during the elevated benchmark suite (`run-prompt5-benchmarks.ps1`) and runtime UI verification. No simulated values, fake server loads, or synthetic throughput numbers are used.

---

## 1. Optimization Summary (Hot Paths & Idle Power)

Between Prompt 4 (`bb6b792`) and Prompt 5, four hot-path and polling bottlenecks were removed:

1. **Zero-Wakeup Idle Service Supervisor (`crates/honeyshield-service/src/tunnel_supervisor.rs`)**
   - **Before (Prompt 4):** `supervisor_loop` polled `rx.recv_timeout(1s)` continuously even when `active.is_none()` (disconnected), causing unnecessary 1 Hz service wakeups and larger standby memory retention.
   - **After (Prompt 5):** When `active.is_none()`, `supervisor_loop` blocks purely event-driven on `rx.recv()` (**0 wakeups/sec** while idle/disconnected). `1s` polling runs only while a tunnel is active.
2. **Non-Blocking Offloaded ICMP Health Probes (`tunnel_supervisor.rs`)**
   - **Before:** Periodic 12-second `probe_icmp_host` (timeout up to 2s) ran inline inside the supervisor loop, delaying instant control/stat responses.
   - **After:** Periodic health probes run on an async worker thread guarded by `icmp_in_flight: Arc<AtomicBool>`, keeping control transitions (`Disconnect`, `EmergencyRestore`, `NetworkChanged`) sub-millisecond.
3. **Persistent Named Pipe Handle + Scoped IPC Payloads (`src-tauri/src/pipe_client.rs`, `src-tauri/src/main.rs`)**
   - **Before:** Every UI poll opened 3 separate Named Pipe connections (`GetStatus`, `Diagnostics`, `GetLogs`), triggering kernel BFE WFP filter enumeration (`inspect_wfp_state`) on every refresh.
   - **After:** Reuses a single mutex-cached `OwnedPipe` handle (auto-reconnecting once on broken pipe), gates `Diagnostics` to Diagnostics/Settings screens and `GetLogs` to Statistics/Diagnostics screens, runs all Tauri IPC/probe commands off the main thread (`async` + `spawn_blocking`), and pauses UI polling when the window is minimized/hidden and disconnected.
4. **Fast Interruptible Reconnect & Handshake Poll (`tunnel_supervisor.rs`)**
   - Handshake verification polls at `80ms` steps during the first `1.5s` (`180ms` thereafter), `Disconnect`/`Shutdown`/`EmergencyRestore` abort handshake wait and backoff sleeps immediately via `rx.recv_timeout`, and network-change rebind debounce dropped from `3s` to `800ms`.

---

## 2. Idle Service & UI Startup Measurements (BEFORE vs AFTER)

| Metric | Prompt 4 Service (Before) | Prompt 5 Service (After) | Change / Notes |
| --- | --- | --- | --- |
| **Idle CPU (10s window, Disconnected)** | `0.000%` sys / `0.000%` 1-core (`< 15.6 ms` quantum) | `0.000%` sys / `0.000%` 1-core (`0 wakeups/s`) | Sub-quantum both; Prompt 5 removes 1 Hz timer wakeups completely via `rx.recv()` |
| **Service Idle Working Set** | `7.00 MB` | `6.24 MB` | **-0.76 MB (-10.9%)** |
| **Service Private Bytes** | `1.28 MB` | `1.22 MB` | **-0.06 MB (-4.7%)** |
| **Connected Service Working Set (Protection OFF)** | — | `11.54 MB` (`0.000%` CPU over 5s) | Negligible connected runtime cost |
| **Connected Service Working Set (Protection ON)** | — | `11.85 MB` (`0.000%` CPU over 5s) | Only **+0.31 MB** for full WFP + DoH + IPv6 rules |

### Prompt 5 UI Process & Cold Startup (`honeyshield-ui.exe`)
- **Cold Launch to Window (`hwnd_ready_ms`):** **`232.4 ms`**
- **UI Ready (`mark_ui_ready`, React mount complete):** **`344 ms`** (displayed live in `Settings -> Measured Runtime Footprint` alongside `31.2 MiB` UI working set and `12.2 MiB` `HoneyShieldService` working set via unprivileged `NtQuerySystemInformation`).
- **UI Rust Host Working Set (`honeyshield-ui.exe`):** **`31.13 MB`** (`6.03 MB` private bytes)
- **WebView2 Renderer Child (`msedgewebview2.exe`, 1 child):** **`127.19 MB`** working set
- **Active Idle CPU (8.01s window with foreground polling):** `0.2969 s` delta CPU = **`0.232%` system CPU** (`3.707%` single logical core across 16 CPUs) while foreground React polling is running; pauses polling when hidden to tray while disconnected.
- **Minimize-to-Tray on Window Close:** Verified cleanly on release UI (`hid_to_tray_on_close=True`, `has_exited=False`).

---

## 3. Tunnel Speed & Latency: Kill Switch & Leak Protection `OFF` vs `ON`

Measured back-to-back over 3x `5 MB` HTTP/HTTPS downloads (`https://speed.cloudflare.com/__down?bytes=5000000`) plus 8-packet native ICMP probes (`1.1.1.1`):

| Mode | Median Throughput | Mean Throughput | Run Samples (Mbps) | ICMP Latency / Jitter (`1.1.1.1`) | TCP Connect / TTFB | Connect / Disconnect Time |
| --- | --- | --- | --- | --- | --- | --- |
| **Direct Internet (No VPN baseline)** | **`81.11 Mbps`** | `81.10 Mbps` | `79.55, 82.65, 81.11` | `2.3 ms` / `0.3 ms` (`0%` loss) | `26.8 ms` / `66.4 ms` | — |
| **WireGuardNT Tunnel — Protection OFF** (`Off`, `FromConfig` DNS, `TunnelOrBlock`) | **`10.23 Mbps`** | `10.34 Mbps` | `10.03, 10.23, 10.76` | `255.6 ms` / `0.3 ms` (`0%` loss) | `369.3 ms` / `1196.6 ms` | `613 ms` / `301 ms` |
| **WireGuardNT Tunnel — Protection ON** (`Dynamic` Kill Switch, `LAN=false`, `DoH 9.9.9.9`, `IPv6 BlockAll`) | **`10.50 Mbps`** | `10.36 Mbps` | `9.03, 11.54, 10.50` | `255.5 ms` / `0.7 ms` (`0%` loss) | `369.4 ms` / `1081.8 ms` | `613 ms` / `301 ms` |

### Honest Security-First Analysis
1. **Why is VPN throughput ~10.3 Mbps vs 81.1 Mbps direct?**  
   `HoneyShieldTest2-US-FREE-33` is a free-tier transoceanic server (`255.5 ms` RTT vs `2.3 ms` local ISP RTT). Free shared exit capacity and TCP congestion control over 255 ms RTT cap the transfer rate around ~10–11 Mbps regardless of local firewall settings.
2. **Does HoneyShield's WFP Kill Switch / Leak Protection slow traffic down?**  
   **No measurable degradation.** Comparing `Protection OFF` vs `Protection ON`:
   - Connect-to-handshake latency: identical at **`613 ms`** (`0 ms` difference).
   - Disconnect latency: identical at **`301 ms`**.
   - ICMP latency: `255.6 ms` (`OFF`) vs `255.5 ms` (`ON`).
   - TCP connect latency: `369.3 ms` (`OFF`) vs `369.4 ms` (`ON`).
   - Throughput: `10.23 Mbps` median (`OFF`) vs `10.50 Mbps` median (`ON`) — within normal server variance. Because Windows Filtering Platform (WFP) evaluates ALE connect filters at flow establishment rather than inspecting decrypted payload bytes in userspace, full fail-closed protection costs essentially zero throughput.
3. **Security-first tradeoff policy:** Whenever any check faces a security vs speed choice (e.g., blocking non-tunnel DNS port 53, dropping all non-tunnel IPv6 if config lacks IPv6, holding WFP fail-closed blocks during physical NIC outages/reboots), HoneyShield **always fails closed first**, relying on kernel WFP filters and async worker threads to avoid adding userspace packet-path overhead.

---

## 4. Fail-Closed Security & Leak Regression Verification

Re-verified on the optimized Prompt 5 `HoneyShieldService` binary (`run-prompt5-benchmarks.ps1`):

| Verification Gate | Result | Measured Evidence |
| --- | --- | --- |
| **Tunnel Exit IP + DNS + IPv6 Isolation (`ON`)** | **PASS** | `ipv4_changed=True`, `ipv6_blocked=True`, physical port-53 UDP `BLOCKED (10060)`, tunnel DNS `9.9.9.9` `REPLIED (count=2)`, Windows 11 DoH applied on tunnel interface |
| **Path MTU Auto-Probe (DF flag)** | **PASS** | `path_mtu=1420`, `max_payload_bytes=1392`, `wireguard_1420_ok=true` |
| **Physical NIC Outage (3s Disable + Re-enable)** | **PASS** | Outage traffic blocked (`outage_blocked=True`), background continuous IPv4 leak poller recorded **`baseline_leak_count=0`**, tunnel auto-reconnected in **`8963 ms`** |
| **Disconnect With `Dynamic` Kill Switch Armed** | **PASS** | Disconnected in `301 ms`; post-disconnect IPv4 (`True`), IPv6 (`True`), and physical router DNS (`BLOCKED`) stayed fail-closed |
| **`StrictBoot` (`AUTO_START`) Across Service Stop** | **PASS** | Stopping `HoneyShieldService` kept WFP BFE persistent block active (`ipv4_blocked=True`, `curl=6`) |
| **Offline `Emergency Restore`** | **PASS** | Removed `21` WFP filters, sublayer & provider, reverted `DEMAND_START`, flushed DNS cache, removed `HoneyShield` adapter (`tun_present=False`), restored direct Ethernet route & HTTP `200` |

> **Honest field note from final restore check:** During `RESTORED_STATE` immediately after Emergency Restore following NIC toggle + StrictBoot stop, `api.ipify.org` returned `ipv4_ok=True` with `tun_adapters=0` and default route back on `Ethernet`, but the ISP assigned a rotated dynamic exit IP (`matches_baseline=False` relative to the initial pre-test PPPoE/CGNAT session). Direct un-tunneled internet restoration (`tun_present=False`, `default_if=Ethernet`, `curl_status=200`, `START_TYPE=3 DEMAND_START`) was confirmed immediately afterward.

---

## 5. Architecture Additions Verified in Prompt 5
- **Servers / Configs:** Explicit `# Country:` / `# City:` config metadata parser + manual metadata/MTU/Keepalive editor (`ProfileMetadataPatch`), API-only `loadPct` (strictly omitted when null — zero fabricated server loads), 5 filters (`All`, `Favorites`, `Recent`, `Lowest Ping`, `WireGuardNT`), NAT PersistentKeepalive guidance (`15s`/`25s`).
- **Statistics:** `UsageStatsStore` (`%LOCALAPPDATA%\HoneyShield\stats.json`) tracking `Active Session`, `Today` (local date rollover), `All-Time Total`, latency/jitter/packet-loss history charts, redacted stability event log, and confirmed CSV export.
- **Security Presets & Wi-Fi Guard:** `Everyday`, `Travel / Public Wi-Fi` (`Dynamic` + LAN isolated + `DoH 9.9.9.9` + `IPv6 BlockAll` + auto-connect untrusted Wi-Fi), and `Emergency Lockdown` (`StrictBoot` + `AUTO_START` + `IPv6 BlockAll`), backed by native Win32 `wlanapi.dll` SSID/cipher inspection. Desktop workstation without WLAN hardware reports `NoWifiAdapter` cleanly without crashing.
- **Tray & Windows Integration:** Tauri 2 system tray shield icon (`idle`/`protected`/`busy`/`connected`/`error`), live speed/profile tooltip, tray actions, opt-in HKCU `Run` `--minimized` startup toggle, minimize-to-tray on window close, and `Ctrl+1..7`, `Ctrl+Q`, `Ctrl+K`, `Ctrl+R`, `Ctrl+Shift+E` shortcuts.

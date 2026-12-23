# HoneyShield VPN — Prompt 6 Split Tunneling & DNS Filtering Verification Report

**Date (UTC):** 2026-12-23 (`2026-12-23T22:12:18Z` live elevated run)  
**Target OS:** Windows 11 (`HoneyShieldService` running as `LocalSystem`, IPC Protocol v4)  
**Privacy:** All public IPv4 addresses, VPN server endpoints, and WireGuard keys are redacted.

---

## 1. Honest Windows v1 Split-Tunneling Scope & SPIKE-REPORT Alignment

Consistent with `docs/SPIKE-REPORT.md` (Prompt 1), Windows provides no user-mode socket/routing primitive to transparently redirect arbitrary non-proxy `.exe` sockets between physical NICs and a virtual adapter without an HLK-signed WDK kernel callout driver (deferred in v1). Rather than shipping brittle DLL injection or misleading app toggles, HoneyShield v1 implements and clearly labels three reliable mechanisms:

1. **Custom Domain & IP/CIDR Kernel Routing Rules (`crates/honeyshield-service/src/netconfig.rs`, `tunnel_supervisor.rs`):**
   - Resolves target domains/CIDRs into host or prefix routes using `CreateIpForwardEntry2` (Direct -> physical uplink LUID + gateway; Tunnel -> HoneyShield adapter LUID).
   - Validates inputs (`classify_route_target`) and surfaces peer-endpoint/domain conflicts (`detect_split_conflicts`) before applying rules.
   - Respects Kill Switch precedence: `StrictBoot` always blocks Direct bypasses; `Dynamic` blocks bypasses unless explicitly allowed by the user (`allow_bypass_under_kill_switch`).
2. **Per-App WFP VPN-Only Lock (`IncludeApps` mode via `ALE_APP_ID`):**
   - Uses `FwpmGetAppIdFromFileName0` + `FWPM_CONDITION_ALE_APP_ID` filters at **WFP Weight 13** on `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` and `RECV_ACCEPT_V4/V6` to block off-tunnel physical NIC traffic for selected apps, while **Weight 14 (`Permit TUN`)** and **Weight 15 (`Permit Loopback`)** allow those apps through the HoneyShield adapter cleanly.
   - During live verification, Weight 13 was proved to beat Weight 12 (`Permit split direct v4`), so a VPN-locked app cannot leak off-tunnel even when a matching Direct domain route exists.
3. **Local Loopback SOCKS5 & HTTP CONNECT Split Proxies (`crates/honeyshield-service/src/split_proxy.rs`):**
   - **Direct Bypass Proxy:** `127.0.0.1:10808` — binds sockets directly to the physical uplink IPv4 (`phys_v4`) and sets `IP_UNICAST_IF` (`phys_if_index`), resolving DNS via physical DNS when Direct bypass is permitted.
   - **VPN Tunnel Proxy:** `127.0.0.1:10809` — binds sockets strictly to the WireGuard tunnel IPv4 (`tunnel_v4`) and sets `IP_UNICAST_IF` (`tunnel_if_index`), resolving DNS exclusively through active tunnel resolvers.
   - Clean alternative to a custom kernel callout driver in v1 for browsers, CLI tools (`curl`), launchers, and proxy-capable apps.

---

## 2. Local DNS Filtering Architecture & Open Blocklist Attributions

- **Optional & Off by Default:** Enabled explicitly on Protection (`DnsFilterPolicy.enabled = false` initially).
- **Local Sinkhole (`127.0.0.53:53` UDP + TCP):** When enabled alongside an active tunnel, `HoneyShieldService` points the HoneyShield interface DNS to `127.0.0.53`, evaluates queries in memory via `DnsFilterMatcher`, returns RFC `NXDOMAIN` (`RCODE 3`) for blocked domains, and forwards allowed queries strictly through `tunnel_v4` (`IP_UNICAST_IF`/bind) to the configured upstream resolver.
- **Categories & Open Sources (`THIRD_PARTY_NOTICES.md`):**
  - Ads / Adult / Social: StevenBlack Hosts (`MIT`)
  - Trackers & Botnet/Ransomware: BlocklistProject (`Unlicense / MIT`)
  - Phishing: Phishing.Database (`MIT`)
  - Malware: URLHaus / abuse.ch (`CC0-1.0`)
  - Bundled starter sets work offline out of the box (`42` built-in rules when core categories are enabled), and users can import custom hosts/AdGuard/plain-domain lists via URL or local file (`UploadDnsBlocklistChunk`).
- **Safety & Privacy Guarantees:**
  - **Allowlist Always Wins:** Checked across exact domain and every parent suffix before any blocklist or custom block domain.
  - **One-Tap Pause:** Passes queries straight upstream without unloading rules or losing allowlist/custom settings.
  - **Fail-Open Circuit Breaker:** 3 consecutive upstream DNS failures trip `fail_open_active`, shut down `127.0.0.53:53`, and automatically revert the tunnel adapter DNS to the configured upstream resolver so browsing is never silently broken.
  - **Local-Only Ring Log:** Blocked-domain log stays strictly in memory on the device (max 100 entries), can be disabled (`logBlockedDomains: false`), or cleared (`ClearDnsFilterLog`). No browsing history is stored for allowed queries.
  - **Help Guidance:** Dedicated Banking, Work SSO & DNS Filter Breakage section explains when to add Direct split rules vs Allowlist exceptions.

---

## 3. Live Windows Elevation Verification Evidence

Executed via Administrator script `run-prompt6-tests.ps1` against the release `HoneyShieldService` (IPC v4, `protocol_version: 4`, `running_as_system: true`) and a live WireGuardNT tunnel (`HoneyShieldTest2-US-FREE-33`):

| Test Scenario | Observed Result | Proof Details |
| :--- | :--- | :--- |
| **Simultaneous App Split (SOCKS5 + HTTP CONNECT)** | **PASS** | Concurrent `curl.exe --socks5-hostname 127.0.0.1:10808` (`socks5_direct_matches_isp=True`) and `--socks5-hostname 127.0.0.1:10809` (`socks5_vpn_matches_vpn=True`), plus `--proxy http://127.0.0.1:10808` (`http_connect_direct_matches_isp=True`), simultaneously exited via ISP and VPN against `https://api.ipify.org`. |
| **Unproxied Kernel Domain Route Split** | **PASS** | With `ifconfig.me -> Direct` active (`SplitTunnelPolicy`), plain unproxied `curl.exe https://ifconfig.me` exited via ISP (`direct_route_ifconfig_matches_isp=True`) while plain `curl.exe https://api.ipify.org` exited via VPN (`default_api_ipify_matches_vpn=True`). |
| **Per-App WFP `IncludeApps` Lock** | **PASS** | `hs_locked_curl.exe` succeeded through the HoneyShield tunnel (`via_tunnel_ok=True`), and when a Direct kernel route tried forcing `api.ipify.org` off-tunnel, WFP Weight 13 `ALE_APP_ID` blocked it (`off_tunnel_blocked=True (exit=7)`). |
| **Local DNS Sinkhole & Category Stats** | **PASS** | Adapter `HoneyShield` switched cleanly to `dns=[127.0.0.53]`. Live UDP queries returned `RCODE 3` (`NXDOMAIN`) for `google-analytics.com` (Tracker), `doubleclick.net` (Ad), `malware.wicar.org` (Malware), and `custom-tracker.example.org` (Custom), while resolving `example.com` (`REPLIED count=2`). Live snapshot reported `ads: 1, trackers: 1, malware: 1, custom: 1, total_blocked: 4, total_queries: 8`. |
| **Allowlist Always Wins** | **PASS** | Adding `google-analytics.com` to Allowlist resolved subdomain `ssl.google-analytics.com` (`decision: "allowed_allowlist"`, `matched_rule: Some("google-analytics.com")`, `UDP_DNS_RESULT: REPLIED count=1`). |
| **One-Tap Pause & Clear Log** | **PASS** | With `paused: true` (against unfiltered upstream `1.1.1.1`), `doubleclick.net` reported `decision: "paused"` and resolved (`REPLIED count=1`). `ClearDnsFilterLog` emptied `recent_blocked: []`. |
| **Automatic Fail-Open Safety** | **PASS** | Injecting unreachable TEST-NET-2 upstream (`198.51.100.250`) and issuing 3 queries tripped `fail_open_active: true`, closed `127.0.0.53:53` (`listener_addr: None`), and reverted adapter `HoneyShield` back to `dns=[198.51.100.250]`. |
| **Clean Cleanup & Internet Recovery** | **PASS** | `FINALLY_RECOVERY: internet_ok=True service_status=Running` with all temporary routes/policies cleared. |

---

## 4. Bugs Caught & Fixed During Live Testing

1. **WFP Weight Ordering (`crates/honeyshield-service/src/wfp_firewall.rs`):** Initial run allowed `hs_locked_curl.exe` off-tunnel because `Permit split direct v4` used Weight 12 while `Block VPN-only app off-tunnel` used Weight 11. Raising the app-lock block weight to **13** guarantees `Permit TUN` (14) permits in-tunnel traffic while `ALE_APP_ID` blocks off-tunnel egress above both `Permit split direct` and `Permit LAN` (12).
2. **IPv4 Byte Order in `list_active_adapter_dns` (`crates/honeyshield-core/src/dns_probe.rs`):** Removed an extra `u32::from_ne_bytes(...)` wrapper around `v4.sin_addr.S_un.S_addr.to_ne_bytes()`, which had reversed little-endian octets (e.g., `127.0.0.53` decoded as `53.0.0.127`, and `192.168.0.1` as `1.0.168.192`).
3. **Synchronous DNS State Reads (`crates/honeyshield-service/src/tunnel_supervisor.rs`):** Added `SupervisorCmd::GetDnsFilterState` so `current_dns_filter_state()` returns live `DnsFilterServer` counters and logs immediately instead of waiting for the 1-second background telemetry sync.

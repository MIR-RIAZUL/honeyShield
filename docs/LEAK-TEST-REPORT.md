# HoneyShield VPN — Prompt 4 Leak Protection & Failure-Injection Report

**Gate:** Prompt 4 — Kill Switch, DNS/IPv6 Leak Protection, WebRTC Honest Scope, Emergency Restore & Diagnostics  
**Test Environment:** Windows 11 (`x86_64`), Realtek Gaming 2.5GbE (`Ethernet`), WireGuardNT `1.1`, `HoneyShieldService` running as `LocalSystem` (IPC protocol v3), real WireGuard test profile `[redacted-test-profile]`.  
**Security Redaction:** All private keys, raw configuration contents, WireGuard endpoint IPs, and baseline/exit public IPv4 addresses are redacted in logs, UI exports, and screenshots.

---

## 1. Kill Switch & WFP Architecture Summary

HoneyShield enforces leak protection in the Windows Base Filtering Engine (BFE) under one unified provider (`HONEYSHIELD_WFP_PROVIDER_GUID`: `{8e2a9b10-4d37-4f2c-9a88-10d4f2e3c901}`) and single highest-priority sublayer (`HONEYSHIELD_WFP_SUBLAYER_GUID`: `{8e2a9b10-4d37-4f2c-9a88-10d4f2e3c902}`, weight `u16::MAX`). Using one sublayer prevents cross-sublayer `BLOCK` vetoes while separating dynamic tunnel lifetime from standby rules:

| Weight | Direction / Scope | Action | Conditions / Purpose |
| :--- | :--- | :--- | :--- |
| **15** | Loopback & Service Process | `PERMIT` | `127.0.0.0/8`, `::1/128`, and `honeyshield-service.exe` (`ALE_APP_ID`, allows endpoint hostname resolution & IPC/keepalive). |
| **14** | DHCP / NDP / Peer UDP / Tunnel LUID | `PERMIT` | DHCPv4 (`68->67`), DHCPv6 (`546->547`), link-local NDP (`fe80::/10` ICMPv6), WireGuard peer UDP endpoint, and `FWPM_CONDITION_IP_LOCAL_INTERFACE == tunnel_luid`. |
| **13** | Port `53` & Port `853` (Non-Tunnel) | `BLOCK` | Blocks non-tunnel DNS (`53`) and DoT (`853`) on both IPv4 & IPv6 — strictly overrides LAN permit (`weight 12`) so router/ISP DNS cannot leak when `Allow LAN` is enabled. |
| **12** | Optional LAN Bypass (`allow_lan=true`) | `PERMIT` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, plus ULA/link-local v6 if not `BlockAll`. |
| **0** | Default Catch-All (`V4` & `V6`) | `BLOCK` | Fails closed on `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6` outside the tunnel. |

- **Dynamic Mode (`KillSwitchMode::Dynamic`)**: Uses a `FWPM_SESSION_FLAG_DYNAMIC` BFE session so rules stay armed across UI crash, connect, reconnect, and external tunnel drop, while automatically clearing on service shutdown/reboot.
- **Strict Boot Mode (`KillSwitchMode::StrictBoot`)**: Commits `FWPM_FILTER_FLAG_PERSISTENT` rules directly to BFE and switches `HoneyShieldService` to `SERVICE_AUTO_START` (with SCM dependencies `Nsi`, `TcpIp`, `BFE`) so blocking begins before login or UI launch; tunnel permits remain dynamic (`FWPM_SESSION_FLAG_DYNAMIC`) and auto-vanish on crash while leaving the persistent lock armed.

---

## 2. Live Test & Failure-Injection Evidence

Executed elevated via `run-prompt4-tests.ps1` (Administrator PowerShell, real NIC + real WireGuard server) plus live in-app Diagnostics UI verification:

| Scenario | How Tested (Live) | Observed Evidence (Redacted) | Verdict |
| :--- | :--- | :--- | :--- |
| **Pre-flight Baseline & Service Integrity** | Upgraded `HoneyShieldService` to release IPCv3 binary; verified token ACL & DPAPI store | `running_as_system: true`, `pipe_acl_enforced: true`, `wfp_reachable: true`, `wireguard_dll_present: true`, `active_honeyshield_filters: 0` | **PASS** |
| **Dynamic Kill Switch (`allow_lan=false`)** | Armed `Dynamic` without tunnel; tested `curl -4`, `curl -6`, gateway ping, and router port-53 UDP | `active_honeyshield_filters: 21`, `ipv4_blocked=True (curl=7)`, `ipv6_blocked=True (curl=6)`, `gw_lan_blocked=True`, `UDP_DNS_RESULT: BLOCKED (os error 10060)` | **PASS** |
| **LAN Bypass Separation (`allow_lan=true`)** | Switched live to `Dynamic + allow_lan=true` without tunnel | `gw_lan_reachable=True`, `ipv4_blocked=True (curl=7)`, `ipv6_blocked=True`, **`UDP_DNS_RESULT: BLOCKED (os error 10060)`** (router DNS stayed blocked) | **PASS** |
| **Connect Under Armed Kill Switch + Custom DNS (`9.9.9.9`)** | Connected while `Dynamic` + `CustomPlain (9.9.9.9)` + `Ipv6Mode::BlockAll` were armed | `state=Connected`, `tx=900 rx=92`, `ConnectedIPv4: reachable=True changed_from_baseline=True`, `tun_dns_cfg='9.9.9.9'`, `win_dns_ok=True`, `phys_dns=BLOCKED`, `tunnel_udp_9999=REPLIED count=2`, `ipv6_blocked=True` | **PASS** |
| **Live DoH & DoT Switching** | Switched live connected tunnel to `DoH` (`https://dns.quad9.net/dns-query`) and `DoT` (`dns.quad9.net`) | `DoH`: `Windows 11 per-interface DoH configured on tunnel resolver.`, `doh_curl_ok=True`, `doh_changed=True`, `win_dns_doh_ok=True`. `DoT`: `Windows DoT flag applied on tunnel resolver.` | **PASS** |
| **UI Process Force-Kill Mid-Connection** | Launched release `honeyshield-ui.exe`, force-killed with `Stop-Process -Force` | `ui_started=True`, `vpn_still_up=True`, `still_vpn_ip=True`, `state=Connected`, `fw=true` | **PASS** |
| **Kill/Disable Tunnel Adapter Mid-Download** | Started 25 MB HTTPS `curl` download job; ran `Disable-NetAdapter -Name 'HoneyShield'`; probed `curl -4` 5x | `leak_count=0`, `download_curl_exit=35`, service detected outage -> `state=Error error=AdapterCreateFailed fw=true note=Tunnel adapter dropped/disabled externally; Kill Switch kept traffic blocked.` | **PASS** |
| **Physical NIC Switch / Outage While Connected** | Disabled physical adapter `'Ethernet'` for 3s, re-enabled, and probed baseline leaks for 18s | `DuringPhysicalNicOutage: blocked=True`, `state=Reconnecting`, `PostNicRecovery: baseline_leak_count=0`, auto-reconnected `state=Connected (tx=387376 rx=614828)` | **PASS** |
| **`StrictBoot` Persistence Across `Stop-Service` + Startup Reconcile** | Armed `StrictBoot`, verified `START_TYPE : 2 AUTO_START`, connected/disconnected, ran `Stop-Service`, inspected BFE dump, restarted service without UI | While stopped: `ipv4_blocked=True (curl=28)`, `ipv6_blocked=True`, `wfp_dump_honeyshield_hits=29`. After `Start-Service` (no UI): `active_honeyshield_filters: 21`, `ipv4_blocked=True`, `ks=StrictBoot`, `fw=true` | **PASS** |
| **Emergency Restore (IPC + Offline CLI)** | Tested IPC `EmergencyRestore` while running under `StrictBoot`, and CLI `honeyshield-service.exe emergency-restore` while service was stopped under `StrictBoot` lock | Both returned `filtersRemoved: 21`, `sublayerRemoved: true`, `providerRemoved: true`, `bootStartReverted: true`, `dnsFlushed: true`; `START_TYPE : 3 DEMAND_START`, `active_honeyshield_filters: 0`, `tun_adapters=0`, `def_if='Ethernet'`, `ipv4_ok=True`, `dns_ok=True` | **PASS** |
| **Clean Uninstall Recovery** | Ran `honeyshield-service.exe uninstall` from stopped service | `service_removed=True`, `internet_ok=True`, `direct_not_vpn=True`, `tun_adapters=0` | **PASS** |

---

## 3. Real Bugs Caught & Fixed During Live Testing

1. **WFP Session Ownership (`0x8032000C` / `FWP_E_WRONG_SESSION`):** Initially, `standby_dynamic_engine` created a non-persistent provider/sublayer inside its own `FWPM_SESSION_FLAG_DYNAMIC` handle, causing `activate_tunnel()` (which opens its own dynamic handle) to fail with `0x8032000C`. Fixed in `crates/honeyshield-service/src/wfp_firewall.rs` by registering the structural provider & sublayer containers via a short non-dynamic transaction (still removed completely on `Off`, `EmergencyRestore`, and `uninstall`), while keeping all `Dynamic` and tunnel filters session-dynamic so BFE still cleans them automatically on crash.
2. **BFE Filter Count Template (`active_honeyshield_filters == 0`):** Zeroing `FWPM_FILTER_ENUM_TEMPLATE0` left `actionMask = 0`, matching zero filters in `FwpmFilterEnum0`. Fixed in `crates/honeyshield-service/src/wfp_cleanup.rs` by passing `NULL` template and filtering by `HONEYSHIELD_WFP_PROVIDER_GUID` in memory (`active_honeyshield_filters: 21` standby / `25` connected).
3. **`DNS_SETTING_DISABLE_UNCONSTRAINED_QUERIES` (`0x0400`) on Tunnel Interface:** Setting `DisableUnconstrainedQueries = 1` on `HoneyShield` itself caused Windows `Dnscache` to reject normal hostnames (`7s` timeouts) even while direct UDP port-53 succeeded. Fixed in `crates/honeyshield-service/src/netconfig.rs` (`VERSION1` for plain DNS, `VERSION3` with `disable_unconstrained_queries = 0` + `DoH`/`DoT` properties, letting `Metric 0` + WFP weight-13 port-53/853 blocks prevent physical DNS leaks).
4. **Accurate `EmergencyRestoreReport` Counts:** Merging counts from `wfp_ctrl.disarm_all()` into `SupervisorCmd::EmergencyRestore` ensures the UI and CLI accurately report removed filters (`21`) instead of `0`.

---

## 4. Honest Protocol & OS Caveats (DNS encrypted modes, WebRTC, Reboot & Sleep)

- **DNS-over-HTTPS / DNS-over-TLS on Windows:** Every DNS query already travels inside the WireGuard-encrypted tunnel to the VPN server. When the user chooses `DoH` or `DoT`, HoneyShield sets `DNS_SETTING_DOH` (`0x1000`) / `DNS_SETTING_DOT` (`0x10000`) via `SetInterfaceDnsSettings` (`DNS_INTERFACE_SETTINGS_VERSION3`) so Windows 11 builds add encrypted transport between the OS stub and the chosen resolver (`Windows 11 per-interface DoH configured on tunnel resolver.`). On Windows versions or policies that reject `VERSION3`, HoneyShield falls back cleanly to `VERSION1` and reports the exact status string without silently leaking outside the tunnel.
- **Browser WebRTC Exposure:** System VPN + WFP blocks external UDP/STUN traffic outside the tunnel while connected, **but the VPN client alone cannot stop JavaScript `RTCPeerConnection` from probing local LAN interfaces or `.local` mDNS candidates inside browsers.** HoneyShield documents this honestly on the Protection screen and runs a real `RTCPeerConnection` check on the Diagnostics screen (observed live in WebView2: `Local LAN IPs masked behind mDNS (.local) (1 candidate)`).
- **Diagnostics In-App UI Run (Redacted Screenshots):** Verified live connected Diagnostics suite inside `honeyshield-ui.exe`: Public IPv4 `[redacted]` (`PASS`), DNS Resolver & Port-53 Block (`9.9.9.9`, `PASS`), IPv6 Isolation (`PASS`), Handshake Age (`12s ago`, `PASS`), Kill Switch (`Dynamic (25 WFP filters)`, `PASS`), Path MTU DF probe (`1400 bytes`, `WARN` — observed at `1372` byte payload on that tunnel session vs `1420` baseline in earlier probe), and WebRTC (`PASS`).
- **Reboot & Sleep/Wake Status (Honest Scope):**
  - *Verified in code & SCM/BFE:* `StrictBoot` persists rules in kernel BFE with `FWPM_FILTER_FLAG_PERSISTENT` and survived `Stop-Service` (`wfp_dump_honeyshield_hits=29`, `curl` blocked, `Start-Service` reconciled `21` filters with no UI); SCM service registers `SERVICE_ACCEPT_POWEREVENT` (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`) to trigger immediate handshake recovery on resume.
  - *Not executed in this non-rebooting agent session:* Full Windows cold reboot and physical S3/Modern Standby sleep cycle.
  - **Quick Manual Reboot Check (if Riazul/Anu wish to run on reboot):**
    1. Arm **Strict Boot-Time** in the UI Protection screen -> reboot Windows -> verify at sign-in / before opening HoneyShield UI that `curl https://api.ipify.org` fails while `HoneyShieldService` is running as `LocalSystem`.
    2. Open HoneyShield -> click **Emergency Restore Internet Now** -> confirm internet returns immediately.

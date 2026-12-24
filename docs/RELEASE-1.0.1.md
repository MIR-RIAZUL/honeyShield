# HoneyShield VPN v1.0.1 — Maintenance & Security Fix Release Notes

**Release version:** `1.0.1`  
**Base release:** `1.0.0` (personal-use offline x64 Windows installer, no Microsoft Store submission)

---

## Fixes Included in v1.0.1 (External Code Review Audit)

1. **Per-Command IPC Authorization (`crates/honeyshield-service/src/ipc_server.rs`):**
   - Added client token privilege + SID extraction (`CheckTokenMembership(WinBuiltinAdministratorsSid)` + `TOKEN_USER` SID) alongside `session_id` during pipe client verification.
   - Added `authorize_request()` + `AuthorizationContext::live()` (`WTSGetActiveConsoleSessionId` + `WTSQueryUserToken`): read-only commands (`Ping`, `GetStatus`, `Diagnostics`, `GetProtectionPolicy`, `GetLogs`, `GetSplitTunnelPolicy`, `GetDnsFilterState`, `TestDnsFilter`) remain accessible to authenticated local users, while state-changing commands (`Connect`, `Disconnect`, `SetKillSwitch`, `SetProtectionPolicy`, `EmergencyRestore`, `ClearLogs`, `SetSplitTunnelPolicy`, `SetDnsFilterPolicy`, `UploadDnsBlocklistChunk`, `ClearDnsFilterLog`, `ResetDnsFilterStats`, `ResetDnsFailOpen`) now require either Administrator membership or the actual user owning the active Windows console session (`IpcErrorCode::UnauthorizedClient` otherwise).
   - Standard-user desktop UI in the active console session continues to operate with zero UAC prompts.

2. **Split-Proxy Zero System DNS Fallback (`crates/honeyshield-service/src/split_proxy.rs`):**
   - Removed `(host, port).to_socket_addrs()` fallback from `resolve_target_v4`. `TunnelBound` resolves strictly through `tunnel_dns` and `DirectBypass` resolves strictly through `phys_dns`, failing closed if the role resolver fails (while IPv4 literals pass straight through).

3. **DNS Filter Thread Synchronization & Explicit Bind Failure State (`crates/honeyshield-service/src/dns_filter_server.rs`, `tunnel_supervisor.rs`, `ProtectionScreen.tsx`):**
   - `DnsFilterServer` now retains UDP/TCP listener `JoinHandle`s, wakes blocked sockets immediately on stop, and joins both threads in `stop_listener()` before returning — eliminating the 500 ms `WSAEADDRINUSE` race across rapid disable -> enable toggles.
   - Added explicit `bindError` (`DnsFilterSnapshot.bind_error`) surfaced in service status, logs, and a dedicated red UI alert banner + **Bind Failed (Unfiltered — Port 53 Busy)** pill + **Retry Bind & Filter** button rather than failing open silently.

4. **HTTP `CONNECT` Pipelined Bytes Forwarding (`crates/honeyshield-service/src/split_proxy.rs`):**
   - Forwarded any trailing bytes in `buf[header_end..]` to upstream immediately after `HTTP/1.1 200 Connection Established\r\n\r\n` instead of dropping pipelined payload bytes.

5. **Plain HTTP Header Deduplication (`crates/honeyshield-service/src/split_proxy.rs`):**
   - Stripped incoming `Connection:` headers (alongside `Proxy-Connection:`) before appending a single `Connection: close\r\n\r\n`.

6. **Deterministic Split-Preset Test (`crates/honeyshield-core/src/split_tunnel.rs`):**
   - Refactored preset application into `apply_game_split_preset_with_apps(&mut policy, &installed)` so production callers inject `discover_installed_apps()` and unit tests pass deterministic mock/empty app lists with zero dependence on host installed apps or `curl.exe`.

7. **Cross-Platform Compile Cleanliness, `npm audit`, & Bundle Code-Splitting:**
   - Gated Windows-only `std::net` imports in `crates/honeyshield-core/src/icmp.rs` with `#[cfg(windows)]`.
   - Updated devDependencies (`vitest@5.1.2`, `jsdom@29.1.1`) bringing `npm audit` from `5` vulnerabilities (`1` moderate, `2` high, `2` critical) down to **`0` vulnerabilities** without adding runtime dependencies.
   - Lazy-loaded secondary screens (`ServersScreen`, `StatisticsScreen`, `ProtectionScreen`, `SplitTunnelScreen`, `SettingsScreen`, `DiagnosticsScreen`, `HelpScreen`, `TrustScreen`) via `React.lazy` + `<Suspense>`, reducing the main JS chunk from `540.19 kB` (`> 500 kB` Vite warning) to `312.76 kB` (`0` bundle warnings).

---

## Install / Upgrade Steps (Owner)

Run [HoneyShieldVPN-1.0.1-x64-Setup.exe](file:///d:/antigravity_project/honeyShield/target/installer/HoneyShieldVPN-1.0.1-x64-Setup.exe) (or download `HoneyShieldVPN-1.0.1-x64-Setup` from the GitHub Actions CI run). Installing over v1.0.0 stops the prior UI/service cleanly, preserves DPAPI configs in `%LOCALAPPDATA%\HoneyShield\profiles\`, and updates `HoneyShieldService` to `1.0.1`.

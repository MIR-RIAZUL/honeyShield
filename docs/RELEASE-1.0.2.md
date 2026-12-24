# HoneyShield VPN v1.0.2 — DNS Hardening & Session Auth Release Notes

**Release version:** `1.0.2`  
**Base release:** `1.0.1` (personal-use offline x64 Windows installer, no Microsoft Store submission)

---

## Fixes Included in v1.0.2

1. **UDP DNS Spoofing Hardening (`crates/honeyshield-core/src/dns_probe.rs`):**
   - Replaced the static `0x4853` DNS transaction ID in `query_dns_udp` / `query_dns_udp_at` with a per-query OS CSPRNG ID (`getrandom::fill`).
   - Added `sock.connect(dest)` so the OS socket drops datagrams from any IP/port other than the queried DNS server.
   - Validated response `QR` flag (`1`), matching transaction ID, and matching question QNAME/QTYPE/QCLASS (`parse_dns_ip_answers_checked`), discarding and retrying on spoofed/mismatched packets until timeout instead of failing immediately on the first invalid datagram.

2. **Interface-Bound Split & Diagnostic DNS Queries (`dns_probe.rs`, `split_proxy.rs`, `tunnel_supervisor.rs`, `src-tauri/src/diagnostics.rs`):**
   - Added `DnsQueryBind` (`local_ip`, `if_index`) to `query_dns_udp` / `query_dns_udp_at`, binding non-loopback UDP DNS sockets to the selected adapter IP and `IP_UNICAST_IF` / `IPV6_UNICAST_IF` (while preserving loopback `127.0.0.1` / `127.0.0.53` local DNS filtering compatibility).
   - Populated `if_index` and `local_v4` on `AdapterDnsInfo` in `list_active_adapter_dns()`.
   - Threaded explicit adapter bindings through all callers: `split_proxy` (`DirectBypass` -> physical NIC IP/index, `TunnelBound` -> tunnel IP/index), `tunnel_supervisor` (`resolve_peer_endpoints` + `resolve_split_prefixes` separated cleanly per rule action), and `src-tauri/src/diagnostics.rs` (physical port-53 leak checks bind to physical NICs so public resolvers cannot silently traverse the tunnel).

3. **Active Interactive Session Authorization Including RDP (`crates/honeyshield-service/src/ipc_server.rs`, `README.md`, `SECURITY.md`):**
   - Upgraded `AuthorizationContext::live()` to enumerate Windows sessions via `WTSEnumerateSessionsW`, collecting `WTSActive` interactive sessions alongside their user SID (`WTSQueryUserToken`).
   - Read-only commands stay accessible to authenticated local users; state-changing commands permit Administrators **or** the owner (`session_id` + matching `TOKEN_USER` SID) of any active interactive Console or Remote Desktop (`WTSActive`) session, while keeping disconnected sessions and cross-user requests rejected with `UnauthorizedClient`.

4. **Removed Machine-Local Paths From Public Docs (`docs/RELEASE-1.0.1.md`, `docs/RELEASE-1.0.2.md`, `README.md`):**
   - Replaced all developer-specific absolute paths (`file:///...`) with repo-relative paths (`target/installer/HoneyShieldVPN-1.0.2-x64-Setup.exe`) and GitHub Actions artifact download instructions.

---

## Install / Upgrade

- Download the `HoneyShieldVPN-1.0.2-x64-Setup` zip artifact from the GitHub Actions CI run for `v1.0.2`, or build locally via `scripts/build-installer.ps1` which outputs `target/installer/HoneyShieldVPN-1.0.2-x64-Setup.exe`.
- Run `HoneyShieldVPN-1.0.2-x64-Setup.exe` and approve the UAC elevation prompt. Upgrading over an earlier install preserves your DPAPI-encrypted configs in `%LOCALAPPDATA%\HoneyShield\profiles\`.

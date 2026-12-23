# HoneyShield VPN v1.0.0 — Final QA Report

**Target:** Personal-use Windows offline release (`1.0.0`, x64) — no Microsoft Store submission.  
**Test workstation:** Windows 11 x64 (`26300`), wired physical NIC (`Ethernet`, `Realtek Gaming 2.5GbE Family Controller`).  
**Tested installer binary:** `target\installer\HoneyShieldVPN-1.0.0-x64-Setup.exe` (`5,585,250` bytes, SHA256 `0C4F9AE72AC3AFFD18F1B4AD430D3DA5B576F997F078EA70BEAF46FC2C7D9AF6`, built cleanly with NSIS `v3.13`, `0` warnings).  
**QA execution timestamp:** `2026-12-23T23:10:25Z` (`05:10:26` – `05:11:30+06:00`), all secrets and IPs redacted.

---

## Summary Matrix

| Area | Test Case | Result | Observed Evidence |
| --- | --- | --- | --- |
| Packaging | Fresh silent install (`HoneyShieldVPN-1.0.0-x64-Setup.exe /S`) | **PASS** | Exit `0`; files in `C:\Program Files\HoneyShield VPN`, 3 Start Menu shortcuts, Add/Remove Programs `DisplayVersion = 1.0.0`, `HoneyShieldService` (`AUTO_START`, `running_as_system=true`, `pipe_acl_enforced=true`, `protocol_version=4`, `active_honeyshield_filters=0`). |
| Privilege Split | Standard user (restricted token) vs Admin flows | **PASS** | With `BUILTIN\Administrators` stripped via `runas /trustlevel:0x20000`, `honeyshield-service.exe ensure-running` failed safely (`OpenSCManagerW failed (Administrator required): Win32 5`, `std_scm_denied=True`) while unprivileged IPC `diag` + `status` succeeded (`client_authenticated=true`, `std_ipc_ok=True`). |
| Startup & Tray | Cold UI launch & `--minimized` startup | **PASS** | Installed UI HWND ready in `223.8 ms`; `--minimized` process remained running cleanly (`tray_minimized_alive=True`). |
| Upgrade | In-place upgrade over active running UI + service | **PASS** | Exit `0`; replaced running binaries seamlessly, restarted `HoneyShieldService` v`1.0.0`, and preserved DPAPI user profile (`preserved_dpapi_profiles=1`). |
| Error Handling | Bad configs, blocked DNS host, offline NIC start | **PASS** | Rejected `EmptyConfig`, `InvalidKey` (line 2), `AllZeroKey` (line 2), `MissingPeer`; invalid hostname returned `EndpointDnsFailed`; disabling physical NIC allowed UI to open (`ui_opened_cleanly=True`) and failed fast on connect in `301 ms` (`"No active network connection detected..."`). |
| Stability Stress | 5 consecutive connect / disconnect cycles | **PASS** | All 5/5 rounds connected to live WireGuard peer with verified IP change, cleanly disconnected in `300–301 ms`, restored ISP IP, and left `0` orphan `HoneyShield` adapters. |
| Network Failover | Physical NIC drop/recovery under Dynamic Kill Switch | **PASS** | Blocking active Ethernet blocked outbound internet (`blocked_during_outage=True`); re-enabling Ethernet auto-reconnected tunnel and restored VPN exit IP (`auto_reconnected_to_vpn=True`). |
| Crash / Reboot Continuity | Service stop/restart with `StrictBoot` armed (no UI) | **PASS** | Internet remained blocked across service stop/start (`internet_blocked=True`, `active_honeyshield_filters=21`). |
| Failsafe Recovery | Standalone `honeyshield-service.exe emergency-restore` | **PASS** | Exit `0`; cleared WFP filters to `0` (`wfp_zero=True`) and immediately restored direct ISP internet (`internet_restored_isp=True`). |
| Clean Uninstall | Silent uninstall while tunnel + UI + `StrictBoot` + Run key active | **PASS** | Exit `0`; `svc_removed=True`, `dir_removed=True`, `pd_removed=True`, `menu_removed=True`, `run_key_removed=True`, `arp_removed=True`, `adapter_removed=True`, `wfp_zero=True`, `defender_fw_zero=True`, `internet_restored_isp=True`. |

---

## Bugs Found & Resolved During Prompt 8 QA

1. **NSIS `$COMMONAPPDATA` vs `$APPDATA` under `SetShellVarContext all`:** Initial NSIS packaging referenced `$COMMONAPPDATA`, which is undefined in NSIS; fixed to `$APPDATA` under `SetShellVarContext all` (`C:\ProgramData\HoneyShield`) so cleanup on uninstall removes runtime policy state cleanly.
2. **Standard-user reboot availability:** Changed service install mode to `SERVICE_AUTO_START` so non-admin desktop users do not need a UAC prompt after Windows reboot to reconnect or use tray controls.
3. **Emergency Restore availability on UI crash / lockout:** Added direct **Emergency Restore Internet** button to React `ErrorBoundary`, surfaced it on the Dashboard whenever the service is offline or firewall rules are armed, added a Start Menu `Emergency Restore Internet` shortcut, and added a UAC `Start Service` tray action when the service is stopped.
4. **Installer vs active dev service file lock:** Updated `scripts/build-installer.ps1` to detect an active running `honeyshield-service.exe` and stage release builds in `target\pkg_target` rather than failing on binary overwrite.

*(QA harness fixes made during Prompt 8 execution: fixed `cmd.exe` `1>>`/`0>>` redirection swallowing in the restricted-token probe wrapper, scoped WFP leak assertions to HoneyShield's exact provider/sublayer GUIDs `{8e2a9b10-4d37-4f2c-9a88-10d4f2e3c901}` / `{8e2a9b10-4d37-4f2c-9a88-10d4f2e3c902}` instead of dev-repo path matches in Windows Firewall rules, added a post-`Enable-NetAdapter` DHCP wait, and null-guarded `curl` output trimming.)*

---

## Code, Lint, & Security Verification

- **Frontend typecheck & build:** `npm run typecheck` (`0` errors), `npm run build` (`vite build` succeeded cleanly).
- **Frontend unit tests:** `npm test` — `11/11` tests passed (`src/test/app.test.tsx`).
- **Rust formatting & clippy:** `cargo fmt --all -- --check` passed; `cargo clippy --workspace --all-targets -- -D warnings` passed with `0` warnings.
- **Rust test suite (`cargo test --workspace`):** `31/31` tests passed (`18` `honeyshield_core`, `5` `honeyshield_service`, `6` `honeyshield_shared`, `2` `honeyshield_ui`).
- **Secret / IP / config hygiene scan (`101` tracked and untracked files):** `0` `.conf`, `.dpapi`, or `.env` files, `0` real private keys, and `0` real home or VPN exit IPs found in repository files.

---

## Honest Verification Scope Notes

- **Hardware Standby / Wi-Fi Roaming:** Because automated hardware sleep (`SetSuspendState`) risks leaving the test PC powered off without a human wake trigger, and this workstation uses wired Ethernet without a Wi-Fi radio, live failover was proven via physical NIC disable/re-enable under Dynamic Kill Switch plus SCM service stop/restart under `StrictBoot`, complementing the unit-tested Wi-Fi classifier and `SERVICE_ACCEPT_POWEREVENT` wake handler in `HoneyShieldService`. Physical laptop sleep/wake and Wi-Fi SSID switching should be spot-checked manually when run on Wi-Fi hardware.
- **True Multi-Session / Separate Standard User Account:** Standard-user privilege separation was proven using Windows SAFER restriction (`runas /trustlevel:0x20000`, stripping `BUILTIN\Administrators` so SCM failed with `Win32 5` while Named Pipe IPC authenticated) on the logged-on desktop account.

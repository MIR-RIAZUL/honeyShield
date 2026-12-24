# HoneyShield VPN (`v1.0.2`)

HoneyShield VPN is a free, open-source WireGuard VPN client for Windows 10 and Windows 11 (x64). It runs a minimal-privilege Tauri desktop UI paired with a dedicated `LocalSystem` Windows service (`HoneyShieldService`) driving [WireGuardNT](https://git.zx2c4.com/wireguard-nt/) (`wireguard.dll`) directly and enforcing leak protection with native Windows Filtering Platform (WFP) rules.

> **Release status (`v1.0.2`):** Personal-use offline Windows installer build. It is **not** submitted to or distributed via the Microsoft Store yet, and HoneyShield does **not** include built-in free VPN servers — you bring your own WireGuard `.conf` profile (from a self-hosted server or VPN provider).

---

## Install (Windows 10/11 x64)

1. Download the `HoneyShieldVPN-1.0.2-x64-Setup` artifact from the GitHub Actions CI run or build `target/installer/HoneyShieldVPN-1.0.2-x64-Setup.exe` locally via `scripts/build-installer.ps1`.
2. Double-click `HoneyShieldVPN-1.0.2-x64-Setup.exe` and accept the Windows UAC elevation prompt (one-time admin permission is required to install files under `C:\Program Files\HoneyShield VPN` and register `HoneyShieldService`).
3. Keep **Launch HoneyShield VPN** checked on the finish screen. Once installed, standard non-admin desktop users in the active local console or an active Remote Desktop (`WTSActive`) session can open the app, connect, disconnect, and adjust protection without UAC prompts; disconnected sessions and other users' non-admin accounts are denied state-changing IPC commands.

### Upgrading Over an Existing Install

Run the newer `HoneyShieldVPN-*-x64-Setup.exe` directly over the existing installation. The installer closes any open UI window, stops `HoneyShieldService`, updates binaries, restarts the service, and preserves your DPAPI-encrypted configs in `%LOCALAPPDATA%\HoneyShield\`.

---

## First-Time Setup & Daily Use

1. **Import a WireGuard `.conf` profile:** Open **Servers** (or the first-run onboarding card) and import a `.conf` file, paste configuration text, scan/import a WireGuard QR image, or enter keys manually. Configs and private keys are encrypted per-user with Windows DPAPI and stored locally in `%LOCALAPPDATA%\HoneyShield\profiles\`.
2. **Connect:** Click **Connect** (or **Quick Connect** / **Smart Connect**, which ranks saved profiles on-device by measured ping, jitter, loss, last success, and favorite flag).
3. **Kill Switch & Leak Protection:** Open **Protection** to choose **Off**, **Dynamic Kill Switch** (blocks non-tunnel internet whenever enabled or disconnected), or **Strict Boot Kill Switch** (persists boot-time WFP block rules across restarts before login). Optional local DNS filtering (ads, trackers, malware, phishing, botnets), DoH/DoT/custom DNS, and IPv6 fail-closed blocking are available on the same screen.
4. **System Tray & Auto-Connect:** Enable **Start with Windows** (minimized tray launch) or **Auto-connect on launch / untrusted Wi-Fi** in **Settings** (`Off` by default).

---

## Emergency Restore (If Internet Is Ever Blocked)

If a strict kill switch rule keeps traffic blocked while disconnected or after an unexpected crash:

- Click **Emergency Restore Internet** on the Dashboard, Protection screen, Error screen, or System Tray menu, **or**
- Open Start Menu -> **HoneyShield VPN** -> **Emergency Restore Internet** (runs `honeyshield-service.exe emergency-restore` with elevation), **or**
- From an Administrator terminal:
  ```powershell
  "C:\Program Files\HoneyShield VPN\honeyshield-service.exe" emergency-restore
  ```

This removes every HoneyShield WFP filter/sublayer/provider, resets kill switch policy to **Off**, closes any stray `HoneyShield` adapter, reverts strict boot-start persistence, and flushes DNS cache.

---

## Uninstall

1. Open Windows **Settings -> Apps -> Installed apps -> HoneyShield VPN -> Uninstall**, or run Start Menu -> **HoneyShield VPN -> Uninstall HoneyShield VPN** (`C:\Program Files\HoneyShield VPN\uninstall.exe`).
2. Approve UAC elevation. The uninstaller automatically closes the UI, shuts down any active tunnel, deletes all HoneyShield WFP firewall rules, restores normal ISP routing and DNS, deletes `HoneyShieldService` from SCM, removes Start Menu shortcuts, deletes `C:\ProgramData\HoneyShield`, removes any auto-start Registry entry, and deletes installation files.
   *(Your encrypted user config backups in `%LOCALAPPDATA%\HoneyShield` are left untouched unless you delete them manually or use **Settings -> Clear all saved data** beforehand.)*

---

## Honest Limits (v1.0.2)

- **Bring-your-own WireGuard config:** No bundled VPN servers, no account system, and no paid/free server list.
- **Per-app split tunneling on Windows:** Without a custom third-party NDIS/WFP callout kernel driver, Windows does not provide universal transparent socket redirection for arbitrary apps. HoneyShield therefore implements two honest mechanisms and documents both in-app:
  1. **Local SOCKS5 (`127.0.0.1:10808` direct / `10809` tunnel) + HTTP CONNECT (`127.0.0.1:10810` direct) proxies** for apps that support proxy configuration (browsers, CLI tools, Electron apps), and
  2. **Per-app WFP interface locks (`IncludeApps` / `ExcludeApps`)** plus **Kernel IP/CIDR/hostname split routes** (`route add` -> tunnel vs physical NIC gateway) for apps/services that cannot configure a proxy.
- **WebRTC:** A desktop VPN client cannot disable WebRTC inside your browser; browser guidance and diagnostics checks are provided on **Diagnostics** and **Help**.
- **Unsigned personal installer:** `HoneyShieldVPN-1.0.2-x64-Setup.exe` is built for personal desktop use without a paid Authenticode certificate, so Windows SmartScreen may show an "Unknown publisher" prompt on first run if downloaded over HTTP/browser.

---

## Privacy & Security

- **Local-only:** Zero telemetry, zero analytics SDKs, zero accounts, zero browsing history logs.
- **IPC authorization:** Over `\\.\pipe\HoneyShieldService`, read-only queries (`Ping`, `GetStatus`, `Diagnostics`, `GetProtectionPolicy`, `GetLogs`, `GetSplitTunnelPolicy`, `GetDnsFilterState`, `TestDnsFilter`) are open to authenticated local users, while state-changing commands require Administrator privileges or ownership (`session_id` + matching `TOKEN_USER` SID) of an active (`WTSActive`) interactive Windows session (physical Console or active Remote Desktop).
- See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), [LICENSE](LICENSE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Build From Source (Developers)

**Prerequisites:** Windows 10/11 x64, Rust stable (`1.82+`), Node.js (`20+`), LLVM/Visual Studio C++ Build Tools (for Tauri/Windows SDK), and [NSIS 3](https://nsis.sourceforge.io/) (`makensis.exe`).

```powershell
# 1. Install frontend dependencies and verify tests/lints
npm ci
npm run typecheck
npm test

# 2. Check and test Rust workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Build release binaries + Windows personal installer (.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

Outputs `target\installer\HoneyShieldVPN-1.0.2-x64-Setup.exe`.

---

## Architecture & Engineering Reports

- Workspace crates:
  - `crates/honeyshield-shared`: IPC protocol types (protocol v4), DPAPI profile store + SHA-256 tamper verification, strict WireGuard `.conf` parser, Smart Connect scoring.
  - `crates/honeyshield-core`: ICMP ping/jitter/loss probes, path MTU discovery, Windows network interface & Wi-Fi state inspection, DNS leak checks, local filtering engine.
  - `crates/honeyshield-service`: Privileged `LocalSystem` SCM service managing `wireguard.dll`, WFP sublayer/filters, split proxy/routes, and local DNS filter on `127.0.0.53:53`.
  - `src-tauri` + `src`: Non-admin desktop shell, ACL-authenticated Named Pipe client, system tray, and React/TypeScript UI.
- Verification reports in `docs/`:
  - [SPIKE-REPORT.md](docs/SPIKE-REPORT.md)
  - [LEAK-TEST-REPORT.md](docs/LEAK-TEST-REPORT.md)
  - [PERFORMANCE-REPORT.md](docs/PERFORMANCE-REPORT.md)
  - [SPLIT-DNS-REPORT.md](docs/SPLIT-DNS-REPORT.md)
  - [PROMPT7-REPORT.md](docs/PROMPT7-REPORT.md)
  - [QA-REPORT.md](docs/QA-REPORT.md)
  - [RELEASE-1.0.0.md](docs/RELEASE-1.0.0.md)
  - [RELEASE-1.0.1.md](docs/RELEASE-1.0.1.md)
  - [RELEASE-1.0.2.md](docs/RELEASE-1.0.2.md)

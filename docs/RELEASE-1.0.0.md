# HoneyShield VPN v1.0.0 — Personal-Use Release Notes

**Release version:** `1.0.0`  
**Target platform:** Windows 10 / Windows 11 (x64)  
**Distribution scope:** Personal-use offline NSIS installer (`HoneyShieldVPN-1.0.0-x64-Setup.exe`). No Microsoft Store listing or Partner Center submission is included in this release.

---

## What Is Included in v1.0.0

### 1. Real WireGuardNT Tunnel Engine (`LocalSystem` Service + Minimal UI)
- Native kernel-mode data path using unmodified [WireGuardNT](https://git.zx2c4.com/wireguard-nt/) (`wireguard.dll`) inside `HoneyShieldService` (`LocalSystem`, `SERVICE_AUTO_START`).
- ACL-restricted local Named Pipe IPC (`\\.\pipe\HoneyShieldService`, protocol v4) between the non-elevated UI and privileged service; whitelisted enum commands only, no listening network management port.
- Live tunnel state driven strictly from real adapter creation, X25519/Noise handshake age, and RX/TX counters (`Disconnected`, `Connecting`, `Connected`, `Reconnecting`, `Error`).

### 2. Config Security, Tamper Detection & Smart Connect
- Import from `.conf` file, clipboard paste, QR code image, or manual entry with strict field/key/CIDR validation and plain-English error messages.
- Per-user **Windows DPAPI** encryption for saved profiles (`%LOCALAPPDATA%\HoneyShield\profiles\*.dpapi`) plus SHA-256 tamper verification before load/connect.
- On-device **Smart Connect** scoring using measured ICMP ping, jitter, packet loss (5 paced probes), recent connection success, and favorite flag — no cloud telemetry or "AI" claims.

### 3. Fail-Closed Kill Switch & Leak Protection
- **Dynamic Kill Switch:** WFP rules block all non-tunnel IPv4/IPv6 traffic and ISP DNS outside the tunnel whenever armed (while connected, reconnecting, or disconnected). Optional **Allow LAN** toggle preserves RFC 1918 local network access while continuing to block router UDP/TCP port 53 DNS leaks.
- **Strict Boot Kill Switch:** Configures boot-time persistent WFP rules + `SERVICE_AUTO_START` so leaks cannot happen before desktop login or if the UI crashes.
- **DNS & IPv6 Protection:** Supports Config DNS, Custom Plain DNS, Windows per-interface DoH/DoT guidance, and forces IPv6 either through the tunnel (when supported) or blocked completely via WFP.
- **Guaranteed Recovery (`Emergency Restore`):** Accessible from the Dashboard (auto-surfaced when service offline/firewall armed/error), Protection screen, Error crash boundary, System Tray menu, and Start Menu shortcut (`"C:\Program Files\HoneyShield VPN\honeyshield-service.exe" emergency-restore`).

### 4. Split Tunneling & Local DNS Filtering
- **Split Tunneling (`Off`, `ExcludeApps`, `IncludeApps`):**
  - Local SOCKS5 (`127.0.0.1:10808` direct / `127.0.0.1:10809` tunnel) and HTTP CONNECT (`127.0.0.1:10810` direct) proxies for explicit proxy-aware apps.
  - Per-app WFP NIC lock rules + kernel IP/CIDR/hostname direct split routes.
- **Local DNS Filter (`127.0.0.53:53`):** Opt-in categories (Ads, Trackers, Malware, Phishing, Botnet, plus user-controlled Adult/Social and custom lists), strict allowlist precedence, one-tap pause, local clearable block log, and **automatic fail-open** to direct upstream DNS if upstream forwarding errors occur.

### 5. Daily-Use Desktop Experience & Statistics
- **Statistics:** Persistent cumulative connected duration across sessions, today/total RX & TX counters, real-time speed chart, ICMP ping/jitter/loss history, stability event log, and redacted CSV export.
- **Network Awareness & Tray:** Wi-Fi trusted network policy, opt-in auto-connect on launch / untrusted Wi-Fi, system tray connect/disconnect/Quick Connect, `Emergency Restore`, one-click UAC `Start Service` recovery when service is stopped, and Start-with-Windows minimized startup (`--minimized`).
- **Accessibility & Trust:** English-only clean light/dark UI, full keyboard navigation, screen-reader labels, reduced-motion support, In-app Help/Privacy/Security/About pages, and redacted diagnostics export.

---

## Honest Limits & Known Constraints

1. **No built-in VPN servers:** HoneyShield VPN v1.0.0 is strictly bring-your-own-config. You must supply a valid WireGuard `.conf` from your own self-hosted WireGuard server or VPN provider.
2. **Per-app split tunneling scope on Windows:** Transparent kernel interception of arbitrary sockets requires shipping a custom NDIS/WFP callout kernel driver, which HoneyShield v1.0.0 intentionally avoids to stay clean and reliable without custom kernel code. Therefore:
   - Use **Proxy Split Mode** (`127.0.0.1:10808` / `10809` / `10810`) for apps that accept SOCKS5 or HTTP proxies (e.g., Firefox, Chromium flags, `curl`, tools),
   - Use **Custom IP/CIDR/Domain Split Routes** for kernel-level direct bypass (for example game servers or banking IPs), and
   - Use **WFP App Lock (`IncludeApps` / `ExcludeApps`)** to restrict or allow physical-NIC access per `.exe`.
3. **WebRTC in web browsers:** Local VPN software cannot rewrite browser peer-connection ICE behavior. Users requiring WebRTC IP isolation should disable mDNS/WebRTC host candidates in their browser or use browser extensions, as documented in the **Diagnostics** and **Help** pages.
4. **Unsigned personal installer (`EXE`):** No commercial Authenticode EV/OV certificate is purchased for this personal release. When running the installer for the first time from Downloads, Windows SmartScreen may show a "Windows protected your PC / Unknown publisher" prompt; click **More info -> Run anyway** after verifying the file hash from the build output / GitHub Actions artifact.
5. **ICMP packet loss over rate-limited endpoints:** `HoneyShieldService` spaces its 5 ICMP echo probes at 60 ms intervals to avoid dropping packets against router/ICMP rate limiters; free overloaded WireGuard endpoints can still show transient latency spikes under heavy load.

---

## Known Issues

- None blocking daily personal WireGuard use on Windows 10/11 x64 (`v1.0.0`).
- **Standby/Sleep verification scope:** In automated QA (`docs/QA-REPORT.md`), physical sleep-state (`SetSuspendState`) is not invoked automatically because putting the test PC to sleep unattended blocks remote execution without a wake timer; instead, the service's registered `SERVICE_ACCEPT_POWEREVENT` (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMSUSPEND`) handler and NIC link-drop/re-enable failover path were verified directly.

---

## Owner Quick-Start Steps (Riazul)

1. **Install:**
   - Run `target\installer\HoneyShieldVPN-1.0.0-x64-Setup.exe` (or download `HoneyShieldVPN-1.0.0-x64-Setup` from the GitHub Actions CI run).
   - Approve UAC once and finish setup with **Launch HoneyShield VPN** checked.
2. **Import your `.conf`:**
   - On the first screen, click **Import .conf File** and select your WireGuard config (e.g. `HoneyShieldTest2-US-FREE-33.conf`).
3. **Daily settings (optional):**
   - In **Settings**, toggle **Start HoneyShield with Windows** and (if desired) **Auto-connect Smart Connect on app launch / sign-in** or **Unsecured Wi-Fi auto-connect**.
   - In **Protection**, select **Dynamic Kill Switch** (blocks leaks whenever armed, allows clean disconnect only if you turn Kill Switch off) or configure custom DNS / DNS Filtering.
4. **If ever needed — Emergency Restore or Uninstall:**
   - Use **Start Menu -> HoneyShield VPN -> Emergency Restore Internet** or the red **Emergency Restore Internet** button in the app/tray.
   - Uninstall via Windows **Settings -> Apps -> HoneyShield VPN**; it automatically restores direct internet and deletes all firewall rules, routes, adapters, and service entries.

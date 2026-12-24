# Privacy Policy — HoneyShield VPN

HoneyShield VPN is built on a strict **local-only** privacy model.

## What HoneyShield Does NOT Collect
- **No accounts or sign-ins:** HoneyShield has no user registration, login, or subscription server.
- **No analytics or telemetry SDKs:** The application contains zero crash-reporting trackers, usage telemetry, advertising SDKs, or external analytics endpoints.
- **No remote update pings or background updaters:** HoneyShield v1.0.2 ships as a self-contained offline personal-use release with zero update checks, and all fonts/UI assets are self-hosted inside the application bundle.

## Local Data Handling
- **Preferences (UI theme, text scale, reduced-motion, tray, auto-connect):** Stored locally on your device.
- **WireGuard configurations & private keys:** Encrypted per-user with Windows DPAPI (`%LOCALAPPDATA%\HoneyShield\profiles`), verified by SHA-256 checksum, decoded strictly in zeroizing memory, never logged, and never transmitted anywhere except to configure the local tunnel adapter.
- **DNS filtering & diagnostics:** When optional local DNS filtering is enabled inside `HoneyShieldService`, blocked domain logs stay strictly in volatile RAM on your PC (max 100 entries, toggleable/clearable) and zero allowed browsing history is collected. Redacted diagnostics exports strip public IPv4 addresses, raw endpoints, and keys.
- **Network traffic:** When connected to a user-supplied WireGuard endpoint, traffic is routed strictly between your device and the peer specified in your configuration. HoneyShield operates no VPN servers of its own.

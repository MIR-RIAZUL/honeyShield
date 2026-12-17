# Privacy Policy — HoneyShield VPN

HoneyShield VPN is built on a strict **local-only** privacy model.

## What HoneyShield Does NOT Collect
- **No accounts or sign-ins:** HoneyShield has no user registration, login, or subscription server.
- **No analytics or telemetry SDKs:** The application contains zero crash-reporting trackers, usage telemetry, advertising SDKs, or external analytics endpoints.
- **No remote update pings unless requested by the Microsoft Store / OS:** Fonts and UI assets are self-hosted inside the application bundle.

## Local Data Handling
- **Preferences (UI theme, language, reduced-motion setting):** Stored locally on your device.
- **WireGuard configurations & private keys:** Parsed locally in memory, zeroized after configuration, never logged, and never transmitted anywhere except to configure the local tunnel adapter.
- **Network traffic:** When connected to a user-supplied WireGuard endpoint, traffic is routed strictly between your device and the peer specified in your configuration. HoneyShield operates no VPN servers of its own.

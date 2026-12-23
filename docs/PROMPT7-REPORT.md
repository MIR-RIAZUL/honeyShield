# HoneyShield VPN — Prompt 7 Polish, Accessibility & Trust Report

**Date (UTC):** 2026-12-23 (`2026-12-23T22:42:20Z` live verification)  
**Target Market & Locale:** International English Only (`en`, zero non-English strings or UI switchers)  
**Privacy:** All public IPv4 addresses, VPN endpoints, and WireGuard keys are redacted.

---

## 1. Prompt 5 Carry-Over Fixes — Before / After Proof

### A. Cumulative Connected Time (`00:00:00` -> Real Cross-Session Accumulation)
- **Root Cause Found:**
  1. `StatisticsScreen.tsx` called `formatDuration(0, usageStats.totalConnectedSecs + ...)`, while `formatDuration` in `src/lib/formatters.ts` returned `'00:00:00'` whenever `!sinceUnix` (`0` is falsy).
  2. `UsageStatsStore::record_active_sample` in `crates/honeyshield-core/src/stats.rs` only incremented `total_connected_secs` on the *second* poll tick of a session, missing initial connected seconds for short sessions.
- **Fix Applied:**
  - Added `formatElapsedSeconds(totalSeconds: number)` in `src/lib/formatters.ts` and updated `StatisticsScreen.tsx` to format `usageStats.totalConnectedSecs + liveTickDelta` (avoiding double-counting).
  - Updated `UsageStatsStore::record_active_sample` to accept `connected_since_unix: Option<u64>` and seed initial elapsed time cleanly on session start while accumulating across disconnects/reconnects in `stats.json`.
- **Measured Before / After Proof:**
  - **Before:** Statistics *Cumulative Connected Time* stayed stuck on `00:00:00`.
  - **After (Live Two-Session Run + Live UI):**
    - Session 1 (`record-stats`): `sessions=9 connected_secs=202`
    - Disconnect -> Reconnect Session 2 (`record-stats`): `sessions=10 connected_secs=207`
    - Live Statistics UI rendered `Completed Sessions: 11 · Cumulative Connected Time: 00:03:52` (incrementing live every second and persisted across sessions).

### B. Packet Loss `50%` Probe Artifact -> `0.0%` Measured Loss on Healthy Tunnel
- **Root Cause Found:**
  - `TunnelSupervisor` background health checks in `crates/honeyshield-service/src/tunnel_supervisor.rs` called `probe_icmp_host(&target, 2, 900)` — only **2 ICMP echo requests** sent back-to-back with `0 ms` inter-packet spacing and a `900 ms` timeout. When an upstream VPN gateway rate-limited or dropped 1 burst echo, a healthy tunnel jumped straight to `50.0%` loss.
- **Fix Applied:**
  - Added `120 ms` pacing between consecutive echo requests in `crates/honeyshield-core/src/icmp.rs::probe_icmp_host`.
  - Updated `TunnelSupervisor` background tunnel probe to **5 paced probes at `1500 ms` timeout** (`probe_icmp_host(&target, 5, 1500)`), with automatic fallback to `1.1.1.1` through the tunnel if an internal provider DNS IP blocks ICMP completely (`!p.reachable`).
- **Measured Before / After Proof:**
  - **Before:** `loss=Some(50.0)` reported intermittently on live WireGuardNT tunnel.
  - **After (`Session1HealthStatus` on live `HoneyShieldTest2-US-FREE-33`):** `ping=Some(249.6) jitter=Some(0.8) loss=Some(0.0)` (`0%` packet loss verified in Statistics and Dashboard).

---

## 2. English-Only Internationalization & Anti-AI Audit

- Removed `src/i18n/bn.ts`, removed `@fontsource/noto-sans-bengali` from `package.json`, `package-lock.json`, `src/main.tsx`, `src/styles/tokens.css`, and `THIRD_PARTY_NOTICES.md`, and removed all `EN / বাংলা` switchers.
- Verified **0** Bangla characters (`[\u0980-\u09FF]`) remain anywhere in tracked source, tests, or notices (`ZERO_BANGLA_IN_CODEBASE`). Kept `src/i18n/en.ts` + `src/i18n/index.ts` cleanly structured so future translations could plug in cleanly without UI clutter today.
- Added a **2-step First-Run Onboarding Guide** (`src/components/OnboardingBanner.tsx`: Step 1 Import `.conf`/QR vs Self-Host Guide; Step 2 DPAPI & Emergency Restore safety; dismissible and reopenable from Help).
- Expanded **Help & Knowledge Base** (`src/screens/HelpScreen.tsx`): Getting a Config, Self-Hosting a Private WireGuard Server, Verifying Zero-Leak Operation on Windows, Browser WebRTC Exposure, Keyboard Navigation, and Banking/Work SSO Breakage Guide.

---

## 3. WCAG 2.1 Contrast Audit (`src/styles/tokens.css`)

Measured contrast ratios across primary surface/text/status token pairs (WCAG AA requires `>= 4.5:1` for normal text, `>= 3.0:1` for large text / borders):

| Token Pair | Old Ratio | Updated Ratio | Status |
| :--- | :--- | :--- | :--- |
| Light `--ink-primary` (`#151b22`) on `--bg-canvas` (`#f6f3ec`) | `15.64:1` | `15.64:1` | Pass AAA |
| Light `--ink-secondary` (`#48525e`) on `--bg-surface` (`#fdfbf7`) | `7.68:1` | `7.68:1` | Pass AAA |
| Light `--ink-muted` on `--bg-rail` (`#ece7dc`) | `4.19:1` (`#656e79`) | **`5.84:1`** (`#505863`) | Fixed -> Pass AA |
| Light `--accent-ink` (`#fdfbf7`) on `--accent` (`#a64b07`) | `5.60:1` | `5.60:1` | Pass AA |
| Light `--status-safe` (`#1d6b4d`) on `--status-safe-soft` (`#e3f2eb`) | `5.57:1` | `5.57:1` | Pass AA |
| Light `--status-warn` on `--status-warn-soft` (`#faefd9`) | `5.03:1` (`#945808`) | **`6.51:1`** (`#7d4905`) | Fixed -> Pass AA |
| Light `--status-danger` (`#ad2424`) on `--status-danger-soft` (`#fbe8e8`) | `5.83:1` | `5.83:1` | Pass AA |
| Dark `--ink-primary` (`#ede9df`) on `--bg-surface` (`#171d24`) | `14.00:1` | `14.00:1` | Pass AAA |
| Dark `--ink-secondary` (`#aeb7c2`) on `--bg-surface` (`#171d24`) | `8.36:1` | `8.36:1` | Pass AAA |
| Dark `--ink-muted` on `--bg-surface-muted` (`#1d252e`) | `4.59:1` (`#828d99`) | **`6.19:1`** (`#9aa5b2`) | Fixed -> Pass AA |
| Dark `--accent-ink` (`#101419`) on `--accent` (`#d98a2b`) | `6.71:1` | `6.71:1` | Pass AA |
| Dark `--status-safe` (`#42ad82`) on `--status-safe-soft` (`#132a21`) | `5.45:1` | `5.45:1` | Pass AA |
| Dark `--status-warn` (`#e09c3e`) on `--status-warn-soft` (`#2b2113`) | `6.76:1` | `6.76:1` | Pass AA |
| Dark `--status-danger` on `--status-danger-soft` (`#2d1618`) | `5.03:1` (`#e26464`) | **`6.10:1`** (`#ea7a7a`) | Fixed -> Pass AA |

Accessibility features also include full keyboard shortcuts (`Ctrl+1..9`, `Ctrl+Q`, `Ctrl+K`, `Ctrl+R`, `Ctrl+Shift+E`, sidebar Arrow Up/Down), skip-to-main link, visible focus rings, `aria-live` status updates, reduced motion, and scalable `rem` typography with Settings **Text Scale (`100% / 115% / 130%`)**.

---

## 4. Trust, Config Tamper Detection, Settings & Crash Recovery

- **Trust, Privacy & Security Screen (`src/screens/TrustScreen.tsx`, `Ctrl+9`):**
  - **Privacy Policy:** Matches `PRIVACY.md` (zero accounts, zero analytics/crash SDKs, self-hosted IBM Plex fonts, DPAPI-encrypted storage, exact redacted diagnostics contents).
  - **Security & Tamper Check:** Documents exact kernel WFP guarantees and honest non-claims (WebRTC APIs, SYSTEM/Admin malware, v1 kernel callout scope) plus interactive **Verify Stored Config Integrity** button.
  - **About & Licenses:** Version `0.1.0`, MIT License, WireGuard® trademark notice, WireGuardNT Prebuilt Binaries License, Open Blocklists (`THIRD_PARTY_NOTICES.md`), and **Microsoft Store Only** update policy.
- **SHA-256 Config Tamper Detection (`crates/honeyshield-core/src/profiles.rs`):**
  - Stores normalized config SHA-256 digest (`config_sha256`) alongside Windows DPAPI encryption and rejects altered configs before connect/export (`TAMPER_CHECK: initial_verified=true tampered_detected_and_blocked=true`).
- **Settings Completeness & Recovery (`SettingsScreen.tsx`, `ErrorBoundary.tsx`):**
  - Theme (`Auto / Light / Dark`), Text Scale (`100% / 115% / 130%`), Reduce Motion, Start with Windows, Minimize to Tray, Opt-in Notifications, Auto-Connect/DNS/MTU/Keepalive summary + deep links, Microsoft Store Update Notice, Local Data Cleanup (`Clear Usage Statistics`, `Clear Local Logs`, two-step confirmed `Delete All Stored Configs`), and opt-in redacted crash recovery boundary (`ErrorBoundary.tsx`).

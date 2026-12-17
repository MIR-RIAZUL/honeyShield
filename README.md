# HoneyShield VPN

A free, open-source Windows WireGuard-compatible VPN client built with Rust, WireGuardNT, and Tauri 2.

> **Current Status — Prompt 2 (Repo + Architecture + Design System Skeleton):**  
> This milestone establishes the multi-crate Rust workspace, authenticated Named Pipe IPC skeleton, `LocalSystem` Windows service install/uninstall + WFP cleanup scaffold, and the accessible React + TypeScript UI shell (English & Bangla, Light/Dark/Auto). **Tunnel dataplane and live WFP kill-switch enforcement are intentionally not wired yet** (scheduled for Prompts 3–4; see [docs/SPIKE-REPORT.md](docs/SPIKE-REPORT.md)).

## Architecture

```text
honeyShield/
├── crates/
│   ├── honeyshield-shared/   # Whitelisted IPC protocol, framing, validation
│   ├── honeyshield-core/     # Config parser/validator, redaction, zeroize key types
│   └── honeyshield-service/  # LocalSystem NT service, Named Pipe ACL server, WFP cleanup
├── src-tauri/                # Tauri 2 desktop backend (unprivileged Named Pipe client)
├── src/                      # React + TypeScript UI, design tokens, EN/BN i18n
├── third_party/wireguard-nt/ # WireGuardNT header, Prebuilt Binaries License, SHA256s
└── docs/SPIKE-REPORT.md      # Prompt 1 research, license audit, & live spike evidence
```

## Development Commands

```powershell
# Frontend typecheck, unit tests, and bundle
npm ci
npm run typecheck
npm test
npm run build

# Rust workspace format, lint, and tests
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License & Attributions
- HoneyShield source code is licensed under the [MIT License](LICENSE).
- WireGuardNT (`wireguard.dll` / `wireguard.h`) and self-hosted fonts are attributed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- "WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld (https://www.wireguard.com/). HoneyShield VPN is an independent open-source project and is not affiliated with, sponsored by, or endorsed by WireGuard LLC.

# Contributing to HoneyShield VPN

Thank you for contributing to HoneyShield VPN.

## Prerequisites (Windows 10/11 x64)
- Rust toolchain (`rustup`, stable MSVC target)
- Node.js 22+ and npm
- WebView2 Runtime (preinstalled on Windows 11)

## Workspace Checks
```powershell
# Frontend checks
npm ci
npm run typecheck
npm test
npm run build

# Rust workspace checks
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Rules for Contributors
1. **Never commit secrets:** Do not commit `.conf` files, private keys, `.env` files, or real public IPs in logs/docs/tests.
2. **No telemetry or tracking:** Do not add analytics SDKs, remote font CDNs, or background telemetry.
3. **Trademark compliance:** Do not use "WireGuard" or the WireGuard logo in HoneyShield branding or UI product names. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
4. **Commit messages:** Use clear, plain English descriptions without conventional prefixes (e.g., `added named pipe acl tests`, not `feat: ...`).

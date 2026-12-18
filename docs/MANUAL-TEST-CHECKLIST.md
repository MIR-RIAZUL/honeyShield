# HoneyShield VPN — Prompt 3 Manual Integration Test Script & Evidence Checklist

Use this checklist to verify the real WireGuardNT tunnel, DPAPI storage, Smart Connect, error paths, and Bangla/Light/Dark UI inside the Tauri 2 desktop app on Windows 10/11.

> **Security Rule:** Redact all home public IPs, VPN exit IPs, endpoint IPs, and WireGuard keys before saving logs or sharing screenshots. Never commit real `.conf` files.

---

## Pre-Flight Build & Service Setup

```powershell
# 1. Build frontend bundle + Rust binaries (service + desktop UI)
npm run build
cargo build -p honeyshield-service -p honeyshield-ui
```

Confirm `target\debug\wireguard.dll` was copied alongside `target\debug\honeyshield-service.exe`.

---

## Test Checklist (Redacted Evidence Required)

### 1. Config Import & DPAPI Storage Verification
- [ ] Open **Servers / Configs** -> **`.conf File`** tab -> import a real test `.conf` profile.
- [ ] Inspect `%LOCALAPPDATA%\HoneyShield\profiles\index.json` and `<id>.dpapi`:
  - `index.json` contains **zero** `PrivateKey`, `PresharedKey`, or unredacted peer endpoint IP.
  - `<id>.dpapi` is binary DPAPI ciphertext (cannot be read as UTF-8 WireGuard `.conf`).
- [ ] Test **Paste Text**, **QR Image** (PNG screenshot of a WireGuard QR), and **Manual Entry** (with local **Generate X25519 Keypair**).
- [ ] Test **Rename**, **Favorite (star)**, **Search/Filter**, **Delete**, and **Export** (confirm warning dialog appears before saving `.conf`).

### 2. Bad Config & Error Handling (English + Bangla)
- [ ] Paste `[Interface]\nPrivateKey = invalid` -> verify plain-language line error in English and switch to `বাংলা` to verify Bangla error.
- [ ] Save a synthetic config with an unreachable RFC 5737 endpoint (`203.0.113.10:51820`), click **Connect**:
  - Verify status transitions `Connecting` -> `Error` after ~15s (`HandshakeTimeout`), **never** showing `Connected`.
  - Verify adapter `HoneyShield` is removed and internet remains intact.
- [ ] When `HoneyShieldService` is stopped, click **Start Privileged Service (UAC)** and cancel UAC -> verify friendly `"Administrator permission (UAC) was cancelled by user."` error.

### 3. Pre-Flight Ping & Smart Connect
- [ ] On **Servers / Configs**, click **Ping** on saved profiles -> confirm real ICMP `ms` / `loss %` or honest `ICMP timeout`.
- [ ] Click **Smart Connect** -> verify transparent `Smart Score: XX/100` badge, top-scoring reachable server selected, and connection initiated.

### 4. Real Connect, Live Truth & Clean Disconnect
- [ ] Before connecting, click **Check Public IP** on **Dashboard** -> record `Before Tunnel: [redacted]`.
- [ ] Click **Start Privileged Service (UAC)** (approve UAC once) -> verify topbar shows **Service Ready**.
- [ ] Click **Connect** on your real WireGuard profile:
  - Verify state stays `Connecting` until WireGuardNT reports `last_handshake != 0 && rx_bytes > 0`, then flips to **Connected (Handshake Verified)**.
  - Verify live **Duration**, **Tunnel IP**, **Adapter LUID**, **Download/Upload bytes + speed graph**, **Last Handshake**, and **Ping/Jitter/Loss**.
  - Click **Check Public IP** -> confirm **Current / After** changed to the VPN exit IP `[redacted]`.
- [ ] Click **Disconnect** -> confirm state returns to `Disconnected`, adapter `HoneyShield` disappears (`Get-NetAdapter`), routes/DNS restore, and **Check Public IP** returns to `[redacted]`.

### 5. Network-Change Auto-Reconnect Check
- [ ] While **Connected**, switch Wi-Fi / disable & re-enable physical NIC (or resume from sleep):
  - Observe **Reconnecting** status + redacted `[wireguard-nt]` / service log entries, followed by fresh handshake and restoration to **Connected**.

### 6. Bangla + Dark/Light UI Verification
- [ ] Switch to **বাংলা** and **Dark** / **Light** while connected and on Dashboard / Servers / Statistics.
- [ ] Capture screenshots with any real public IP redacted before sharing.

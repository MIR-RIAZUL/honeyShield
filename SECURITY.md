# Security Policy

## Threat Model & Architecture Boundaries
HoneyShield VPN separates an **unprivileged user-session UI** (`honeyshield-ui` / Tauri 2) from a **privileged Windows NT Service** (`HoneyShieldService`, running under `LocalSystem` with `SERVICE_SID_TYPE_UNRESTRICTED`).

1. **Named Pipe IPC (`\\.\pipe\HoneyShieldService`):**
   - Created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS` (blocks remote SMB connections).
   - Explicit DACL granting `GENERIC_ALL` to `LocalSystem` and `Built-in Administrators`, and read/write-only rights to authenticated local users while explicitly denying `FILE_CREATE_PIPE_INSTANCE` to prevent pipe-squatting.
   - Server validates client PID/session and impersonates the client token to verify a local authenticated identity before dispatching any command.
2. **Whitelisted Command Surface:**
   - Only strictly typed, schema-validated commands (`IpcRequest` with `#[serde(deny_unknown_fields)]`) are accepted. Arbitrary shell or command execution does not exist.
3. **Secret Hygiene:**
   - WireGuard private and preshared keys use `zeroize::ZeroizeOnDrop`, are never written to logs or diagnostics, and are never returned over IPC.
4. **Firewall / Kill-Switch Safety:**
   - Uninstalling `HoneyShieldService` (`honeyshield-service.exe uninstall` or `cleanup-firewall`) explicitly removes HoneyShield's Windows Filtering Platform (WFP) provider, sublayer, and filters so internet connectivity is always restored.

## Reporting a Vulnerability
Please report security issues privately by contacting the maintainer (Mir Riazul) via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue. Include reproduction steps and affected commit/version without attaching real private keys or `.conf` secrets.

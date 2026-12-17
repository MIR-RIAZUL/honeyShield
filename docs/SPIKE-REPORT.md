# HoneyShield VPN — Prompt 1 Research & Engine Spike Report

**Date:** 2026-12-17  
**Target Platform:** Windows 10 / 11 (x64, ARM64)  
**Distribution Target:** Free, open-source Windows VPN client for the Microsoft Store  
**Owner:** Riazul | **Architect/Reviewer:** Anu  
**Status:** Prompt 1 Complete — Awaiting Anu/Riazul approval before Prompt 2

---

## 1. Executive Summary & Engine Recommendation

**Recommended Route:** **Route B — `WireGuardNT` directly (`wireguard.dll`) inside our own Rust `LocalSystem` Windows Service (`HoneyShieldService`).**

- **Live Proof Completed:** On Windows 11 (`10.0.26300.0`), a throwaway Rust spike loading official `wireguard.dll` (`WireGuardNT` v1.1) created a custom-typed adapter (`HoneyShieldSpike` / `HoneyShield Tunnel`), completed a WireGuard handshake in `0.25s`, routed real HTTPS traffic (changing public IP from `[redacted]` to `[redacted]`), and cleanly restored adapters, default routes, DNS, and public IP after both **clean disconnect** and **forced kill (`Stop-Process -Force`)**.
- **Critical Store Risk Flagged:** Microsoft Store Policy **10.2.4** generally prohibits non-Microsoft drivers and NT services, allowing case-by-case exceptions only for WHCP-certified drivers with upfront Store description disclosure and Partner Center certification notes. Both `wireguard.dll` and `wintun.dll` embed Microsoft WHCP-signed `.sys` drivers, **but** Store certification remains a manual-review risk—especially if packaged as MSIX with `localSystemServices`. Submitting as a signed Win32 `.msi`/`.exe` under Policy **10.2.9** avoids the MSIX `localSystemServices` restricted-capability barrier while still requiring Policy **10.2.4** disclosure and review.

---

## 2. Official Sources Reviewed

1. **WireGuard Embedding Guide:** `https://www.wireguard.com/embedding/` — Documents `embeddable-dll-service` vs `WireGuardNT` and recommends `embeddable-dll-service` for typical consumers because it wraps `WireGuardNT` alongside service, routing, DNS, logging, and firewall logic.
2. **WireGuardNT Upstream Docs & Binary ZIP (`wireguard-nt-1.1.zip`):** `https://download.wireguard.com/wireguard-nt/` and `https://github.com/WireGuard/wireguard-nt` — Verified `wireguard.h` C ABI, `README.md`, `COPYING` (GPLv2 source), and `LICENSE.txt` inside `wireguard-nt-1.1.zip` (Prebuilt Binaries License).
3. **WireGuard Windows (`embeddable-dll-service`) Source:** `https://github.com/WireGuard/wireguard-windows` — Inspected `COPYING` (MIT), `embeddable-dll-service/README.md`, `main.go`, `build.bat`, `csharp/TunnelDll/Service.cs`, `csharp/TunnelDll/Driver.cs`, `tunnel/service.go`, `tunnel/addressconfig.go`, `tunnel/winipcfg/luid.go`, and `tunnel/firewall/{blocker.go,rules.go}`.
4. **Wintun Official Site & Binary ZIP (`wintun-0.14.1.zip`):** `https://www.wintun.net/` — Verified `README.md`, `COPYING` (GPLv2 source), and `LICENSE.txt` inside `wintun-0.14.1.zip` (Prebuilt Binaries License).
5. **wireguard-go Upstream:** `https://github.com/WireGuard/wireguard-go` — Verified `LICENSE` (MIT) and `README.md`.
6. **WireGuard Trademark Usage Policy:** `https://www.wireguard.com/trademark-policy/` — Prohibits using "WireGuard" or its logo in product/company names, logos, or branding implying endorsement/affiliation.
7. **Microsoft Store Policies (Sections 10.2.4 & 10.2.9) and MSIX Capabilities:** `https://learn.microsoft.com/en-us/windows/apps/publish/store-policies` and `https://learn.microsoft.com/en-us/windows/uwp/packaging/app-capability-declarations`.

---

## 3. Comparison of the Three Engine Routes

| Criterion | (A) `embeddable-dll-service` (`tunnel.dll` + `wireguard.dll`) | (B) `WireGuardNT` Directly (`wireguard.dll`) — **RECOMMENDED** | (C) `wireguard-go` + Signed `wintun.dll` |
|---|---|---|---|
| **Architecture & Data Plane** | Go DLL (`tunnel.dll`) running `svc.Run`, calling `wireguard.dll` (in-kernel NDIS L3) | Rust `LocalSystem` NT service calling `wireguard.dll` directly via `wireguard.h` ABI (in-kernel NDIS L3) | Userspace Go WireGuard daemon copying L3 packets to/from `wintun.dll` ring buffers |
| **License for Free Store App** | `tunnel.dll` source: **MIT**; `wireguard.dll` binary: **Prebuilt Binaries License** (requires calling only via `wireguard.h`; source of `wireguard-nt` is GPLv2) | HoneyShield Rust code: **MIT/Apache-2.0** (compatible with Prebuilt Binaries License); `wireguard.dll` binary: **Prebuilt Binaries License** (strictly via `wireguard.h`) | `wireguard-go`: **MIT**; `wintun.dll` binary: **Prebuilt Binaries License** (strictly via `wintun.h`; source of `wintun` is GPLv2) |
| **Admin / Service Requirement** | Requires `LocalSystem` NT service with `SERVICE_SID_TYPE_UNRESTRICTED` + `Nsi`/`TcpIp` deps | Requires `LocalSystem` NT service (with `SERVICE_SID_TYPE_UNRESTRICTED` when spawning/managing adapter & WFP) or Admin UAC once to install service | Still requires `LocalSystem` NT service or Admin privileges for `WintunCreateAdapter`, IP/routes/DNS, and WFP kill-switch |
| **Performance** | High (in-kernel `wireguard.sys` NDIS data plane; small Go service overhead) | **Highest** (in-kernel `wireguard.sys` NDIS data plane; zero userspace packet copy; minimal Rust service footprint) | Lower (per-packet user/kernel ring copy + Go runtime GC/crypto in userspace) |
| **Maintenance & Build Chain** | High friction: Go + CGO + MinGW-w64 (`build.bat`) to build `tunnel.dll`, plus still needs `wireguard.dll` FFI for stats (`Driver.cs`) | **Clean**: Pure Rust workspace + MSVC; drop-in signed `wireguard.dll` updates from `download.wireguard.com/wireguard-nt/` | Moderate-high: Go toolchain + CGO/`wintun.dll`, plus reimplementing Windows service/IP/route/DNS/WFP anyway |
| **Microsoft Store Risk (10.2.4)** | **High**: Installs custom NT service (`WireGuardTunnel$*`) + WHCP-signed `wireguard.sys` + third-party Go DLL | **High (manageable with 10.2.9)**: Installs custom NT service + WHCP-signed `wireguard.sys`; single clean Rust service binary | **High**: Still requires NT service + WHCP-signed `wintun.sys` (no Store advantage over Route B) |
| **Trademark Limits** | **Conflict risk**: Hardcodes `WireGuardTunnel$` service names, `"WireGuard"` adapter type, and `"WireGuard"` WFP provider/sublayer names unless forked/patched | **Clean**: Uses `"HoneyShield"` adapter `TunnelType`, `HoneyShieldService` NT service, and `"HoneyShield VPN"` WFP provider/sublayer; fair-use attribution only | **Clean** if service/adapter names are branded `"HoneyShield"`, fair-use attribution only |

---

## 4. Justification for Deviating from `embeddable-dll-service` (Route A → Route B)

While `wireguard.com/embedding/` recommends `embeddable-dll-service` (`tunnel.dll`) for generic embedding, **Route A has concrete architectural, branding, and product blockers for HoneyShield VPN:**

1. **Hardcoded WireGuard Branding & Naming (`tunnel/service.go`, `tunnel/firewall/blocker.go`):**
   - `tunnel.Run` derives `WireGuardTunnel$<name>` via `conf.ServiceNameOfTunnel`, passes `"WireGuard"` as `TunnelType` to `WireGuardCreateAdapter`, and registers WFP provider/sublayer names `"WireGuard"` / `"WireGuard provider"` / `"WireGuard filters"`. Under WireGuard's Trademark Policy, shipping a Store product branded HoneyShield with `"WireGuard"` service/adapter/firewall identities risks trademark confusion unless we fork and maintain a patched Go build.
2. **Opaque Service Ownership & Disk Config Requirement (`embeddable-dll-service/main.go`):**
   - `WireGuardTunnelService(LPCWSTR confFile)` takes over `svc.Run` directly and requires a plaintext `.conf` file path on disk. It provides no structured IPC channel for our UI—even WireGuard's own `csharp/TunnelDll/Driver.cs` sample must still load `wireguard.dll` directly to read `RxBytes`, `TxBytes`, and `LastHandshake`.
3. **Inflexible Firewall & Future Feature Blockers:**
   - `tunnel/firewall` only activates a dynamic WFP kill-switch when a single peer has `0.0.0.0/0` or `::/0` (`doNotRestrict = false` in `tunnel/addressconfig.go`) and tears down completely on disconnect. It cannot support a standalone **persistent kill-switch** (blocking traffic while disconnected or across boot), custom DNS-leak controls, or authenticated Named Pipe IPC without forking `wireguard-windows`.
4. **Extra Toolchain Complexity Without Eliminating `wireguard.dll`:**
   - Building `tunnel.dll` requires Go + CGO + MinGW-w64 (`embeddable-dll-service/build.bat`) *and* still bundles `wireguard.dll`. Calling `wireguard.dll` directly from our Rust service eliminates the Go/MinGW runtime entirely.

### How `HoneyShieldService` (Rust) Safely Replaces `tunnel.dll`'s Logic

| Subsystem in `tunnel.dll` | HoneyShield Rust `LocalSystem` Service Replacement | Safety & Crash-Recovery Guarantees |
|---|---|---|
| **Firewall (`tunnel/firewall`)** | `fwpuclnt.dll` (`FwpmEngineOpen0`, `FwpmProviderAdd0`, `FwpmSubLayerAdd0`, `FwpmFilterAdd0`) | Uses `FWPM_SESSION_FLAG_DYNAMIC` for active-tunnel kill-switch (kernel BFE removes all filters immediately on service stop/crash). Optional persistent mode uses `FWPM_SESSION_FLAG_NONE` with a deterministic provider/sublayer GUID so the service reconciles or removes rules cleanly on startup/disable. Permits loopback (`127.0.0.0/8`, `::1/128`), DHCP/NDP, service `ALE_APP_ID` + `ALE_USER_ID` (`SECURITY_DESCRIPTOR`), and tunnel LUID; blocks port 53 outside tunnel + all non-tunnel traffic at weight 0. |
| **IP / MTU / Routes (`tunnel/addressconfig.go`)** | `iphlpapi.dll` (`CreateUnicastIpAddressEntry`, `GetIpInterfaceEntry`/`SetIpInterfaceEntry`, `CreateIpForwardEntry2`) | Sets `UseAutomaticMetric = 0`, `Metric = 0`, `RouterDiscoveryBehavior = Disabled`, `DadTransmits = 0`, and `NlMtu`. Cleans stale duplicate IPs on disconnected interfaces before retrying. Skips IPv6 routes when the tunnel config has no IPv6 interface address. All routes/IPs are bound to the `WireGuardNT` adapter LUID, so closing/crashing the adapter deletes them automatically. Also watches physical NIC changes (`NotifyIpInterfaceChange`) for roaming resilience. |
| **DNS (`tunnel/winipcfg/luid.go`)** | `iphlpapi.dll` `SetInterfaceDnsSettings` (`DNS_INTERFACE_SETTINGS` with `DNS_SETTING_NAMESERVER = 0x0002`, `DNS_SETTING_SEARCHLIST = 0x0004`, plus `DNS_SETTING_IPV6 = 0x0001` for v6) | **Verified SDK Pitfall Caught in Spike:** In `netioapi.h`, `DNS_SETTING_IPV6` is `0x0001` and `DNS_SETTING_NAMESERVER` is `0x0002` (not `0x0001`). Prompt 2 will use the official `windows` crate `DNS_SETTING_NAMESERVER` constant (`0x0002`), include the `< Win10 1809` registry + `dnscache` `SERVICE_CONTROL_PARAMCHANGE` fallback, and verify `Get-DnsClientServerAddress` + WFP port-53 block against non-tunnel DNS. |
| **Logging & Stats (`ringlogger`)** | `WireGuardSetLogger` + `WireGuardSetAdapterLogging` + `WireGuardGetConfiguration` | Streams redacted driver logs and `RxBytes`/`TxBytes`/`LastHandshake` telemetry over authenticated Named Pipe IPC; **never** logs private keys, preshared keys, or raw configs. |

---

## 5. Licensing, Attributions & WHCP Driver Signing Evidence

### 5.1 License Compatibility Summary
- **HoneyShield App & Service Code:** Must use a permissive OSI license such as **MIT** or **Apache-2.0** (not copyleft GPLv3, which conflicts with the Prebuilt Binaries License's anti-modification and Permitted-API distribution restrictions).
- **`wireguard.dll` (from `wireguard-nt-1.1.zip`):** Licensed under WireGuard LLC's **Prebuilt Binaries License** (`LICENSE.txt` inside the ZIP).
  - *Permitted:* Redistributing `wireguard.dll` alongside HoneyShield provided HoneyShield calls it **exclusively** via the `wireguard.h` API ("Permitted API").
  - *Prohibited:* Reverse-engineering, modifying, redistributing standalone, or using WireGuard LLC / WireGuard project names to endorse or promote HoneyShield without written permission.
  - *Note on `wireguard-nt` source repo:* `COPYING` in `git.zx2c4.com/wireguard-nt` is **GPLv2**, which applies if you compile `wireguard.sys`/`wireguard.dll` yourself (and you couldn't WHCP-sign it without HLK + EV cert anyway). Using the official prebuilt `wireguard.dll` from `download.wireguard.com/wireguard-nt/` avoids GPLv2 contamination of HoneyShield and avoids driver signing costs.
- **`wintun.dll` (from `wintun-0.14.1.zip`):** Identical structure — source is **GPLv2**, prebuilt signed DLL is under WireGuard LLC's **Prebuilt Binaries License** (`wintun.h` Permitted API). Not needed for Route B.
- **Trademark Compliance (`wireguard.com/trademark-policy/`):**
  - Do **not** use "WireGuard" or the WireGuard logo in HoneyShield's app name, logo, package ID, or marketing claims of endorsement.
  - Fair-use factual attribution is permitted (e.g., *"Powered by WireGuardNT"* / protocol compatibility statement) when accompanied by the required trademark acknowledgment and link to `https://www.wireguard.com/`.

### 5.2 Authenticode & WHCP Evidence (Verified Locally)
Inspected the downloaded official binaries in scratch storage using `Get-AuthenticodeSignature` and binary string scan:
- **`wireguard-nt-1.1\wireguard-nt\bin\amd64\wireguard.dll`** (`1,352,800` bytes):
  - **Authenticode Status:** `Valid` (`Signature verified.`)
  - **Signer:** `CN=WireGuard LLC, O=WireGuard LLC, S=Colorado, C=US` (Issuer: `Sectigo Public Code Signing CA EV R36`, valid `2026-03-30` to `2027-03-31`, timestamped by DigiCert Trusted G4 TimeStamping).
  - **Embedded Kernel Driver:** Contains `wireguard.sys` signed with **`Microsoft Windows Hardware Compatibility`** (WHCP), verified both by binary inspection and by live Windows 11 driver installation during Test 1 (`[wg-nt:INFO] Installing driver 1.1` without Test Signing enabled).
- **`wintun-0.14.1\wintun\bin\amd64\wintun.dll`** (`427,552` bytes):
  - **Authenticode Status:** `Valid` (`Signature verified.`), signed by `WireGuard LLC` (DigiCert EV Code Signing CA), also embedding WHCP-signed `wintun.sys`.

### 5.3 Required Attributions (`THIRD_PARTY_NOTICES.md` & About Screen)
Include verbatim in HoneyShield's repository, installer/about UI, and Store package:
1. Full `LICENSE.txt` (Prebuilt Binaries License) from `wireguard-nt-1.1.zip`, noting `wireguard.dll` is Copyright © 2018–2026 WireGuard LLC and used unmodified via `wireguard.h`.
2. Required WireGuard trademark acknowledgment:
   > *"WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld (https://www.wireguard.com/). HoneyShield VPN is an independent open-source project and is not affiliated with, sponsored by, or endorsed by WireGuard LLC.*

---

## 6. Microsoft Store Policy 10.2.4, `localSystemServices`, and Packaging Strategy

### 6.1 Policy Constraints Verified from `learn.microsoft.com`
- **Microsoft Store Policy 10.2.4:**
  > *"Your product may depend on non-integrated software (such as another product, module, or service) to deliver its primary functionality if you disclose the dependency at the beginning of the description in metadata. Generally, dependency on non-Microsoft provided drivers or NT services is not allowed but may be considered case by case for WHCP certified drivers. If your product has a dependency on non-Microsoft provided driver(s) or NT service(s), you must disclose that dependency to Microsoft in the certification notes in Microsoft Partner Center."*
- **MSIX `localSystemServices` Restricted Capability (`app-capability-declarations`):**
  > Declaring `<desktop6:Service StartAccount="localSystem">` in an MSIX manifest requires both `packagedServices` and the **restricted capability `localSystemServices`**. Microsoft's official documentation explicitly states it does not recommend declaring `localSystemServices` for Store apps and that *"in most cases, the use of this capability won't be approved."*
- **Microsoft Store Policy 10.2.9 (Win32 `.msi` / `.exe` Submission):**
  > Allows non-gaming apps to submit an immutable, versioned HTTPS download URL to a standalone `.msi` or `.exe` installer supporting silent install (UAC elevation allowed), provided **the installer and all PE files** are signed by a code-signing certificate chaining to a CA in the **Microsoft Trusted Root Program**.

### 6.2 Packaging Verdict: MSIX vs Win32 `.msi`/`.exe` (10.2.9)
- **MSIX (`desktop6:Service` + `localSystemServices`):** **Very High Rejection Risk.** Hits *two* separate Store manual gates: restricted capability approval (`localSystemServices`) *plus* Policy `10.2.4` (WHCP driver + NT service). Additionally, MSIX virtualization/AppContainer boundaries complicate driver extraction and elevation workflows.
- **Win32 `.msi` (WiX Toolset) or `.exe` Installer via Policy 10.2.9 (Recommended Store Route):**
  - Avoids the MSIX `localSystemServices` restricted-capability block and cleanly installs `HoneyShieldService` (`LocalSystem`, `SERVICE_SID_TYPE_UNRESTRICTED`) during MSI elevation (silent `/quiet` supported for Store).
  - **Still subject to Policy 10.2.4:** Must include the upfront Store description disclosure and Partner Center Certification Notes requesting the case-by-case WHCP-driver (`wireguard.sys`) and VPN NT-service exception.
  - **Hard Requirement for 10.2.9:** Riazul/publisher must code-sign all HoneyShield-authored binaries (`.msi`/`.exe`, UI, service) with a Trusted-Root CA certificate (e.g., DigiCert/Sectigo/Azure Trusted Signing—`wireguard.dll` is already signed by WireGuard LLC).
- **Contingency if Store Rejects 10.2.4:** Microsoft retains discretion on 10.2.4 exceptions for third-party VPN NT services. If Partner Center rejects the exception even with WHCP evidence, the identical signed `.msi`/`.exe` distributes directly via GitHub Releases and `winget` with zero architectural rework.

### 6.3 Store Description Disclosure Draft (Beginning of Metadata)
> **System Dependency Notice:** HoneyShield VPN installs a local Windows background service (`HoneyShieldService`) and bundles the Microsoft WHCP-signed WireGuardNT virtual network adapter driver (`wireguard.dll` / `wireguard.sys` by WireGuard LLC) to establish encrypted WireGuard-compatible VPN tunnels and manage Windows Filtering Platform (WFP) kill-switch rules. Administrator approval (UAC) is required once during installation/uninstallation.

### 6.4 Partner Center "Notes for Certification" Draft
> **Policy 10.2.4 Dependency Disclosure (VPN Service & WHCP-Certified Driver):**  
> HoneyShield VPN is a free, open-source WireGuard-compatible VPN client. To create Layer-3 virtual network interfaces, configure IP routing/DNS, and enforce Windows Filtering Platform (WFP) kill-switch protection without prompting end users for UAC on every connection, the installer registers a single Windows NT service (`HoneyShieldService`, running under `LocalSystem` with `SERVICE_SID_TYPE_UNRESTRICTED`) and distributes the unmodified, officially signed `wireguard.dll` (`WireGuardNT` v1.1, signed by WireGuard LLC), which installs the Microsoft Windows Hardware Compatibility Program (WHCP)-certified `wireguard.sys` kernel driver.  
>  
> **Verification Steps for Reviewers:**  
> 1. During silent installation (`/quiet`), UAC elevation installs `HoneyShieldService` and places `wireguard.dll` in the application directory.  
> 2. Import any valid WireGuard `.conf` profile (or use the test profile provided separately if required) and click Connect; the service creates a temporary `HoneyShield` virtual adapter, establishes the tunnel, and cleanly removes the adapter, routes, and dynamic WFP rules upon Disconnect or Uninstall.  
> 3. Uninstallation cleanly stops/deletes `HoneyShieldService` and removes all application files.

---

## 7. Live Spike Test Results (Redacted)

Executed in an elevated Administrator PowerShell session via `run-spike-tests.ps1` using a user-supplied test `.conf` outside the repository (`[redacted path]`; contents and keys never logged or committed; peer endpoint redacted to `[redacted]:51820`).

### 7.1 Tunnel Lifecycle, Clean Disconnect & Forced Kill Summary

| Stage | Public IP (`api.ipify.org`) | `HoneyShieldSpike` Adapter | Default Route (`0.0.0.0/0`) | Outcome |
|---|---|---|---|---|
| **Baseline Before** | `[redacted]` | `<none>` | `Ethernet (ifIndex 2) -> 192.168.0.1` | Clean baseline |
| **Test 1: Tunnel Up** | **`[redacted]`** | `Up` (`ifIndex 32`, `LUID 0x0035008001000000`) | `HoneyShieldSpike (ifIndex 32, metric 0)` + `Ethernet` | Handshake in `0.25s`, `TxBytes=3204`, `RxBytes=3036` |
| **Test 1: Clean Disconnect** | **`[redacted]`** | `<none>` | `Ethernet (ifIndex 2) -> 192.168.0.1` | Adapter, routes, dynamic WFP removed cleanly |
| **Test 2: Pre-Kill Tunnel Up** | **`[redacted]`** | `Up` (`ifIndex 32`, `LUID 0x0035008001000000`) | `HoneyShieldSpike (ifIndex 32, metric 0)` + `Ethernet` | Handshake in `0.25s`, `TxBytes=4468`, `RxBytes=5964` |
| **Test 2: After `Stop-Process -Force` (PID 24044)** | **`[redacted]`** | `<none>` | `Ethernet (ifIndex 2) -> 192.168.0.1` | Kernel destroyed adapter & dynamic WFP session on process death |
| **Final Post-Cleanup (`finally`)** | `[redacted]` (ISP dynamic) | `<none>` | `Ethernet (ifIndex 2) -> 192.168.0.1` | Internet & DNS (`192.168.0.1` on Ethernet) intact |

Redacted Test 1 / Test 2 WireGuardNT driver excerpt:
```text
Parsed config (redacted): 1 interface addr(s), 1 DNS server(s), 1 peer(s)
  Peer[0]: endpoint=[redacted]:51820, allowed_ips=2
Adapter created! WireGuardNT driver v1.1
Adapter LUID: 0x0035008001000000
WFP dynamic kill-switch active for LUID 0x0035008001000000
Adapter state set to UP
IP, routes, metric=0, MTU=1420, and DNS configured.
HANDSHAKE SUCCEEDED in 0.25s! TxBytes=788, RxBytes=92
Post-traffic counters: TxBytes=3204, RxBytes=3036
[wg-nt:INFO] Installing driver 1.1
[wg-nt:INFO] Interface up
[wg-nt:INFO] Receiving handshake response from peer 1 ([redacted]:51820)
[wg-nt:INFO] Keypair 1 created for peer 1
```

### 7.2 Engineering Issues Caught During Spike (Must Address in Prompt 2)
1. **Immediate post-handshake TLS race (`curl exit 35`):** In Test 1, running `curl.exe` ~250ms after bringing the interface up failed with `curl exit 35` while Windows NLA/route state settled, whereas ~7s later in `DURING_TEST1_TUNNEL_UP` and in Test 2 it returned the VPN exit IP (`[redacted]`). **Prompt 2 fix:** Wait for unicast IP DAD (`IpDadStatePreferred`) + route propagation / tunnel probe before transitioning IPC state to `Connected`.
2. **DNS flag constant (`0x0001` vs `0x0002`):** In `DURING_TEST1_TUNNEL_UP`, `Get-DnsClientServerAddress` did not list a DNS server on `HoneyShieldSpike` because the throwaway spike defined `DNS_SETTING_NAMESERVER = 0x1` instead of `0x2` (`netioapi.h` line 3176: `DNS_SETTING_IPV6 = 0x0001`, `DNS_SETTING_NAMESERVER = 0x0002`). **Prompt 2 fix:** Use the official `windows` crate constant (`DNS_SETTING_NAMESERVER = 0x0002`), verify `Get-DnsClientServerAddress` shows the tunnel DNS server, and block non-tunnel port 53 in WFP.

### 7.3 Kill-Switch Feasibility & Boot-Time Behavior
- **Live Test 3 Result:** With no tunnel up, opening a dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) permitting loopback and blocking all IPv4/IPv6 `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` at weight 0 blocked `curl.exe` (`<curl exit 7>`). Closing the WFP session immediately restored outbound connectivity (`[redacted]`, `ExitCode: 0`).
- **Boot-Time Behavior Analysis:**
  - **Dynamic WFP (`FWPM_SESSION_FLAG_DYNAMIC`):** Automatically disappears if the service crashes or reboots. Protects only while `HoneyShieldService` is running (safe against permanent bricking on crash/uninstall, leaves a brief pre-service boot window).
  - **Persistent Boot-Time Kill-Switch (`FWPM_SESSION_FLAG_NONE`):** Filters persist in BFE across reboots and block traffic *before* `HoneyShieldService` starts (`Nsi`/`TcpIp` + BFE boot ordering). **Risk:** If the app crashes, is disabled, or is uninstalled improperly without removing persistent filters, the user's internet stays dead until filters are deleted. **Prompt 2 design:** Default to dynamic WFP during active/reconnecting sessions, and only enable persistent boot-time WFP as an explicit opt-in ("Strict / Boot-Time Kill Switch") backed by a startup reconciliation check and an uninstaller cleanup step.
  - **Boot SCM Deadlock Note:** Per `wireguard-windows/tunnel/service.go`, if `HoneyShieldService` auto-starts at boot while SCM is locked, `WireGuardCreateAdapter` installs/starts the kernel driver service—so the service must report `SERVICE_RUNNING` or delay adapter creation/retry on `StartedAtBoot()` to avoid SCM deadlock.

---

## 8. Windows Per-App Split-Tunneling Feasibility Verdict

| Approach | Mode | Verdict | Honest Technical Reality |
|---|---|---|---|
| **Subnet / Route Split (`AllowedIPs` + `CreateIpForwardEntry2`)** | Exclude/Include CIDRs (e.g., LAN `192.168.0.0/16`) | **Reliable** | Native to WireGuard + Windows routing table. Zero kernel code needed; zero Store impact. |
| **User-Mode WFP `FWPM_CONDITION_ALE_APP_ID`** | Per-app Block / Allow (proven in **Test 4**: blocked `curl.exe` -> `exit 7`, restored on removal) | **Reliable for Blocking Only** | Can block an app from internet when VPN is off or force-block an app, **but CANNOT redirect an app to a different interface/gateway**. |
| **WFP Kernel Callout Driver (`FWPM_LAYER_ALE_BIND_REDIRECT_V4` / `CONNECT_REDIRECT_V4`)** | Per-app Exclude / Include (like Mullvad's `mullvad-split-tunnel.sys`) | **Works for most TCP/UDP, High Cost & Risk** | Requires building & maintaining a WDK `.sys` driver, EV cert + Microsoft HLK/attestation signing, and worsens Store 10.2.4 rejection risk. Still leaks/routes DNS for excluded apps through tunnel (`dnscache` runs in `svchost`), breaks on Java/.NET/anti-cheat/UWP edge cases, and conflicts with third-party security/VPN callout drivers. |
| **Local SOCKS5/HTTP Proxy** | Per-app proxy env/settings | **Hacky / Partial** | Only works for proxy-aware TCP apps; misses UDP, ICMP, raw sockets, and most games/system tools. |
| **DLL Injection / Winsock `bind()`/`IP_UNICAST_IF` Hooking** | User-mode API hooking | **Hacky / Unacceptable** | Breaks Protected Process Light (PPL), UWP/Store apps, and anti-cheat; triggers AV/EDR malware alerts. |
| **Pure User-Mode Per-App Interface Routing (no callout driver, no proxy)** | User-mode Win32/WFP only | **Impossible** | Windows provides no user-mode WFP action or socket API to rebind another process's arbitrary TCP/UDP sockets to a non-default interface. |

**Recommendation for v1:** Ship **subnet/route split-tunneling (`AllowedIPs` + LAN bypass)** in v1 without adding a custom kernel callout driver. Defer per-app split-tunneling until/unless the project accepts maintaining a separate HLK-signed WFP callout driver (and non-Store distribution if needed).

---

## 9. Open Risks Summary

1. **Microsoft Store Policy 10.2.4 Rejection Risk:** Even with WHCP-signed `wireguard.sys` and Policy 10.2.9 `.msi`/`.exe` submission, Microsoft grants 10.2.4 NT-service/driver exceptions manually case by case.
2. **Code-Signing Certificate Requirement (10.2.9):** Publishing a Store `.msi`/`.exe` requires a Trusted-Root CA code-signing certificate for all HoneyShield PE binaries and the installer.
3. **Persistent Kill-Switch Bricking Risk:** Any persistent (`FWPM_SESSION_FLAG_NONE`) WFP filters must be cleanly removed by the service on disable and by MSI custom action on uninstall.
4. **Windows IPv6 / DNS Leak Edge Cases:** IPv4-only VPN configs on dual-stack Windows hosts can leak IPv6 or Ethernet DNS unless WFP blocks non-tunnel IPv6 and non-tunnel UDP/TCP port 53 (and disables/overrides `dnscache` smart multi-homed name resolution).

---

## 10. Exact Architecture for Prompt 2

### 10.1 Workspace & Crate Structure
```text
honeyshield/
├── Cargo.toml                  # Workspace root (MIT/Apache-2.0)
├── crates/
│   ├── honeyshield-core/       # Config parser/validator, redaction, zeroize, keygen, IPC schema
│   ├── honeyshield-service/    # Privileged LocalSystem Windows service + WireGuardNT + WFP + netioapi
│   └── honeyshield-ui/         # Unprivileged desktop UI (Tauri v2 or WinUI/egui) -> Named Pipe client
├── third_party/
│   └── wireguard-nt/           # Unmodified wireguard.dll (amd64/arm64) + wireguard.h + LICENSE.txt
└── docs/
    ├── SPIKE-REPORT.md
    └── THIRD_PARTY_NOTICES.md
```

### 10.2 Component Responsibilities
1. **`honeyshield-core` (Shared Library):**
   - Strict WireGuard `.conf` parser/serializer with `zeroize::ZeroizeOnDrop` for private/preshared keys.
   - Redaction helper (`RedactConfig`) ensuring keys/full configs never hit logs, crash dumps, or IPC telemetry.
   - X25519 keypair generation (`x25519-dalek` or `rand` + clamping).
   - Shared versioned IPC message types (`Connect`, `Disconnect`, `GetStatus`, `SetKillSwitch`, `StreamLogs`).
2. **`honeyshield-service` (`LocalSystem` NT Service — `HoneyShieldService`):**
   - Registered as `SERVICE_WIN32_OWN_PROCESS`, `SERVICE_SID_TYPE_UNRESTRICTED`, dependencies `Nsi`, `TcpIp`, `BFE`.
   - Loads `wireguard.dll` from its own executable directory (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR`) and creates adapter `L"HoneyShield"` (`TunnelType = L"HoneyShield"`).
   - Resolves peer endpoints before enabling restrictive routes/WFP; brings up `WireGuardNT` adapter, configures unicast IP, metric `0`, MTU, `AllowedIPs` routes, and `SetInterfaceDnsSettings` (`DNS_SETTING_NAMESERVER = 0x0002`, `DNS_SETTING_SEARCHLIST = 0x0004`, `DNS_SETTING_IPV6 = 0x0001`).
   - Waits for DAD (`IpDadStatePreferred`) + verifies connectivity before reporting `Connected`.
   - Manages WFP kill-switch (`FWPM_SESSION_FLAG_DYNAMIC` default; optional persistent boot-time sublayer with startup/uninstall cleanup) and blocks non-tunnel port 53 + non-tunnel IPv6 on IPv4-only tunnels.
   - Zeroizes active key buffers immediately after `WireGuardSetConfiguration`.
   - Stores saved profiles encrypted at rest under `SYSTEM`-only ACL (`%ProgramData%\HoneyShield\profiles`, or per-user DPAPI encrypted blobs passed transiently over IPC so keys stay encrypted when idle).
3. **`honeyshield-ui` (Unprivileged User-Session App):**
   - Runs as normal logged-in standard user (no elevation/UAC after install).
   - Holds zero raw driver handles, zero WFP permissions, and zero admin privileges; acts purely as an authenticated Named Pipe client.

### 10.3 Named Pipe IPC Design (`\\.\pipe\HoneyShieldService`)
- **Security / ACL:** Created by `HoneyShieldService` with `FILE_FLAG_FIRST_PIPE_INSTANCE` and an explicit Windows `SECURITY_DESCRIPTOR` DACL:
  - `LocalSystem` (`SY`): `GENERIC_ALL`
  - `Built-in Administrators` (`BA`): `GENERIC_ALL`
  - `Authenticated Users` (`AU`) or `Interactive` (`IU`): `GENERIC_READ | GENERIC_WRITE` (with `FILE_CREATE_PIPE_INSTANCE` denied so unprivileged processes cannot squat/hijack the pipe name).
  - Verify client impersonation / session (`GetNamedPipeClientProcessId` / `ProcessIdToSessionId`) if needed for multi-user isolation.
- **Framing & Protocol:** Length-prefixed (`u32` LE, max 64 KiB) UTF-8 JSON (or `serde` structs) over overlapped duplex Named Pipe:
  - **Requests:** `Connect { profile_id | transient_config }`, `Disconnect`, `GetStatus`, `SetKillSwitch { mode: Off | Dynamic | StrictBoot }`, `SubscribeEvents`.
  - **Responses / Events:** `StateChanged { Disconnected | Connecting | Connected | Disconnecting | Error }`, `Stats { rx_bytes, tx_bytes, last_handshake_utc, tunnel_ipv4, adapter_luid }`, `LogLine` (pre-redacted by service).
  - **Security Invariant:** The service **never** returns private keys or preshared keys over IPC.

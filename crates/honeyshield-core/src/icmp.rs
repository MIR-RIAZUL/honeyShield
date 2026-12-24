use honeyshield_shared::PingProbeResult;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtuProbeResult {
    pub reachable: bool,
    pub path_mtu: Option<u32>,
    pub max_payload_bytes: Option<u32>,
    pub wireguard_1420_ok: bool,
    pub note: String,
}

#[cfg(windows)]
fn resolve_ipv4_target(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    } else {
        (host.trim(), 0u16)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| {
                it.find_map(|sa| match sa.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
            })
    }
}

#[cfg(windows)]
mod win_icmp {
    use std::ffi::c_void;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    pub const IP_FLAG_DF: u8 = 0x02;
    pub const IP_SUCCESS: u32 = 0;
    pub const IP_PACKET_TOO_BIG: u32 = 11009;

    #[repr(C)]
    pub struct IpOptionInformation {
        pub ttl: u8,
        pub tos: u8,
        pub flags: u8,
        pub options_size: u8,
        pub options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    type IcmpCreateFileFn = unsafe extern "system" fn() -> HANDLE;
    type IcmpCloseHandleFn = unsafe extern "system" fn(HANDLE) -> i32;
    type IcmpSendEchoFn = unsafe extern "system" fn(
        icmp_handle: HANDLE,
        destination_address: u32,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;

    pub fn send_single_echo(
        v4: Ipv4Addr,
        payload: &[u8],
        dont_fragment: bool,
        timeout_ms: u32,
    ) -> Result<(u32, u32), String> {
        unsafe {
            let dll_w: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
            let hmod = LoadLibraryW(dll_w.as_ptr());
            if hmod.is_null() {
                return Err("Failed loading iphlpapi.dll.".to_string());
            }
            let create_fn = GetProcAddress(hmod, c"IcmpCreateFile".as_ptr().cast::<u8>());
            let close_fn = GetProcAddress(hmod, c"IcmpCloseHandle".as_ptr().cast::<u8>());
            let send_fn = GetProcAddress(hmod, c"IcmpSendEcho".as_ptr().cast::<u8>());
            let (Some(p_create), Some(p_close), Some(p_send)) = (create_fn, close_fn, send_fn)
            else {
                FreeLibrary(hmod);
                return Err("ICMP APIs unavailable.".to_string());
            };
            let icmp_create: IcmpCreateFileFn = std::mem::transmute(p_create);
            let icmp_close: IcmpCloseHandleFn = std::mem::transmute(p_close);
            let icmp_send: IcmpSendEchoFn = std::mem::transmute(p_send);

            let handle = icmp_create();
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                FreeLibrary(hmod);
                return Err("IcmpCreateFile failed.".to_string());
            }

            let dest_addr = u32::from_ne_bytes(v4.octets());
            let mut reply_buf =
                vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload.len() + 64];
            let opts = IpOptionInformation {
                ttl: 64,
                tos: 0,
                flags: if dont_fragment { IP_FLAG_DF } else { 0 },
                options_size: 0,
                options_data: std::ptr::null_mut(),
            };
            let opts_ptr = if dont_fragment {
                &opts as *const IpOptionInformation
            } else {
                std::ptr::null()
            };

            let count_rep = icmp_send(
                handle,
                dest_addr,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                opts_ptr,
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_buf.len() as u32,
                timeout_ms,
            );

            let out = if count_rep > 0 {
                let rep = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
                Ok((rep.status, rep.round_trip_time))
            } else {
                Err("ICMP timeout".to_string())
            };

            icmp_close(handle);
            FreeLibrary(hmod);
            out
        }
    }
}

/// Probes an IPv4 host or hostname using Windows `IcmpSendEcho` (`iphlpapi.dll`),
/// measuring average RTT (ms), jitter (mean absolute consecutive delta ms), and packet loss (%).
#[cfg(windows)]
pub fn probe_icmp_host(host: &str, count: u32, timeout_ms: u32) -> PingProbeResult {
    let Some(v4) = resolve_ipv4_target(host) else {
        return PingProbeResult {
            reachable: false,
            avg_ms: None,
            jitter_ms: None,
            loss_pct: 100.0,
            sent: 0,
            received: 0,
            note: "No IPv4 address resolved for probe target.".to_string(),
        };
    };

    let payload = *b"HoneyShieldEcho!";
    let mut rtts: Vec<f64> = Vec::new();
    let probes = count.clamp(1, 10);
    for idx in 0..probes {
        if let Ok((win_icmp::IP_SUCCESS, rtt)) =
            win_icmp::send_single_echo(v4, &payload, false, timeout_ms)
        {
            rtts.push(rtt as f64);
        }
        // Space consecutive probes cleanly so upstream VPN DNS/routers with ICMP rate limits
        // do not drop back-to-back burst echoes and skew packet loss upward.
        if idx + 1 < probes && timeout_ms >= 350 {
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
    }
    compute_probe_stats(probes, &rtts)
}

/// Measures Path MTU over the active route using Windows `IcmpSendEcho` with `IP_FLAG_DF`.
#[cfg(windows)]
pub fn probe_path_mtu(host: &str, timeout_ms: u32) -> MtuProbeResult {
    let Some(v4) = resolve_ipv4_target(host) else {
        return MtuProbeResult {
            reachable: false,
            path_mtu: None,
            max_payload_bytes: None,
            wireguard_1420_ok: false,
            note: "No IPv4 address resolved for MTU probe.".to_string(),
        };
    };

    // Payload + 20 IPv4 + 8 ICMP = IP MTU (1392 -> 1420 WireGuard standard MTU).
    const PAYLOADS: &[usize] = &[1472, 1452, 1412, 1392, 1372, 1332, 1252];
    let mut saw_too_big = false;
    for &sz in PAYLOADS {
        let buf = vec![b'H'; sz];
        match win_icmp::send_single_echo(v4, &buf, true, timeout_ms) {
            Ok((win_icmp::IP_SUCCESS, _rtt)) => {
                let pmtu = (sz as u32) + 28;
                return MtuProbeResult {
                    reachable: true,
                    path_mtu: Some(pmtu),
                    max_payload_bytes: Some(sz as u32),
                    wireguard_1420_ok: pmtu >= 1420,
                    note: format!(
                        "DF probe succeeded at payload {sz} bytes (Path MTU {pmtu} bytes)."
                    ),
                };
            }
            Ok((win_icmp::IP_PACKET_TOO_BIG, _)) => {
                saw_too_big = true;
            }
            _ => {}
        }
    }

    MtuProbeResult {
        reachable: saw_too_big,
        path_mtu: None,
        max_payload_bytes: None,
        wireguard_1420_ok: false,
        note: if saw_too_big {
            "Path MTU below 1280 bytes (packet too big with DF set).".to_string()
        } else {
            "ICMP unreachable or blocked while probing Path MTU.".to_string()
        },
    }
}

#[cfg(not(windows))]
pub fn probe_path_mtu(_host: &str, _timeout_ms: u32) -> MtuProbeResult {
    MtuProbeResult {
        reachable: false,
        path_mtu: None,
        max_payload_bytes: None,
        wireguard_1420_ok: false,
        note: "MTU probing is Windows-only.".to_string(),
    }
}

#[cfg(not(windows))]
pub fn probe_icmp_host(_host: &str, _count: u32, _timeout_ms: u32) -> PingProbeResult {
    PingProbeResult {
        reachable: false,
        avg_ms: None,
        jitter_ms: None,
        loss_pct: 100.0,
        sent: 0,
        received: 0,
        note: "ICMP probing is Windows-only.".to_string(),
    }
}

pub fn compute_probe_stats(sent: u32, rtts_ms: &[f64]) -> PingProbeResult {
    let received = rtts_ms.len() as u32;
    if sent == 0 || received == 0 {
        return PingProbeResult {
            reachable: false,
            avg_ms: None,
            jitter_ms: None,
            loss_pct: 100.0,
            sent,
            received: 0,
            note: "ICMP timeout (server unreachable or ICMP blocked).".to_string(),
        };
    }

    let avg = rtts_ms.iter().sum::<f64>() / rtts_ms.len() as f64;
    let jitter = if rtts_ms.len() >= 2 {
        let mut diffs = 0.0f64;
        for w in rtts_ms.windows(2) {
            diffs += (w[1] - w[0]).abs();
        }
        Some((diffs / (rtts_ms.len() - 1) as f64 * 10.0).round() / 10.0)
    } else {
        Some(0.0)
    };
    let loss_pct = (((sent - received) as f64 / sent as f64) * 100.0 * 10.0).round() / 10.0;

    PingProbeResult {
        reachable: true,
        avg_ms: Some((avg * 10.0).round() / 10.0),
        jitter_ms: jitter,
        loss_pct,
        sent,
        received,
        note: "ICMP echo probe succeeded.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_avg_jitter_and_loss_accurately() {
        let s = compute_probe_stats(4, &[20.0, 24.0, 22.0, 26.0]);
        assert!(s.reachable);
        assert_eq!(s.avg_ms, Some(23.0));
        assert_eq!(s.jitter_ms, Some(3.3));
        assert_eq!(s.loss_pct, 0.0);

        let partial = compute_probe_stats(4, &[30.0, 40.0]);
        assert_eq!(partial.loss_pct, 50.0);

        let dead = compute_probe_stats(4, &[]);
        assert!(!dead.reachable);
        assert_eq!(dead.loss_pct, 100.0);
    }
}

use honeyshield_shared::PingProbeResult;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Probes an IPv4 host or hostname using Windows `IcmpSendEcho` (`iphlpapi.dll`),
/// measuring average RTT (ms), jitter (mean absolute consecutive delta ms), and packet loss (%).
#[cfg(windows)]
pub fn probe_icmp_host(host: &str, count: u32, timeout_ms: u32) -> PingProbeResult {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    let target_v4: Option<Ipv4Addr> = if let Ok(ip) = host.trim().parse::<IpAddr>() {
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
    };

    let Some(v4) = target_v4 else {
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

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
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

    unsafe {
        let dll_w: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(dll_w.as_ptr());
        if hmod.is_null() {
            return PingProbeResult {
                reachable: false,
                avg_ms: None,
                jitter_ms: None,
                loss_pct: 100.0,
                sent: 0,
                received: 0,
                note: "Failed loading iphlpapi.dll.".to_string(),
            };
        }

        let create_fn = GetProcAddress(hmod, c"IcmpCreateFile".as_ptr().cast::<u8>());
        let close_fn = GetProcAddress(hmod, c"IcmpCloseHandle".as_ptr().cast::<u8>());
        let send_fn = GetProcAddress(hmod, c"IcmpSendEcho".as_ptr().cast::<u8>());

        let (Some(p_create), Some(p_close), Some(p_send)) = (create_fn, close_fn, send_fn) else {
            FreeLibrary(hmod);
            return PingProbeResult {
                reachable: false,
                avg_ms: None,
                jitter_ms: None,
                loss_pct: 100.0,
                sent: 0,
                received: 0,
                note: "ICMP APIs unavailable.".to_string(),
            };
        };

        let icmp_create: IcmpCreateFileFn = std::mem::transmute(p_create);
        let icmp_close: IcmpCloseHandleFn = std::mem::transmute(p_close);
        let icmp_send: IcmpSendEchoFn = std::mem::transmute(p_send);

        let handle = icmp_create();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            FreeLibrary(hmod);
            return PingProbeResult {
                reachable: false,
                avg_ms: None,
                jitter_ms: None,
                loss_pct: 100.0,
                sent: 0,
                received: 0,
                note: "IcmpCreateFile failed.".to_string(),
            };
        }

        let dest_addr = u32::from_ne_bytes(v4.octets());
        let payload = *b"HoneyShieldEcho!";
        let mut reply_buf = vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload.len() + 32];
        let mut rtts: Vec<f64> = Vec::new();
        let probes = count.clamp(1, 10);

        for _ in 0..probes {
            let count_rep = icmp_send(
                handle,
                dest_addr,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_buf.len() as u32,
                timeout_ms,
            );
            if count_rep > 0 {
                let rep = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
                if rep.status == 0 {
                    rtts.push(rep.round_trip_time as f64);
                }
            }
        }

        icmp_close(handle);
        FreeLibrary(hmod);

        compute_probe_stats(probes, &rtts)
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

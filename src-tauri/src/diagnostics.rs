use std::net::IpAddr;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use honeyshield_core::{
    list_active_adapter_dns, probe_path_mtu, query_dns_udp, scrub_known_values, DnsQueryBind,
    MtuProbeResult,
};
use honeyshield_shared::{
    ConnectionState, DiagnosticsSnapshot, IpcRequest, IpcResponse, KillSwitchMode,
    ServiceStatusSnapshot,
};
use serde::Serialize;

use crate::pipe_client;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakCheckItem {
    pub id: String,
    pub status: CheckOutcome,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakDiagnosticsReport {
    pub generated_unix: u64,
    pub service_reachable: bool,
    pub public_ip_v4: Option<String>,
    pub public_ip_v6: Option<String>,
    pub dns_resolvers_seen: Vec<String>,
    pub physical_dns_blocked: Option<bool>,
    pub handshake_age_secs: Option<u64>,
    pub kill_switch: KillSwitchMode,
    pub firewall_armed: bool,
    pub active_filters: u32,
    pub mtu_probe: MtuProbeResult,
    pub checks: Vec<LeakCheckItem>,
    pub redacted_json: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn run_hidden_curl(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("curl.exe");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed launching curl.exe: {e}"))?;
    if !out.status.success() {
        return Err(format!("curl.exe exited with code {:?}", out.status.code()));
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        return Err("Empty HTTP response.".to_string());
    }
    Ok(s)
}

fn is_non_sensitive_dns(ip_str: &str) -> bool {
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || matches!(
                        v4.octets(),
                        [1, 1, 1, 1] | [1, 0, 0, 1] | [9, 9, 9, 9] | [8, 8, 8, 8] | [8, 8, 4, 4]
                    )
            }
            IpAddr::V6(v6) => v6.is_loopback() || ((v6.octets()[0] & 0xfe) == 0xfc),
        };
    }
    false
}

pub fn run_full_leak_diagnostics() -> LeakDiagnosticsReport {
    let now = now_unix();
    let status: Option<ServiceStatusSnapshot> =
        match pipe_client::send_ipc_request(&IpcRequest::GetStatus) {
            Ok(IpcResponse::Status(s)) => Some(*s),
            _ => None,
        };
    let diag: Option<DiagnosticsSnapshot> =
        match pipe_client::send_ipc_request(&IpcRequest::Diagnostics) {
            Ok(IpcResponse::Diagnostics(d)) => Some(d),
            _ => None,
        };
    let service_reachable = status.is_some();

    let public_ip_v4 =
        run_hidden_curl(&["-4", "-s", "--max-time", "5", "https://api.ipify.org"]).ok();
    let public_ip_v6 =
        run_hidden_curl(&["-6", "-s", "--max-time", "3", "https://api64.ipify.org"]).ok();

    let adapters = list_active_adapter_dns().unwrap_or_default();
    let mut tunnel_dns_list: Vec<String> = Vec::new();
    let mut physical_dns_ips: Vec<IpAddr> = Vec::new();
    let mut physical_dns_targets: Vec<(IpAddr, DnsQueryBind)> = Vec::new();
    let mut physical_has_global_v6 = false;
    let mut dns_resolvers_seen: Vec<String> = Vec::new();

    for ad in &adapters {
        let is_hs = ad.friendly_name.eq_ignore_ascii_case("HoneyShield");
        let bind = DnsQueryBind {
            local_ip: ad.local_v4.map(IpAddr::V4),
            if_index: (ad.if_index != 0).then_some(ad.if_index),
        };
        for ip in &ad.dns_servers {
            let entry = format!("{}: {}", ad.friendly_name, ip);
            dns_resolvers_seen.push(entry);
            if is_hs {
                tunnel_dns_list.push(ip.to_string());
            } else {
                physical_dns_ips.push(*ip);
                physical_dns_targets.push((*ip, bind));
            }
        }
        if !is_hs && ad.has_global_ipv6 {
            physical_has_global_v6 = true;
        }
    }

    // Kernel UDP port-53 leak check against physical adapter DNS resolver(s), bound strictly
    // to each physical adapter so public resolvers (e.g. 1.1.1.1) do not route via tunnel.
    let physical_dns_blocked = if physical_dns_targets.is_empty() {
        None
    } else {
        let mut any_replied = false;
        for &(pip, ref bind) in physical_dns_targets.iter().take(2) {
            if query_dns_udp(pip, "example.com", 650, false, Some(bind)).is_ok() {
                any_replied = true;
                break;
            }
        }
        Some(!any_replied)
    };

    let connected = status
        .as_ref()
        .is_some_and(|s| s.state == ConnectionState::Connected);
    let kill_switch = status
        .as_ref()
        .map_or(KillSwitchMode::Off, |s| s.kill_switch);
    let firewall_armed = status.as_ref().is_some_and(|s| s.firewall_armed);
    let active_filters = diag.as_ref().map_or(0, |d| d.active_honeyshield_filters);

    let handshake_age_secs = status
        .as_ref()
        .and_then(|s| s.last_handshake_unix)
        .map(|hs| now.saturating_sub(hs));

    let mtu_target = status
        .as_ref()
        .and_then(|s| s.active_tunnel_dns.first().map(String::as_str))
        .unwrap_or("1.1.1.1");
    let mtu_probe = probe_path_mtu(mtu_target, 800);

    let mut checks: Vec<LeakCheckItem> = Vec::new();

    // 1. Public IP check
    checks.push(match (&public_ip_v4, firewall_armed && !connected) {
        (None, true) => LeakCheckItem {
            id: "public_ip".into(),
            status: CheckOutcome::Pass,
            summary: "Blocked while Kill Switch armed (disconnected)".into(),
            detail: "Non-tunnel HTTPS traffic is blocked by WFP as expected.".into(),
        },
        (Some(ip), true) => LeakCheckItem {
            id: "public_ip".into(),
            status: CheckOutcome::Fail,
            summary: format!("Traffic escaped while disconnected ({ip})"),
            detail: "Public IP check succeeded despite Kill Switch being armed with no tunnel up."
                .into(),
        },
        (Some(ip), false) => LeakCheckItem {
            id: "public_ip".into(),
            status: if connected {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Info
            },
            summary: ip.clone(),
            detail: if connected {
                "Public IPv4 returned through active WireGuardNT tunnel.".into()
            } else {
                "Direct ISP public IPv4 (VPN is currently disconnected).".into()
            },
        },
        (None, false) => LeakCheckItem {
            id: "public_ip".into(),
            status: CheckOutcome::Warn,
            summary: "No IPv4 internet reachability".into(),
            detail: "Could not reach https://api.ipify.org within timeout.".into(),
        },
    });

    // 2. DNS leak check
    let dns_item = if connected || firewall_armed {
        match physical_dns_blocked {
            Some(true) => LeakCheckItem {
                id: "dns_resolver".into(),
                status: CheckOutcome::Pass,
                summary: if tunnel_dns_list.is_empty() {
                    "Physical ISP/router DNS blocked by WFP".into()
                } else {
                    format!("Forced via tunnel DNS ({})", tunnel_dns_list.join(", "))
                },
                detail: "Direct UDP port-53 queries to physical NIC resolvers were blocked by HoneyShield WFP rules.".into(),
            },
            Some(false) => LeakCheckItem {
                id: "dns_resolver".into(),
                status: CheckOutcome::Fail,
                summary: "Physical DNS resolver responded outside tunnel!".into(),
                detail: "A direct UDP/53 query to a physical NIC DNS server succeeded while protection was expected.".into(),
            },
            None => LeakCheckItem {
                id: "dns_resolver".into(),
                status: if !tunnel_dns_list.is_empty() { CheckOutcome::Pass } else { CheckOutcome::Warn },
                summary: if tunnel_dns_list.is_empty() {
                    "No tunnel DNS configured".into()
                } else {
                    format!("Tunnel DNS: {}", tunnel_dns_list.join(", "))
                },
                detail: "No physical NIC DNS servers observed to test against.".into(),
            },
        }
    } else {
        LeakCheckItem {
            id: "dns_resolver".into(),
            status: CheckOutcome::Info,
            summary: if dns_resolvers_seen.is_empty() {
                "No active DNS resolvers detected".into()
            } else {
                format!(
                    "{} system resolver(s) active (VPN off)",
                    dns_resolvers_seen.len()
                )
            },
            detail: dns_resolvers_seen.join(" | "),
        }
    };
    checks.push(dns_item);

    // 3. IPv6 leak check
    let ipv6_blocked_flag = status.as_ref().is_some_and(|s| s.ipv6_blocked);
    let ipv6_item = if firewall_armed || connected {
        if ipv6_blocked_flag {
            match &public_ip_v6 {
                None => LeakCheckItem {
                    id: "ipv6_leak".into(),
                    status: CheckOutcome::Pass,
                    summary: "IPv6 blocked outside tunnel (zero leak)".into(),
                    detail: if physical_has_global_v6 {
                        "Host has a global IPv6 address on physical NIC, and WFP blocked outbound IPv6 cleanly.".into()
                    } else {
                        "Outbound non-loopback IPv6 is blocked by WFP while tunnel runs IPv4-only / BlockAll.".into()
                    },
                },
                Some(v6) => LeakCheckItem {
                    id: "ipv6_leak".into(),
                    status: CheckOutcome::Fail,
                    summary: format!("IPv6 leak detected ({v6})!"),
                    detail:
                        "IPv6 HTTP request succeeded even though non-tunnel IPv6 should be blocked."
                            .into(),
                },
            }
        } else {
            LeakCheckItem {
                id: "ipv6_leak".into(),
                status: CheckOutcome::Pass,
                summary: match &public_ip_v6 {
                    Some(v6) => format!("IPv6 routed via tunnel ({v6})"),
                    None => "IPv6 permitted inside tunnel (non-tunnel v6 blocked)".into(),
                },
                detail: "Config supports IPv6 and non-tunnel IPv6 is restricted by WFP.".into(),
            }
        }
    } else {
        LeakCheckItem {
            id: "ipv6_leak".into(),
            status: CheckOutcome::Info,
            summary: match &public_ip_v6 {
                Some(_) => "Direct ISP IPv6 active (VPN off)".into(),
                None => "No public IPv6 reachability (VPN off)".into(),
            },
            detail: "Connect or enable Kill Switch to test tunnel/WFP IPv6 isolation.".into(),
        }
    };
    checks.push(ipv6_item);

    // 4. Handshake age check
    checks.push(if !connected {
        LeakCheckItem {
            id: "handshake_age".into(),
            status: CheckOutcome::Info,
            summary: "Not connected".into(),
            detail: "WireGuard handshake timestamp appears once a tunnel session connects.".into(),
        }
    } else if let Some(age) = handshake_age_secs {
        LeakCheckItem {
            id: "handshake_age".into(),
            status: if age <= 180 {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Warn
            },
            summary: format!("{age}s ago"),
            detail: if age <= 180 {
                "WireGuard session key rotation is fresh (< 180s).".into()
            } else {
                "Handshake older than 180s; service rebind guard will refresh automatically.".into()
            },
        }
    } else {
        LeakCheckItem {
            id: "handshake_age".into(),
            status: CheckOutcome::Warn,
            summary: "No handshake timestamp reported".into(),
            detail: "Adapter connected without reported handshake timestamp.".into(),
        }
    });

    // 5. Kill Switch & WFP kernel filter state check
    let ks_status = if !service_reachable {
        LeakCheckItem {
            id: "kill_switch".into(),
            status: CheckOutcome::Warn,
            summary: "HoneyShieldService offline".into(),
            detail: "Start Privileged Service to inspect runtime WFP filter counts (StrictBoot filters persist in BFE even offline).".into(),
        }
    } else if firewall_armed && active_filters == 0 {
        LeakCheckItem {
            id: "kill_switch".into(),
            status: CheckOutcome::Fail,
            summary: format!("{kill_switch:?} armed but 0 WFP filters active!"),
            detail: "Protection state claims armed, yet kernel BFE returned 0 filters under HoneyShield's provider.".into(),
        }
    } else {
        LeakCheckItem {
            id: "kill_switch".into(),
            status: if firewall_armed {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Info
            },
            summary: format!("{kill_switch:?} ({active_filters} WFP filters)"),
            detail: if firewall_armed {
                format!("BFE reachable; firewall_armed=true with {active_filters} active HoneyShield filters.")
            } else {
                "Kill switch is Off and no tunnel is active (0 HoneyShield filters in BFE).".into()
            },
        }
    };
    checks.push(ks_status);

    // 6. Path MTU probe
    checks.push(LeakCheckItem {
        id: "mtu_probe".into(),
        status: if firewall_armed && !connected {
            CheckOutcome::Info
        } else if mtu_probe.wireguard_1420_ok {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Warn
        },
        summary: mtu_probe.path_mtu.map_or_else(
            || "Unreachable / Blocked".to_string(),
            |m| format!("{m} bytes"),
        ),
        detail: mtu_probe.note.clone(),
    });

    // Build redacted JSON report (scrubbing ALL observed public IPv4/IPv6 & non-public ISP DNS IPs!)
    let mut secret_refs: Vec<String> = Vec::new();
    if let Some(ref ip) = public_ip_v4 {
        secret_refs.push(ip.clone());
    }
    if let Some(ref ip) = public_ip_v6 {
        secret_refs.push(ip.clone());
    }
    for d in &physical_dns_ips {
        let s = d.to_string();
        if !is_non_sensitive_dns(&s) {
            secret_refs.push(s);
        }
    }
    let secret_slices: Vec<&str> = secret_refs.iter().map(String::as_str).collect();

    let raw_export = serde_json::json!({
        "generatedUnix": now,
        "serviceReachable": service_reachable,
        "publicIpV4": public_ip_v4.as_ref().map(|_| "[redacted]"),
        "publicIpV6": public_ip_v6.as_ref().map(|_| "[redacted]"),
        "dnsResolversSeen": dns_resolvers_seen
            .iter()
            .map(|e| scrub_known_values(e, &secret_slices))
            .collect::<Vec<_>>(),
        "physicalDnsBlocked": physical_dns_blocked,
        "handshakeAgeSecs": handshake_age_secs,
        "killSwitch": kill_switch,
        "firewallArmed": firewall_armed,
        "activeWfpFilters": active_filters,
        "mtuProbe": mtu_probe,
        "checks": checks
            .iter()
            .map(|c| serde_json::json!({
                "id": c.id,
                "status": c.status,
                "summary": scrub_known_values(&c.summary, &secret_slices),
                "detail": scrub_known_values(&c.detail, &secret_slices),
            }))
            .collect::<Vec<_>>(),
    });
    let redacted_json = serde_json::to_string_pretty(&raw_export).unwrap_or_default();

    LeakDiagnosticsReport {
        generated_unix: now,
        service_reachable,
        public_ip_v4,
        public_ip_v6,
        dns_resolvers_seen,
        physical_dns_blocked,
        handshake_age_secs,
        kill_switch,
        firewall_armed,
        active_filters,
        mtu_probe,
        checks,
        redacted_json,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ips_are_redacted_in_export_scrubbing() {
        assert!(is_non_sensitive_dns("9.9.9.9"));
        assert!(is_non_sensitive_dns("192.168.1.1"));
        assert!(!is_non_sensitive_dns("198.51.100.44"));

        let raw = r#"{"summary":"Traffic leaked (203.0.113.99)","dns":"Ethernet: 198.51.100.44"}"#;
        let scrubbed = scrub_known_values(raw, &["203.0.113.99", "198.51.100.44"]);
        assert!(!scrubbed.contains("203.0.113.99"));
        assert!(!scrubbed.contains("198.51.100.44"));
        assert!(scrubbed.contains("[redacted]"));
    }
}

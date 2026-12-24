use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use honeyshield_core::config::{parse_config_strict, CidrPrefix, ParsedConfig};
use honeyshield_core::{
    classify_route_target, list_active_adapter_dns, probe_icmp_host, query_dns_udp,
    redact_endpoint, DnsQueryBind, RouteTargetKind,
};
use honeyshield_shared::{
    ConnectionState, DnsBlocklistChunkEntry, DnsFilterPolicy, DnsFilterSnapshot,
    DnsFilterTestResult, DnsLeakMode, EmergencyRestoreReport, EngineErrorCode, Ipv6Mode,
    KillSwitchMode, ProtectionPolicy, ServiceStatusSnapshot, SplitAppMode, SplitRouteAction,
    SplitTunnelPolicy,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use zeroize::Zeroizing;

use crate::dns_filter_server::{DnsFilterServer, DnsUpstreamContext, DNS_FILTER_LISTEN_IP};
use crate::netconfig::{
    add_route, add_split_route, configure_interface_addresses, configure_interface_metric_mtu,
    delete_split_route, discover_physical_uplink, flush_dns_cache, interface_if_index_and_ipv4,
    is_interface_up_and_present, set_interface_dns_with_policy, wait_for_address_preferred,
    InterfaceChangeWatcher, PhysicalUplinkInfo,
};
use crate::policy::{
    default_dns_chunks_path, default_dns_filter_policy_path, default_policy_path,
    default_split_policy_path, load_dns_chunks_from_path, load_dns_filter_policy_from_path,
    load_policy_from_path, load_split_policy_from_path, save_dns_chunks_to_path,
    save_dns_filter_policy_to_path, save_policy_to_path, save_split_policy_to_path,
};
use crate::service_mgr::{emergency_restore_system, set_boot_start_enabled};
use crate::split_proxy::{SplitProxyContext, SplitProxyManager};
use crate::wfp_firewall::{ActiveTunnelWfpGuard, TunnelWfpConfig, WfpController};
use crate::wireguard_nt::{
    driver_logger_callback, filetime_to_unix_secs, push_service_log, WireGuardAdapterHandle,
    WireGuardAllowedIp, WireGuardInterface, WireGuardNt, WireGuardPeer, WIREGUARD_ADAPTER_LOG_ON,
    WIREGUARD_INTERFACE_HAS_LISTEN_PORT, WIREGUARD_INTERFACE_HAS_PRIVATE_KEY,
    WIREGUARD_INTERFACE_REPLACE_PEERS, WIREGUARD_PEER_HAS_ENDPOINT,
    WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE, WIREGUARD_PEER_HAS_PRESHARED_KEY,
    WIREGUARD_PEER_HAS_PUBLIC_KEY, WIREGUARD_PEER_REPLACE_ALLOWED_IPS,
};

pub enum SupervisorCmd {
    Connect {
        profile_id: String,
        profile_name: String,
        config_text: Zeroizing<String>,
    },
    Disconnect,
    SetPolicy {
        policy: ProtectionPolicy,
        ack: mpsc::Sender<Result<ProtectionPolicy, String>>,
    },
    SetSplitTunnelPolicy {
        policy: SplitTunnelPolicy,
        ack: mpsc::Sender<Result<SplitTunnelPolicy, String>>,
    },
    SetDnsFilterPolicy {
        policy: DnsFilterPolicy,
        ack: mpsc::Sender<Result<DnsFilterSnapshot, String>>,
    },
    UploadDnsBlocklistChunk {
        reset: bool,
        commit: bool,
        entries: Vec<DnsBlocklistChunkEntry>,
        ack: mpsc::Sender<Result<DnsFilterSnapshot, String>>,
    },
    ClearDnsFilterLog {
        ack: mpsc::Sender<DnsFilterSnapshot>,
    },
    GetDnsFilterState {
        ack: mpsc::Sender<DnsFilterSnapshot>,
    },
    ResetDnsFilterStats {
        ack: mpsc::Sender<DnsFilterSnapshot>,
    },
    ResetDnsFailOpen {
        ack: mpsc::Sender<DnsFilterSnapshot>,
    },
    TestDnsFilter {
        domain: String,
        ack: mpsc::Sender<DnsFilterTestResult>,
    },
    DnsFilterFailOpen,
    EmergencyRestore {
        ack: mpsc::Sender<Result<EmergencyRestoreReport, String>>,
    },
    NetworkChanged,
    PowerResumed,
    Shutdown,
}

struct ActiveTunnel {
    wg: Arc<WireGuardNt>,
    adapter: WireGuardAdapterHandle,
    luid: NET_LUID_LH,
    _wfp: Option<ActiveTunnelWfpGuard>,
    _watcher: Option<InterfaceChangeWatcher>,
    config: ParsedConfig,
    profile_id: String,
    profile_name: String,
    endpoint_redacted: String,
    tunnel_ip: String,
    tunnel_if_index: Option<u32>,
    tunnel_v4: Option<Ipv4Addr>,
    phys_uplink: Option<PhysicalUplinkInfo>,
    installed_direct_routes: Vec<(u64, CidrPrefix, Option<Ipv4Addr>)>,
    installed_tunnel_routes: Vec<(u64, CidrPrefix)>,
    dns_probe_target: Option<String>,
    active_dns: Vec<String>,
    upstream_dns_ips: Vec<IpAddr>,
    doh_status_note: Option<String>,
    full_tunnel_v4: bool,
    tunnel_allows_ipv6: bool,
    consecutive_stat_misses: u32,
    last_tx: u64,
    last_rx: u64,
    last_poll: Instant,
    last_handshake_raw: u64,
    last_probe_at: Instant,
}

unsafe impl Send for ActiveTunnel {}

impl Drop for ActiveTunnel {
    fn drop(&mut self) {
        unsafe {
            for (luid_val, prefix, nh) in self.installed_direct_routes.drain(..) {
                delete_split_route(luid_val, nh, prefix);
            }
            for (luid_val, prefix) in self.installed_tunnel_routes.drain(..) {
                delete_split_route(luid_val, None, prefix);
            }
            let _ = self.wg.set_adapter_down(self.adapter);
            (self.wg.close_adapter)(self.adapter);
        }
        push_service_log("INFO", "Tunnel adapter closed and resources released.");
    }
}

pub struct TunnelSupervisor {
    tx: mpsc::Sender<SupervisorCmd>,
    status: Arc<Mutex<ServiceStatusSnapshot>>,
    policy: Arc<Mutex<ProtectionPolicy>>,
    split_policy: Arc<Mutex<SplitTunnelPolicy>>,
    dns_snapshot: Arc<Mutex<DnsFilterSnapshot>>,
    net_event_flag: Arc<AtomicBool>,
}

struct SupervisorShared {
    tx_self: mpsc::Sender<SupervisorCmd>,
    status: Arc<Mutex<ServiceStatusSnapshot>>,
    policy_arc: Arc<Mutex<ProtectionPolicy>>,
    split_arc: Arc<Mutex<SplitTunnelPolicy>>,
    dns_snap_arc: Arc<Mutex<DnsFilterSnapshot>>,
    net_event_flag: Arc<AtomicBool>,
}

impl TunnelSupervisor {
    pub fn start() -> Self {
        let initial_policy = load_policy_from_path(&default_policy_path());
        let initial_split = load_split_policy_from_path(&default_split_policy_path());
        let initial_dns_pol = load_dns_filter_policy_from_path(&default_dns_filter_policy_path());
        let initial_dns_chunks = load_dns_chunks_from_path(&default_dns_chunks_path());

        let (tx, rx) = mpsc::channel::<SupervisorCmd>();
        let status = Arc::new(Mutex::new(ServiceStatusSnapshot {
            kill_switch: initial_policy.kill_switch,
            allow_lan: initial_policy.allow_lan,
            dns_mode: initial_policy.dns_mode,
            ipv6_mode: initial_policy.ipv6_mode,
            ..Default::default()
        }));
        let policy = Arc::new(Mutex::new(initial_policy));
        let split_policy = Arc::new(Mutex::new(initial_split));
        let dns_snapshot = Arc::new(Mutex::new(DnsFilterSnapshot {
            policy: initial_dns_pol.clone(),
            ..Default::default()
        }));
        let net_event_flag = Arc::new(AtomicBool::new(false));

        let shared = SupervisorShared {
            tx_self: tx.clone(),
            status: Arc::clone(&status),
            policy_arc: Arc::clone(&policy),
            split_arc: Arc::clone(&split_policy),
            dns_snap_arc: Arc::clone(&dns_snapshot),
            net_event_flag: Arc::clone(&net_event_flag),
        };

        thread::spawn(move || {
            supervisor_loop(rx, shared, initial_dns_chunks);
        });

        Self {
            tx,
            status,
            policy,
            split_policy,
            dns_snapshot,
            net_event_flag,
        }
    }

    pub fn send(&self, cmd: SupervisorCmd) -> Result<(), String> {
        self.tx
            .send(cmd)
            .map_err(|_| "Tunnel supervisor thread is not running.".to_string())
    }

    pub fn snapshot(&self) -> ServiceStatusSnapshot {
        self.status.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn current_policy(&self) -> ProtectionPolicy {
        self.policy.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn current_split_policy(&self) -> SplitTunnelPolicy {
        self.split_policy
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn current_dns_filter_state(&self) -> DnsFilterSnapshot {
        let (tx, rx) = mpsc::channel();
        if self
            .send(SupervisorCmd::GetDnsFilterState { ack: tx })
            .is_ok()
        {
            if let Ok(snap) = rx.recv_timeout(Duration::from_secs(3)) {
                return snap;
            }
        }
        let (tx, rx) = mpsc::channel();
        if self
            .send(SupervisorCmd::GetDnsFilterState { ack: tx })
            .is_ok()
        {
            if let Ok(snap) = rx.recv_timeout(Duration::from_secs(3)) {
                return snap;
            }
        }
        self.dns_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn apply_policy(&self, policy: ProtectionPolicy) -> Result<ProtectionPolicy, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::SetPolicy { policy, ack: tx })?;
        rx.recv_timeout(Duration::from_secs(6))
            .map_err(|_| "Timed out waiting for HoneyShieldService policy update.".to_string())?
    }

    pub fn apply_split_policy(
        &self,
        policy: SplitTunnelPolicy,
    ) -> Result<SplitTunnelPolicy, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::SetSplitTunnelPolicy { policy, ack: tx })?;
        rx.recv_timeout(Duration::from_secs(8))
            .map_err(|_| "Timed out waiting for split-tunnel policy update.".to_string())?
    }

    pub fn apply_dns_filter_policy(
        &self,
        policy: DnsFilterPolicy,
    ) -> Result<DnsFilterSnapshot, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::SetDnsFilterPolicy { policy, ack: tx })?;
        rx.recv_timeout(Duration::from_secs(6))
            .map_err(|_| "Timed out waiting for DNS filter policy update.".to_string())?
    }

    pub fn upload_dns_blocklist_chunk(
        &self,
        reset: bool,
        commit: bool,
        entries: Vec<DnsBlocklistChunkEntry>,
    ) -> Result<DnsFilterSnapshot, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::UploadDnsBlocklistChunk {
            reset,
            commit,
            entries,
            ack: tx,
        })?;
        rx.recv_timeout(Duration::from_secs(8))
            .map_err(|_| "Timed out waiting for DNS blocklist chunk upload.".to_string())?
    }

    pub fn clear_dns_filter_log(&self) -> Result<DnsFilterSnapshot, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::ClearDnsFilterLog { ack: tx })?;
        rx.recv_timeout(Duration::from_secs(4))
            .map_err(|_| "Timed out clearing DNS filter log.".to_string())
    }

    pub fn reset_dns_filter_stats(&self) -> Result<DnsFilterSnapshot, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::ResetDnsFilterStats { ack: tx })?;
        rx.recv_timeout(Duration::from_secs(4))
            .map_err(|_| "Timed out resetting DNS filter stats.".to_string())
    }

    pub fn reset_dns_fail_open(&self) -> Result<DnsFilterSnapshot, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::ResetDnsFailOpen { ack: tx })?;
        rx.recv_timeout(Duration::from_secs(4))
            .map_err(|_| "Timed out resetting DNS fail-open guard.".to_string())
    }

    pub fn test_dns_filter(&self, domain: &str) -> Result<DnsFilterTestResult, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::TestDnsFilter {
            domain: domain.to_string(),
            ack: tx,
        })?;
        rx.recv_timeout(Duration::from_secs(4))
            .map_err(|_| "Timed out testing DNS filter rule.".to_string())
    }

    pub fn emergency_restore(&self) -> Result<EmergencyRestoreReport, String> {
        let (tx, rx) = mpsc::channel();
        self.send(SupervisorCmd::EmergencyRestore { ack: tx })?;
        rx.recv_timeout(Duration::from_secs(8))
            .map_err(|_| "Timed out waiting for emergency restore.".to_string())?
    }

    pub fn driver_version_string() -> Option<String> {
        unsafe {
            let wg = WireGuardNt::load().ok()?;
            let ver = (wg.get_running_driver_version)();
            if ver == 0 {
                None
            } else {
                Some(format!("{}.{}", (ver >> 16) & 0xffff, ver & 0xffff))
            }
        }
    }

    pub fn notify_power_resumed(&self) {
        self.net_event_flag.store(true, Ordering::SeqCst);
        let _ = self.tx.send(SupervisorCmd::PowerResumed);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn maybe_kick_tunnel_dns(target: &Option<String>, last_kick: &mut Instant) {
    if last_kick.elapsed() >= Duration::from_secs(2) {
        *last_kick = Instant::now();
        if let Some(ip) = target.as_deref() {
            let _ = probe_icmp_host(ip, 1, 500);
        }
    }
}

fn resolve_peer_endpoints(
    cfg: &ParsedConfig,
) -> Result<Vec<SocketAddr>, (EngineErrorCode, String)> {
    let mut out = Vec::with_capacity(cfg.peers.len());
    for peer in &cfg.peers {
        if let Ok(ip) = peer.endpoint_host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, peer.endpoint_port));
            continue;
        }

        let addr_str = format!("{}:{}", peer.endpoint_host, peer.endpoint_port);
        if let Ok(mut it) = addr_str.to_socket_addrs() {
            if let Some(sa) = it.next() {
                out.push(sa);
                continue;
            }
        }

        // Fallback when Kill Switch WFP blocks svchost/dnscache: honeyshield-service.exe
        // is permitted by ALE_APP_ID weight 15, so query active physical NIC DNS bound to that adapter.
        let mut fallback_sa = None;
        if let Ok(adapters) = list_active_adapter_dns() {
            'outer: for ad in adapters {
                if ad.friendly_name.eq_ignore_ascii_case("HoneyShield") {
                    continue;
                }
                let bind = DnsQueryBind {
                    local_ip: ad.local_v4.map(IpAddr::V4),
                    if_index: (ad.if_index != 0).then_some(ad.if_index),
                };
                for dns_ip in ad.dns_servers {
                    if let Ok(ips) =
                        query_dns_udp(dns_ip, &peer.endpoint_host, 1200, false, Some(&bind))
                    {
                        if let Some(&ip) = ips.first() {
                            fallback_sa = Some(SocketAddr::new(ip, peer.endpoint_port));
                            break 'outer;
                        }
                    }
                }
            }
        }

        match fallback_sa {
            Some(sa) => out.push(sa),
            None => {
                return Err((
                    EngineErrorCode::EndpointDnsFailed,
                    format!(
                        "Could not resolve endpoint {} (DNS blocked or hostname unreachable).",
                        redact_endpoint(&peer.endpoint_host, peer.endpoint_port)
                    ),
                ));
            }
        }
    }
    Ok(out)
}

unsafe fn build_wg_config_blob(
    cfg: &ParsedConfig,
    resolved_endpoints: &[SocketAddr],
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::<u8>::new());
    let mut iface: WireGuardInterface = std::mem::zeroed();
    iface.flags = WIREGUARD_INTERFACE_HAS_PRIVATE_KEY | WIREGUARD_INTERFACE_REPLACE_PEERS;
    if let Some(lp) = cfg.listen_port {
        iface.flags |= WIREGUARD_INTERFACE_HAS_LISTEN_PORT;
        iface.listen_port = lp;
    }
    iface.private_key = cfg.private_key.0;
    iface.peers_count = cfg.peers.len() as u32;
    buf.extend_from_slice(std::slice::from_raw_parts(
        (&iface as *const WireGuardInterface) as *const u8,
        std::mem::size_of::<WireGuardInterface>(),
    ));

    for (idx, p) in cfg.peers.iter().enumerate() {
        let mut peer: WireGuardPeer = std::mem::zeroed();
        peer.flags = WIREGUARD_PEER_HAS_PUBLIC_KEY | WIREGUARD_PEER_REPLACE_ALLOWED_IPS;
        peer.public_key = p.public_key;
        if let Some(ref psk) = p.preshared_key {
            peer.flags |= WIREGUARD_PEER_HAS_PRESHARED_KEY;
            peer.preshared_key = psk.0;
        }
        if let Some(ka) = p.persistent_keepalive {
            peer.flags |= WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE;
            peer.persistent_keepalive = ka;
        }
        if let Some(sa) = resolved_endpoints.get(idx) {
            peer.flags |= WIREGUARD_PEER_HAS_ENDPOINT;
            match sa {
                SocketAddr::V4(v4) => {
                    peer.endpoint.Ipv4.sin_family = AF_INET;
                    peer.endpoint.Ipv4.sin_port = v4.port().to_be();
                    peer.endpoint.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                }
                SocketAddr::V6(v6) => {
                    peer.endpoint.Ipv6.sin6_family = AF_INET6;
                    peer.endpoint.Ipv6.sin6_port = v6.port().to_be();
                    peer.endpoint.Ipv6.sin6_addr.u.Byte = v6.ip().octets();
                }
            }
        }
        peer.allowed_ips_count = p.allowed_ips.len() as u32;
        buf.extend_from_slice(std::slice::from_raw_parts(
            (&peer as *const WireGuardPeer) as *const u8,
            std::mem::size_of::<WireGuardPeer>(),
        ));

        for a in &p.allowed_ips {
            let mut aip: WireGuardAllowedIp = std::mem::zeroed();
            aip.cidr = a.prefix_len;
            match a.addr {
                IpAddr::V4(v4) => {
                    aip.address_family = AF_INET;
                    aip.address.v4.S_un.S_addr = u32::from_ne_bytes(v4.octets());
                }
                IpAddr::V6(v6) => {
                    aip.address_family = AF_INET6;
                    aip.address.v6.u.Byte = v6.octets();
                }
            }
            buf.extend_from_slice(std::slice::from_raw_parts(
                (&aip as *const WireGuardAllowedIp) as *const u8,
                std::mem::size_of::<WireGuardAllowedIp>(),
            ));
        }
    }

    // Zeroize stack copy of private key.
    std::ptr::write_volatile(&mut iface.private_key, [0u8; 32]);
    buf
}

fn read_peer_stats(wg: &WireGuardNt, adapter: WireGuardAdapterHandle) -> Option<(u64, u64, u64)> {
    unsafe {
        let mut qbuf = vec![0u8; 4096];
        let mut qlen = qbuf.len() as u32;
        if (wg.get_configuration)(
            adapter,
            qbuf.as_mut_ptr() as *mut WireGuardInterface,
            &mut qlen,
        ) == 0
        {
            return None;
        }
        let qiface = &*(qbuf.as_ptr() as *const WireGuardInterface);
        if qiface.peers_count == 0 {
            return None;
        }
        let qpeer = &*(qbuf.as_ptr().add(std::mem::size_of::<WireGuardInterface>())
            as *const WireGuardPeer);
        Some((qpeer.tx_bytes, qpeer.rx_bytes, qpeer.last_handshake))
    }
}

fn effective_dns_servers(cfg: &ParsedConfig, policy: &ProtectionPolicy) -> Vec<IpAddr> {
    if policy.dns_mode != DnsLeakMode::FromConfig && !policy.custom_dns.is_empty() {
        let custom: Vec<IpAddr> = policy
            .custom_dns
            .iter()
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();
        if !custom.is_empty() {
            return custom;
        }
    }
    cfg.dns_servers.clone()
}

fn sync_protection_fields(
    g: &mut ServiceStatusSnapshot,
    policy: &ProtectionPolicy,
    split: &SplitTunnelPolicy,
    proxy_mgr: &SplitProxyManager,
    dns_snap: &DnsFilterSnapshot,
    active: Option<&ActiveTunnel>,
) {
    g.kill_switch = policy.kill_switch;
    g.allow_lan = policy.allow_lan;
    g.dns_mode = policy.dns_mode;
    g.ipv6_mode = policy.ipv6_mode;

    g.split_tunnel_active = split.enabled;
    g.bypass_proxy_listening = proxy_mgr.bypass_addr();
    g.tunnel_proxy_listening = proxy_mgr.tunnel_addr();
    g.split_app_locks_count = if split.enabled && split.app_mode == SplitAppMode::IncludeApps {
        split.app_rules.iter().filter(|a| a.enabled).count() as u32
    } else {
        0
    };

    g.dns_filter_active =
        dns_snap.policy.enabled && !dns_snap.fail_open_active && dns_snap.bind_error.is_none();
    g.dns_filter_paused = dns_snap.policy.enabled && dns_snap.policy.paused;
    g.dns_filter_fail_open = dns_snap.fail_open_active;
    g.dns_blocked_total = dns_snap.stats.total_blocked;
    g.dns_filter_status_note = if let Some(ref berr) = dns_snap.bind_error {
        Some(berr.clone())
    } else if dns_snap.fail_open_active {
        dns_snap.fail_open_reason.clone()
    } else if dns_snap.policy.enabled && dns_snap.policy.paused {
        Some("DNS filtering paused by user (passing queries upstream).".into())
    } else if dns_snap.policy.enabled {
        Some(format!(
            "Local DNS filter active ({}) with {} loaded rules.",
            dns_snap.listener_addr.as_deref().unwrap_or("127.0.0.53:53"),
            dns_snap.loaded_rule_count
        ))
    } else {
        None
    };

    if let Some(tun) = active {
        g.firewall_armed = policy.kill_switch != KillSwitchMode::Off || tun.full_tunnel_v4;
        g.dns_leak_guard_active = true;
        g.ipv6_blocked = !tun.tunnel_allows_ipv6 || policy.ipv6_mode == Ipv6Mode::BlockAll;
        g.active_tunnel_dns = tun.active_dns.clone();
        g.doh_status_note = tun.doh_status_note.clone();
        g.split_direct_routes_count = tun.installed_direct_routes.len() as u32;
    } else {
        g.firewall_armed = policy.kill_switch != KillSwitchMode::Off;
        g.dns_leak_guard_active = policy.kill_switch != KillSwitchMode::Off;
        g.ipv6_blocked = policy.kill_switch != KillSwitchMode::Off;
        g.active_tunnel_dns = Vec::new();
        g.doh_status_note = None;
        g.split_direct_routes_count = 0;
    }
}

fn resolve_split_prefixes(
    split: &SplitTunnelPolicy,
    resolved_peer_endpoints: &[SocketAddr],
    phys_dns: &[Ipv4Addr],
    phys_bind: Option<DnsQueryBind>,
    tunnel_dns: &[Ipv4Addr],
    tunnel_bind: Option<DnsQueryBind>,
) -> (Vec<CidrPrefix>, Vec<CidrPrefix>) {
    if !split.enabled {
        return (Vec::new(), Vec::new());
    }
    let mut direct = Vec::new();
    let mut tunnel = Vec::new();
    let peer_ips: Vec<IpAddr> = resolved_peer_endpoints.iter().map(|s| s.ip()).collect();

    for rule in split.route_rules.iter().filter(|r| r.enabled) {
        let trimmed = rule.target.trim();
        let Ok(kind) = classify_route_target(trimmed) else {
            continue;
        };
        let target_vec = match rule.action {
            SplitRouteAction::Direct => &mut direct,
            SplitRouteAction::Tunnel => &mut tunnel,
        };
        match kind {
            RouteTargetKind::Ipv4Host => {
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if !peer_ips.contains(&ip) {
                        target_vec.push(CidrPrefix {
                            addr: ip,
                            prefix_len: 32,
                        });
                    }
                }
            }
            RouteTargetKind::Ipv6Host => {
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if !peer_ips.contains(&ip) {
                        target_vec.push(CidrPrefix {
                            addr: ip,
                            prefix_len: 128,
                        });
                    }
                }
            }
            RouteTargetKind::Ipv4Cidr | RouteTargetKind::Ipv6Cidr => {
                if let Some((ip_s, p_s)) = trimmed.split_once('/') {
                    if let (Ok(ip), Ok(plen)) = (ip_s.parse::<IpAddr>(), p_s.parse::<u8>()) {
                        target_vec.push(CidrPrefix {
                            addr: ip,
                            prefix_len: plen,
                        });
                    }
                }
            }
            RouteTargetKind::Domain => {
                let (servers, bind_opt, allow_system_fallback) = match rule.action {
                    SplitRouteAction::Direct => (phys_dns, phys_bind, tunnel_bind.is_none()),
                    SplitRouteAction::Tunnel => {
                        if tunnel_bind.is_some() && !tunnel_dns.is_empty() {
                            (tunnel_dns, tunnel_bind, false)
                        } else {
                            (phys_dns, phys_bind, tunnel_bind.is_none())
                        }
                    }
                };
                let mut resolved_ips: Vec<IpAddr> = Vec::new();
                for &d_ip in servers {
                    if let Ok(ips) =
                        query_dns_udp(IpAddr::V4(d_ip), trimmed, 900, false, bind_opt.as_ref())
                    {
                        for ip in ips {
                            if ip.is_ipv4() && !resolved_ips.contains(&ip) {
                                resolved_ips.push(ip);
                            }
                        }
                        if !resolved_ips.is_empty() {
                            break;
                        }
                    }
                }
                if resolved_ips.is_empty() && allow_system_fallback {
                    if let Ok(addrs) = (trimmed, 443).to_socket_addrs() {
                        for sa in addrs {
                            let ip = sa.ip();
                            if ip.is_ipv4() && !resolved_ips.contains(&ip) {
                                resolved_ips.push(ip);
                            }
                        }
                    }
                }
                for ip in resolved_ips {
                    if peer_ips.contains(&ip) {
                        continue;
                    }
                    let plen = if ip.is_ipv4() { 32 } else { 128 };
                    target_vec.push(CidrPrefix {
                        addr: ip,
                        prefix_len: plen,
                    });
                }
            }
        }
    }
    (direct, tunnel)
}

fn apply_live_split_routes(
    tun: &mut ActiveTunnel,
    split: &SplitTunnelPolicy,
    policy: &ProtectionPolicy,
    direct_cidrs: &[CidrPrefix],
    tunnel_cidrs: &[CidrPrefix],
) {
    unsafe {
        for (luid_val, prefix, nh) in tun.installed_direct_routes.drain(..) {
            delete_split_route(luid_val, nh, prefix);
        }
        for (luid_val, prefix) in tun.installed_tunnel_routes.drain(..) {
            delete_split_route(luid_val, None, prefix);
        }
        if !split.enabled {
            return;
        }
        let allow_direct = policy.kill_switch != KillSwitchMode::StrictBoot
            && (policy.kill_switch == KillSwitchMode::Off || split.allow_bypass_under_kill_switch);
        if allow_direct {
            if let Some(ref phys) = tun.phys_uplink {
                for &prefix in direct_cidrs {
                    if prefix.addr.is_ipv6() {
                        continue;
                    }
                    if add_split_route(phys.luid_val, phys.gateway_v4, prefix).is_ok() {
                        tun.installed_direct_routes
                            .push((phys.luid_val, prefix, phys.gateway_v4));
                    }
                }
            }
        }
        let tun_luid_val = tun.luid.Value;
        for &prefix in tunnel_cidrs {
            if prefix.addr.is_ipv6() && !tun.tunnel_allows_ipv6 {
                continue;
            }
            if add_split_route(tun_luid_val, None, prefix).is_ok() {
                tun.installed_tunnel_routes.push((tun_luid_val, prefix));
            }
        }
    }
}

fn reconcile_proxy_context(
    proxy_mgr: &mut SplitProxyManager,
    split: &SplitTunnelPolicy,
    policy: &ProtectionPolicy,
    active: Option<&ActiveTunnel>,
    cached_phys: &Option<PhysicalUplinkInfo>,
) {
    let allow_bypass = policy.kill_switch != KillSwitchMode::StrictBoot
        && (policy.kill_switch == KillSwitchMode::Off || split.allow_bypass_under_kill_switch);

    let phys_ref = active
        .and_then(|t| t.phys_uplink.as_ref())
        .or(cached_phys.as_ref());
    let tun_dns_v4: Vec<Ipv4Addr> = active
        .map(|t| {
            t.upstream_dns_ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                })
                .collect()
        })
        .unwrap_or_default();

    proxy_mgr.update_context(SplitProxyContext {
        tunnel_active: active.is_some(),
        tunnel_if_index: active.and_then(|t| t.tunnel_if_index),
        tunnel_v4: active.and_then(|t| t.tunnel_v4),
        tunnel_dns: tun_dns_v4,
        phys_if_index: phys_ref.map(|p| p.if_index),
        phys_v4: phys_ref.and_then(|p| p.local_v4),
        phys_dns: phys_ref.map(|p| p.dns_v4.clone()).unwrap_or_default(),
        allow_bypass,
    });

    if let Err(e) = proxy_mgr.reconcile(
        split.enabled && split.proxy_enabled,
        split.bypass_port,
        split.tunnel_proxy_port,
    ) {
        push_service_log("WARN", format!("Split proxy listener warning: {e}"));
    }
}

fn apply_tunnel_dns_mode(
    tun: &mut ActiveTunnel,
    policy: &ProtectionPolicy,
    dns_srv: &mut DnsFilterServer,
) {
    dns_srv.set_upstream_context(DnsUpstreamContext {
        tunnel_active: true,
        tunnel_v4: tun.tunnel_v4,
        upstream_servers: tun.upstream_dns_ips.clone(),
    });
    dns_srv.reconcile_listener();

    let (target_dns, effective_policy) = if dns_srv.is_actively_filtering() {
        let mut p_plain = policy.clone();
        p_plain.dns_mode = DnsLeakMode::CustomPlain;
        (vec![IpAddr::V4(DNS_FILTER_LISTEN_IP)], p_plain)
    } else {
        (tun.upstream_dns_ips.clone(), policy.clone())
    };
    let effective_strs: Vec<String> = target_dns.iter().map(ToString::to_string).collect();
    match unsafe { set_interface_dns_with_policy(tun.luid, &target_dns, &effective_policy) } {
        Ok(note) => {
            tun.active_dns = effective_strs;
            tun.doh_status_note = note;
        }
        Err(e) => {
            push_service_log("WARN", format!("apply_tunnel_dns_mode failed: {e}"));
        }
    }
}

struct ConnectTarget {
    profile_id: String,
    profile_name: String,
    cfg: ParsedConfig,
}

fn bring_up_tunnel(
    target: ConnectTarget,
    policy: &ProtectionPolicy,
    split_policy: &SplitTunnelPolicy,
    dns_srv: &mut DnsFilterServer,
    wfp_ctrl: &WfpController,
    rx: &mpsc::Receiver<SupervisorCmd>,
    shared: &SupervisorShared,
) -> Result<ActiveTunnel, (EngineErrorCode, String)> {
    let tx_self = &shared.tx_self;
    let status = &shared.status;
    let ConnectTarget {
        profile_id,
        profile_name,
        cfg,
    } = target;
    let update_phase = |note: &str| {
        if let Ok(mut g) = status.lock() {
            g.phase_note = note.to_string();
            g.note = note.to_string();
        }
    };

    // Snapshot physical NIC uplink BEFORE WireGuard adds 0.0.0.0/0 metric 0.
    let phys_uplink = discover_physical_uplink(0);
    if phys_uplink.is_none() {
        let any_up = list_active_adapter_dns()
            .map(|ads| {
                ads.iter()
                    .any(|a| !a.friendly_name.eq_ignore_ascii_case("HoneyShield"))
            })
            .unwrap_or(false);
        let loopback_only = cfg.peers.iter().all(|p| {
            p.endpoint_host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        if !any_up && !loopback_only {
            return Err((
                EngineErrorCode::EndpointDnsFailed,
                "No active network connection detected (Wi-Fi and Ethernet are offline). Reconnect to a network and try again."
                    .to_string(),
            ));
        }
    }

    update_phase("Resolving peer endpoint...");
    let resolved = resolve_peer_endpoints(&cfg)?;
    let endpoint_redacted = cfg
        .peers
        .first()
        .map(|p| redact_endpoint(&p.endpoint_host, p.endpoint_port))
        .unwrap_or_else(|| "[redacted]".to_string());
    let tunnel_ip = cfg
        .addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let has_v4 = cfg.addresses.iter().any(|a| a.addr.is_ipv4());
    let has_v6 = cfg.addresses.iter().any(|a| a.addr.is_ipv6());
    let allow_v6_routes = policy.ipv6_mode != Ipv6Mode::BlockAll && has_v6;
    let tunnel_allows_ipv6 = allow_v6_routes
        && cfg
            .peers
            .iter()
            .any(|p| p.allowed_ips.iter().any(|a| a.addr.is_ipv6()));
    let chosen_dns = effective_dns_servers(&cfg, policy);
    let filtered_dns: Vec<IpAddr> = chosen_dns
        .into_iter()
        .filter(|ip| ip.is_ipv4() || tunnel_allows_ipv6)
        .collect();
    let dns_probe_target = filtered_dns
        .iter()
        .find(|ip| ip.is_ipv4())
        .map(ToString::to_string);

    let split_dns_list: Vec<Ipv4Addr> = phys_uplink
        .as_ref()
        .map(|p| p.dns_v4.clone())
        .unwrap_or_default();
    let phys_dns_bind = phys_uplink.as_ref().map(|p| DnsQueryBind {
        local_ip: p.local_v4.map(IpAddr::V4),
        if_index: Some(p.if_index),
    });
    let (direct_cidrs, tunnel_cidrs) = resolve_split_prefixes(
        split_policy,
        &resolved,
        &split_dns_list,
        phys_dns_bind,
        &[],
        None,
    );

    let full_tunnel_v4 = cfg.peers.iter().any(|p| {
        p.allowed_ips
            .iter()
            .any(|a| a.addr.is_ipv4() && a.prefix_len == 0)
    });

    update_phase("Loading WireGuardNT driver...");
    let wg = unsafe { WireGuardNt::load() }.map_err(|e| {
        let code = if e.contains("126") {
            EngineErrorCode::WireGuardDllMissing
        } else {
            EngineErrorCode::AdapterCreateFailed
        };
        (code, e)
    })?;
    unsafe {
        (wg.set_logger)(Some(driver_logger_callback));
    }
    let wg = Arc::new(wg);

    update_phase("Creating HoneyShield tunnel adapter...");
    let name_w: Vec<u16> = "HoneyShield\0".encode_utf16().collect();
    let type_w: Vec<u16> = "HoneyShield\0".encode_utf16().collect();
    let adapter =
        unsafe { (wg.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null()) };
    if adapter.is_null() {
        let err = WireGuardNt::last_err_str("WireGuardCreateAdapter");
        let code = if err.contains("5 ") {
            EngineErrorCode::AccessDenied
        } else {
            EngineErrorCode::AdapterCreateFailed
        };
        return Err((code, err));
    }

    unsafe {
        let _ = (wg.set_adapter_logging)(adapter, WIREGUARD_ADAPTER_LOG_ON);
    }

    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    unsafe {
        (wg.get_adapter_luid)(adapter, &mut luid);
    }
    let luid_val = unsafe { luid.Value };

    if let Ok(mut g) = status.lock() {
        g.adapter_luid = Some(format!("0x{luid_val:016X}"));
        g.tunnel_ip = Some(tunnel_ip.clone());
        g.endpoint_redacted = Some(endpoint_redacted.clone());
    }

    update_phase("Configuring WireGuard keys and peer...");
    let blob = unsafe { build_wg_config_blob(&cfg, &resolved) };
    let cfg_ok = unsafe {
        (wg.set_configuration)(
            adapter,
            blob.as_ptr() as *const WireGuardInterface,
            blob.len() as u32,
        ) != 0
    };
    drop(blob);
    if !cfg_ok {
        unsafe { (wg.close_adapter)(adapter) };
        return Err((
            EngineErrorCode::AdapterCreateFailed,
            WireGuardNt::last_err_str("WireGuardSetConfiguration"),
        ));
    }

    let wfp = match wfp_ctrl.activate_tunnel(TunnelWfpConfig {
        tunnel_luid: luid_val,
        peer_endpoints: &resolved,
        full_tunnel_v4,
        tunnel_allows_ipv6,
        policy,
        split_policy,
        direct_split_cidrs: &direct_cidrs,
    }) {
        Ok(guard) => Some(guard),
        Err(e) => {
            unsafe { (wg.close_adapter)(adapter) };
            let code = if e.contains("0x00000005") || e.contains("0x8032") {
                EngineErrorCode::AccessDenied
            } else {
                EngineErrorCode::NetworkConfigFailed
            };
            return Err((code, e));
        }
    };

    if let Err(e) = unsafe { wg.set_adapter_up(adapter) } {
        drop(wfp);
        unsafe { (wg.close_adapter)(adapter) };
        return Err((EngineErrorCode::AdapterCreateFailed, e));
    }

    update_phase("Applying IP address, metric, routes, and DNS...");
    let mut doh_status_note: Option<String> = None;
    let mut installed_direct_routes = Vec::new();
    let mut installed_tunnel_routes = Vec::new();
    let mut active_dns_strs: Vec<String> = filtered_dns.iter().map(ToString::to_string).collect();

    let net_res = unsafe {
        (|| -> Result<(Option<u32>, Option<Ipv4Addr>), String> {
            let addrs: Vec<_> = cfg
                .addresses
                .iter()
                .copied()
                .filter(|a| a.addr.is_ipv4() || allow_v6_routes)
                .collect();
            configure_interface_addresses(luid, &addrs)?;
            let mtu = cfg.mtu.unwrap_or(1420);
            if has_v4 {
                let _ = configure_interface_metric_mtu(luid, AF_INET, mtu);
            }
            if allow_v6_routes {
                let _ = configure_interface_metric_mtu(luid, AF_INET6, mtu);
            }
            for p in &cfg.peers {
                for a in &p.allowed_ips {
                    if a.addr.is_ipv6() && !allow_v6_routes {
                        continue;
                    }
                    add_route(luid, *a)?;
                }
            }
            wait_for_address_preferred(luid, addrs.first().copied());
            let (tun_if_idx, tun_v4) = interface_if_index_and_ipv4(luid);

            dns_srv.set_upstream_context(DnsUpstreamContext {
                tunnel_active: true,
                tunnel_v4: tun_v4,
                upstream_servers: filtered_dns.clone(),
            });
            dns_srv.reconcile_listener();

            if dns_srv.is_actively_filtering() {
                let mut plain_pol = policy.clone();
                plain_pol.dns_mode = DnsLeakMode::CustomPlain;
                doh_status_note = set_interface_dns_with_policy(
                    luid,
                    &[IpAddr::V4(DNS_FILTER_LISTEN_IP)],
                    &plain_pol,
                )?;
                active_dns_strs = vec![DNS_FILTER_LISTEN_IP.to_string()];
            } else {
                doh_status_note = set_interface_dns_with_policy(luid, &filtered_dns, policy)?;
            }

            if split_policy.enabled {
                let allow_direct = policy.kill_switch != KillSwitchMode::StrictBoot
                    && (policy.kill_switch == KillSwitchMode::Off
                        || split_policy.allow_bypass_under_kill_switch);
                if allow_direct {
                    if let Some(ref phys) = phys_uplink {
                        for &prefix in &direct_cidrs {
                            if prefix.addr.is_ipv6() {
                                continue;
                            }
                            if add_split_route(phys.luid_val, phys.gateway_v4, prefix).is_ok() {
                                installed_direct_routes.push((
                                    phys.luid_val,
                                    prefix,
                                    phys.gateway_v4,
                                ));
                            }
                        }
                    }
                }
                for &prefix in &tunnel_cidrs {
                    if prefix.addr.is_ipv6() && !tunnel_allows_ipv6 {
                        continue;
                    }
                    if add_split_route(luid_val, None, prefix).is_ok() {
                        installed_tunnel_routes.push((luid_val, prefix));
                    }
                }
            }

            Ok((tun_if_idx, tun_v4))
        })()
    };
    let (tunnel_if_index, tunnel_v4) = match net_res {
        Ok(pair) => pair,
        Err(e) => {
            unsafe {
                for (lv, pref, nh) in installed_direct_routes {
                    delete_split_route(lv, nh, pref);
                }
                for (lv, pref) in installed_tunnel_routes {
                    delete_split_route(lv, None, pref);
                }
            }
            drop(wfp);
            unsafe {
                let _ = wg.set_adapter_down(adapter);
                (wg.close_adapter)(adapter);
            }
            return Err((EngineErrorCode::NetworkConfigFailed, e));
        }
    };

    update_phase("Waiting for cryptographic WireGuard handshake...");
    let start = Instant::now();
    let mut verified_stats = None;
    let mut last_kick = Instant::now() - Duration::from_secs(5);
    while start.elapsed() < Duration::from_secs(15) {
        match rx.try_recv() {
            Ok(SupervisorCmd::Disconnect) => {
                unsafe {
                    for (lv, pref, nh) in installed_direct_routes {
                        delete_split_route(lv, nh, pref);
                    }
                    for (lv, pref) in installed_tunnel_routes {
                        delete_split_route(lv, None, pref);
                    }
                }
                drop(wfp);
                unsafe {
                    let _ = wg.set_adapter_down(adapter);
                    (wg.close_adapter)(adapter);
                }
                return Err((
                    EngineErrorCode::None,
                    "Connection cancelled by user.".to_string(),
                ));
            }
            Ok(SupervisorCmd::Shutdown) => {
                unsafe {
                    for (lv, pref, nh) in installed_direct_routes {
                        delete_split_route(lv, nh, pref);
                    }
                    for (lv, pref) in installed_tunnel_routes {
                        delete_split_route(lv, None, pref);
                    }
                }
                drop(wfp);
                unsafe {
                    let _ = wg.set_adapter_down(adapter);
                    (wg.close_adapter)(adapter);
                }
                let _ = tx_self.send(SupervisorCmd::Shutdown);
                return Err((EngineErrorCode::None, "Service shutting down.".to_string()));
            }
            Ok(SupervisorCmd::EmergencyRestore { ack }) => {
                unsafe {
                    for (lv, pref, nh) in installed_direct_routes {
                        delete_split_route(lv, nh, pref);
                    }
                    for (lv, pref) in installed_tunnel_routes {
                        delete_split_route(lv, None, pref);
                    }
                }
                drop(wfp);
                unsafe {
                    let _ = wg.set_adapter_down(adapter);
                    (wg.close_adapter)(adapter);
                }
                let _ = tx_self.send(SupervisorCmd::EmergencyRestore { ack });
                return Err((
                    EngineErrorCode::None,
                    "Cancelled for Emergency Restore.".to_string(),
                ));
            }
            _ => {}
        }
        maybe_kick_tunnel_dns(&dns_probe_target, &mut last_kick);
        if let Some((tx_b, rx_b, hs)) = read_peer_stats(&wg, adapter) {
            if hs != 0 && rx_b > 0 {
                verified_stats = Some((tx_b, rx_b, hs));
                break;
            }
        }
        let step_ms = if start.elapsed() < Duration::from_millis(1500) {
            80
        } else {
            180
        };
        thread::sleep(Duration::from_millis(step_ms));
    }

    let Some((tx_b, rx_b, hs_raw)) = verified_stats else {
        unsafe {
            for (lv, pref, nh) in installed_direct_routes {
                delete_split_route(lv, nh, pref);
            }
            for (lv, pref) in installed_tunnel_routes {
                delete_split_route(lv, None, pref);
            }
        }
        drop(wfp);
        unsafe {
            let _ = wg.set_adapter_down(adapter);
            (wg.close_adapter)(adapter);
        }
        return Err((
            EngineErrorCode::HandshakeTimeout,
            "Server did not complete a WireGuard handshake within 15 seconds (endpoint unreachable or UDP port blocked).".to_string(),
        ));
    };

    let tx_watcher = tx_self.clone();
    let watcher = InterfaceChangeWatcher::start(luid_val, move || {
        let _ = tx_watcher.send(SupervisorCmd::NetworkChanged);
    });

    push_service_log(
        "INFO",
        format!("Handshake verified for profile '{profile_name}' ({endpoint_redacted})."),
    );

    Ok(ActiveTunnel {
        wg,
        adapter,
        luid,
        _wfp: wfp,
        _watcher: watcher,
        config: cfg,
        profile_id,
        profile_name,
        endpoint_redacted,
        tunnel_ip,
        tunnel_if_index,
        tunnel_v4,
        phys_uplink,
        installed_direct_routes,
        installed_tunnel_routes,
        dns_probe_target,
        active_dns: active_dns_strs,
        upstream_dns_ips: filtered_dns,
        doh_status_note,
        full_tunnel_v4,
        tunnel_allows_ipv6,
        consecutive_stat_misses: 0,
        last_tx: tx_b,
        last_rx: rx_b,
        last_poll: Instant::now(),
        last_handshake_raw: hs_raw,
        last_probe_at: Instant::now() - Duration::from_secs(10),
    })
}

fn supervisor_loop(
    rx: mpsc::Receiver<SupervisorCmd>,
    shared: SupervisorShared,
    initial_dns_chunks: Vec<DnsBlocklistChunkEntry>,
) {
    let SupervisorShared {
        tx_self,
        status,
        policy_arc,
        split_arc,
        dns_snap_arc,
        net_event_flag,
    } = shared;
    let shared_ref = SupervisorShared {
        tx_self: tx_self.clone(),
        status: Arc::clone(&status),
        policy_arc: Arc::clone(&policy_arc),
        split_arc: Arc::clone(&split_arc),
        dns_snap_arc: Arc::clone(&dns_snap_arc),
        net_event_flag: Arc::clone(&net_event_flag),
    };
    let mut active: Option<ActiveTunnel> = None;
    let mut wfp_ctrl = WfpController::new();
    let mut current_policy = policy_arc.lock().map(|g| g.clone()).unwrap_or_default();
    let mut current_split = split_arc.lock().map(|g| g.clone()).unwrap_or_default();
    let initial_dns_pol = dns_snap_arc
        .lock()
        .map(|g| g.policy.clone())
        .unwrap_or_default();

    let mut proxy_mgr = SplitProxyManager::new();
    let mut dns_srv = DnsFilterServer::new(initial_dns_pol, initial_dns_chunks);
    let tx_fo = tx_self.clone();
    dns_srv.set_fail_open_callback(move || {
        let _ = tx_fo.send(SupervisorCmd::DnsFilterFailOpen);
    });
    dns_srv.reconcile_listener();

    let mut cached_phys = discover_physical_uplink(0);
    reconcile_proxy_context(
        &mut proxy_mgr,
        &current_split,
        &current_policy,
        None,
        &cached_phys,
    );

    let sync_all_snapshots = |st_arc: &Arc<Mutex<ServiceStatusSnapshot>>,
                              dn_arc: &Arc<Mutex<DnsFilterSnapshot>>,
                              pol: &ProtectionPolicy,
                              sp: &SplitTunnelPolicy,
                              pm: &SplitProxyManager,
                              ds: &DnsFilterServer,
                              act: Option<&ActiveTunnel>| {
        let dsnap = ds.snapshot();
        if let Ok(mut dg) = dn_arc.lock() {
            *dg = dsnap.clone();
        }
        if let Ok(mut sg) = st_arc.lock() {
            sync_protection_fields(&mut sg, pol, sp, pm, &dsnap, act);
        }
    };

    // Apply persisted boot/kill-switch policy immediately before any UI or IPC connects.
    match wfp_ctrl.apply_standby_policy(&current_policy) {
        Ok(()) => {
            if current_policy.kill_switch == KillSwitchMode::StrictBoot {
                push_service_log(
                    "INFO",
                    "Boot-time Strict WFP kill switch armed before UI startup.",
                );
            }
        }
        Err(e) => {
            push_service_log("ERR", format!("Startup WFP reconciliation failed: {e}"));
        }
    }
    sync_all_snapshots(
        &status,
        &dns_snap_arc,
        &current_policy,
        &current_split,
        &proxy_mgr,
        &dns_srv,
        None,
    );

    let mut last_rebind_attempt = Instant::now() - Duration::from_secs(60);
    let icmp_in_flight = Arc::new(AtomicBool::new(false));

    loop {
        let next_cmd = if active.is_some() {
            rx.recv_timeout(Duration::from_secs(1))
        } else {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        };
        match next_cmd {
            Ok(SupervisorCmd::Shutdown) => {
                active.take();
                proxy_mgr.stop_all();
                dns_srv.stop_listener();
                if current_policy.kill_switch != KillSwitchMode::StrictBoot {
                    let _ = wfp_ctrl.disarm_all();
                }
                break;
            }
            Ok(SupervisorCmd::Disconnect) => {
                active.take();
                dns_srv.set_upstream_context(DnsUpstreamContext::default());
                reconcile_proxy_context(
                    &mut proxy_mgr,
                    &current_split,
                    &current_policy,
                    None,
                    &cached_phys,
                );
                let _ = flush_dns_cache();
                if let Ok(mut g) = status.lock() {
                    *g = ServiceStatusSnapshot {
                        note: "Disconnected cleanly.".to_string(),
                        ..Default::default()
                    };
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    None,
                );
            }
            Ok(SupervisorCmd::SetPolicy {
                policy: new_pol,
                ack,
            }) => {
                let res = (|| -> Result<ProtectionPolicy, String> {
                    if let Some(ref mut tun) = active {
                        tun._wfp = None;
                    }
                    wfp_ctrl.apply_standby_policy(&new_pol)?;
                    let want_boot = new_pol.kill_switch == KillSwitchMode::StrictBoot;
                    let _ = set_boot_start_enabled(want_boot);
                    save_policy_to_path(&default_policy_path(), &new_pol)?;
                    current_policy = new_pol.clone();
                    if let Ok(mut pg) = policy_arc.lock() {
                        *pg = new_pol.clone();
                    }

                    if let Some(ref mut tun) = active {
                        let resolved = resolve_peer_endpoints(&tun.config).unwrap_or_default();
                        let dns_list = tun
                            .phys_uplink
                            .as_ref()
                            .map(|p| p.dns_v4.clone())
                            .unwrap_or_default();
                        let p_bind = tun.phys_uplink.as_ref().map(|p| DnsQueryBind {
                            local_ip: p.local_v4.map(IpAddr::V4),
                            if_index: Some(p.if_index),
                        });
                        let t_dns: Vec<Ipv4Addr> = tun
                            .upstream_dns_ips
                            .iter()
                            .filter_map(|ip| match ip {
                                IpAddr::V4(v4) => Some(*v4),
                                IpAddr::V6(_) => None,
                            })
                            .collect();
                        let t_bind = Some(DnsQueryBind {
                            local_ip: tun.tunnel_v4.map(IpAddr::V4),
                            if_index: tun.tunnel_if_index,
                        });
                        let (direct_cidrs, tunnel_cidrs) = resolve_split_prefixes(
                            &current_split,
                            &resolved,
                            &dns_list,
                            p_bind,
                            &t_dns,
                            t_bind,
                        );
                        apply_live_split_routes(
                            tun,
                            &current_split,
                            &current_policy,
                            &direct_cidrs,
                            &tunnel_cidrs,
                        );
                        tun._wfp = Some(wfp_ctrl.activate_tunnel(TunnelWfpConfig {
                            tunnel_luid: unsafe { tun.luid.Value },
                            peer_endpoints: &resolved,
                            full_tunnel_v4: tun.full_tunnel_v4,
                            tunnel_allows_ipv6: tun.tunnel_allows_ipv6,
                            policy: &current_policy,
                            split_policy: &current_split,
                            direct_split_cidrs: &direct_cidrs,
                        })?);
                        let chosen = effective_dns_servers(&tun.config, &current_policy);
                        let filtered: Vec<IpAddr> = chosen
                            .into_iter()
                            .filter(|ip| ip.is_ipv4() || tun.tunnel_allows_ipv6)
                            .collect();
                        if !filtered.is_empty() {
                            tun.upstream_dns_ips = filtered;
                            tun.dns_probe_target = tun
                                .upstream_dns_ips
                                .iter()
                                .find(|ip| ip.is_ipv4())
                                .map(ToString::to_string);
                        }
                        apply_tunnel_dns_mode(tun, &current_policy, &mut dns_srv);
                    }

                    reconcile_proxy_context(
                        &mut proxy_mgr,
                        &current_split,
                        &current_policy,
                        active.as_ref(),
                        &cached_phys,
                    );
                    sync_all_snapshots(
                        &status,
                        &dns_snap_arc,
                        &current_policy,
                        &current_split,
                        &proxy_mgr,
                        &dns_srv,
                        active.as_ref(),
                    );
                    push_service_log(
                        "INFO",
                        format!(
                            "Protection policy updated: kill_switch={:?}, allow_lan={}, dns_mode={:?}, ipv6_mode={:?}",
                            current_policy.kill_switch,
                            current_policy.allow_lan,
                            current_policy.dns_mode,
                            current_policy.ipv6_mode
                        ),
                    );
                    Ok(current_policy.clone())
                })();
                let _ = ack.send(res);
            }
            Ok(SupervisorCmd::SetSplitTunnelPolicy {
                policy: new_split,
                ack,
            }) => {
                let res = (|| -> Result<SplitTunnelPolicy, String> {
                    save_split_policy_to_path(&default_split_policy_path(), &new_split)?;
                    current_split = new_split.clone();
                    if let Ok(mut sg) = split_arc.lock() {
                        *sg = new_split.clone();
                    }
                    if active.is_none() {
                        cached_phys = discover_physical_uplink(0);
                    }
                    if let Some(ref mut tun) = active {
                        let resolved = resolve_peer_endpoints(&tun.config).unwrap_or_default();
                        let dns_list = tun
                            .phys_uplink
                            .as_ref()
                            .map(|p| p.dns_v4.clone())
                            .unwrap_or_default();
                        let p_bind = tun.phys_uplink.as_ref().map(|p| DnsQueryBind {
                            local_ip: p.local_v4.map(IpAddr::V4),
                            if_index: Some(p.if_index),
                        });
                        let t_dns: Vec<Ipv4Addr> = tun
                            .upstream_dns_ips
                            .iter()
                            .filter_map(|ip| match ip {
                                IpAddr::V4(v4) => Some(*v4),
                                IpAddr::V6(_) => None,
                            })
                            .collect();
                        let t_bind = Some(DnsQueryBind {
                            local_ip: tun.tunnel_v4.map(IpAddr::V4),
                            if_index: tun.tunnel_if_index,
                        });
                        let (direct_cidrs, tunnel_cidrs) = resolve_split_prefixes(
                            &current_split,
                            &resolved,
                            &dns_list,
                            p_bind,
                            &t_dns,
                            t_bind,
                        );
                        apply_live_split_routes(
                            tun,
                            &current_split,
                            &current_policy,
                            &direct_cidrs,
                            &tunnel_cidrs,
                        );
                        let new_wfp = wfp_ctrl.activate_tunnel(TunnelWfpConfig {
                            tunnel_luid: unsafe { tun.luid.Value },
                            peer_endpoints: &resolved,
                            full_tunnel_v4: tun.full_tunnel_v4,
                            tunnel_allows_ipv6: tun.tunnel_allows_ipv6,
                            policy: &current_policy,
                            split_policy: &current_split,
                            direct_split_cidrs: &direct_cidrs,
                        })?;
                        tun._wfp = Some(new_wfp);
                    }
                    reconcile_proxy_context(
                        &mut proxy_mgr,
                        &current_split,
                        &current_policy,
                        active.as_ref(),
                        &cached_phys,
                    );
                    sync_all_snapshots(
                        &status,
                        &dns_snap_arc,
                        &current_policy,
                        &current_split,
                        &proxy_mgr,
                        &dns_srv,
                        active.as_ref(),
                    );
                    push_service_log(
                        "INFO",
                        format!(
                            "Split tunnel policy updated: enabled={}, mode={:?}, apps={}, routes={}",
                            current_split.enabled,
                            current_split.app_mode,
                            current_split.app_rules.len(),
                            current_split.route_rules.len()
                        ),
                    );
                    Ok(current_split.clone())
                })();
                let _ = ack.send(res);
            }
            Ok(SupervisorCmd::SetDnsFilterPolicy {
                policy: new_dns,
                ack,
            }) => {
                let res = (|| -> Result<DnsFilterSnapshot, String> {
                    save_dns_filter_policy_to_path(&default_dns_filter_policy_path(), &new_dns)?;
                    let snap = dns_srv.update_policy(new_dns);
                    if let Some(ref berr) = snap.bind_error {
                        push_service_log("ERROR", berr.clone());
                    }
                    if let Some(ref mut tun) = active {
                        apply_tunnel_dns_mode(tun, &current_policy, &mut dns_srv);
                    }
                    sync_all_snapshots(
                        &status,
                        &dns_snap_arc,
                        &current_policy,
                        &current_split,
                        &proxy_mgr,
                        &dns_srv,
                        active.as_ref(),
                    );
                    Ok(snap)
                })();
                let _ = ack.send(res);
            }
            Ok(SupervisorCmd::UploadDnsBlocklistChunk {
                reset,
                commit,
                entries,
                ack,
            }) => {
                let snap = dns_srv.replace_chunks(reset, commit, entries);
                if commit {
                    let _ = save_dns_chunks_to_path(
                        &default_dns_chunks_path(),
                        &dns_srv.current_chunks(),
                    );
                    if let Some(ref mut tun) = active {
                        apply_tunnel_dns_mode(tun, &current_policy, &mut dns_srv);
                    }
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    active.as_ref(),
                );
                let _ = ack.send(Ok(snap));
            }
            Ok(SupervisorCmd::GetDnsFilterState { ack }) => {
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    active.as_ref(),
                );
                let snap = dns_srv.snapshot();
                let _ = ack.send(snap);
            }
            Ok(SupervisorCmd::ClearDnsFilterLog { ack }) => {
                let snap = dns_srv.clear_log();
                if let Ok(mut dg) = dns_snap_arc.lock() {
                    *dg = snap.clone();
                }
                let _ = ack.send(snap);
            }
            Ok(SupervisorCmd::ResetDnsFilterStats { ack }) => {
                let snap = dns_srv.reset_stats();
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    active.as_ref(),
                );
                let _ = ack.send(snap);
            }
            Ok(SupervisorCmd::ResetDnsFailOpen { ack }) => {
                let snap = dns_srv.reset_fail_open();
                if let Some(ref mut tun) = active {
                    apply_tunnel_dns_mode(tun, &current_policy, &mut dns_srv);
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    active.as_ref(),
                );
                let _ = ack.send(snap);
            }
            Ok(SupervisorCmd::TestDnsFilter { domain, ack }) => {
                let _ = ack.send(dns_srv.test_domain(&domain));
            }
            Ok(SupervisorCmd::DnsFilterFailOpen) => {
                push_service_log(
                    "WARN",
                    "DNS filter fail-open tripped on upstream error; reverting interface DNS cleanly.",
                );
                if let Some(ref mut tun) = active {
                    apply_tunnel_dns_mode(tun, &current_policy, &mut dns_srv);
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    active.as_ref(),
                );
            }
            Ok(SupervisorCmd::EmergencyRestore { ack }) => {
                let had_tunnel = active.take().is_some();
                dns_srv.set_upstream_context(DnsUpstreamContext::default());
                proxy_mgr.stop_all();
                let pre_wfp = wfp_ctrl.disarm_all().unwrap_or_default();
                let res = emergency_restore_system(had_tunnel).map(|mut rep| {
                    rep.filters_removed = rep.filters_removed.max(pre_wfp.filters_removed);
                    rep.sublayer_removed |= pre_wfp.sublayer_removed;
                    rep.provider_removed |= pre_wfp.provider_removed;
                    rep.kill_switch_cleared |=
                        pre_wfp.filters_removed > 0 || pre_wfp.sublayer_removed;
                    current_policy.kill_switch = KillSwitchMode::Off;
                    if let Ok(mut pg) = policy_arc.lock() {
                        pg.kill_switch = KillSwitchMode::Off;
                    }
                    if let Ok(mut g) = status.lock() {
                        *g = ServiceStatusSnapshot {
                            note: rep.note.clone(),
                            ..Default::default()
                        };
                    }
                    sync_all_snapshots(
                        &status,
                        &dns_snap_arc,
                        &current_policy,
                        &current_split,
                        &proxy_mgr,
                        &dns_srv,
                        None,
                    );
                    push_service_log(
                        "WARN",
                        format!(
                            "Emergency Restore completed: removed {} WFP filters, cleared kill switch.",
                            rep.filters_removed
                        ),
                    );
                    rep
                });
                let _ = ack.send(res);
            }
            Ok(SupervisorCmd::Connect {
                profile_id,
                profile_name,
                config_text,
            }) => {
                active.take();
                let parsed = match parse_config_strict(&config_text) {
                    Ok(p) => p,
                    Err(e) => {
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Error;
                            g.error_code = EngineErrorCode::InvalidConfig;
                            g.note = e.to_string();
                            g.phase_note = e.to_string();
                        }
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            None,
                        );
                        continue;
                    }
                };
                drop(config_text);

                if let Ok(mut g) = status.lock() {
                    *g = ServiceStatusSnapshot {
                        state: ConnectionState::Connecting,
                        phase_note: "Starting connection...".to_string(),
                        active_profile_id: Some(profile_id.clone()),
                        active_profile_name: Some(profile_name.clone()),
                        note: "Establishing WireGuardNT tunnel...".to_string(),
                        ..Default::default()
                    };
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    None,
                );

                match bring_up_tunnel(
                    ConnectTarget {
                        profile_id: profile_id.clone(),
                        profile_name: profile_name.clone(),
                        cfg: parsed,
                    },
                    &current_policy,
                    &current_split,
                    &mut dns_srv,
                    &wfp_ctrl,
                    &rx,
                    &shared_ref,
                ) {
                    Ok(tun) => {
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Connected;
                            g.error_code = EngineErrorCode::None;
                            g.connected_since_unix = Some(now_unix());
                            g.tx_bytes = tun.last_tx;
                            g.rx_bytes = tun.last_rx;
                            g.last_handshake_unix = filetime_to_unix_secs(tun.last_handshake_raw);
                            g.reconnect_attempt = 0;
                            g.phase_note = "Handshake verified; traffic flowing.".to_string();
                            g.note = "Connected".to_string();
                        }
                        active = Some(tun);
                        reconcile_proxy_context(
                            &mut proxy_mgr,
                            &current_split,
                            &current_policy,
                            active.as_ref(),
                            &cached_phys,
                        );
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            active.as_ref(),
                        );
                    }
                    Err((EngineErrorCode::None, msg)) => {
                        if let Ok(mut g) = status.lock() {
                            *g = ServiceStatusSnapshot {
                                note: msg,
                                ..Default::default()
                            };
                        }
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            None,
                        );
                    }
                    Err((code, msg)) => {
                        push_service_log("ERR", format!("Connect failed ({code:?}): {msg}"));
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Error;
                            g.error_code = code;
                            g.phase_note = msg.clone();
                            g.note = msg;
                            g.adapter_luid = None;
                            g.tunnel_ip = None;
                        }
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            None,
                        );
                    }
                }
            }
            Ok(SupervisorCmd::NetworkChanged | SupervisorCmd::PowerResumed) => {
                net_event_flag.store(false, Ordering::SeqCst);
                let mut action_after: Option<&'static str> = None;
                let mut pending_er: Option<mpsc::Sender<Result<EmergencyRestoreReport, String>>> =
                    None;
                if let Some(ref mut tun) = active {
                    if last_rebind_attempt.elapsed() < Duration::from_millis(800) {
                        continue;
                    }
                    last_rebind_attempt = Instant::now();
                    push_service_log(
                        "WARN",
                        "Network change or power resume detected; rebinding WireGuard endpoint...",
                    );
                    if let Ok(mut g) = status.lock() {
                        g.state = ConnectionState::Reconnecting;
                        g.reconnect_attempt += 1;
                        g.phase_note = "Network changed — re-establishing handshake...".to_string();
                    }

                    // Re-resolve endpoint & re-apply configuration to rebind UDP socket cleanly.
                    let backoff_secs = [1u64, 2, 4, 8, 15, 30];
                    let mut rebound = false;
                    for (attempt_idx, wait_s) in backoff_secs.iter().enumerate() {
                        match rx.try_recv() {
                            Ok(SupervisorCmd::Disconnect) => {
                                action_after = Some("disconnect");
                                break;
                            }
                            Ok(SupervisorCmd::Shutdown) => {
                                action_after = Some("shutdown");
                                break;
                            }
                            Ok(SupervisorCmd::EmergencyRestore { ack }) => {
                                pending_er = Some(ack);
                                action_after = Some("emergency_restore");
                                break;
                            }
                            _ => {}
                        }
                        if let Ok(resolved) = resolve_peer_endpoints(&tun.config) {
                            let prev_hs = tun.last_handshake_raw;
                            let blob = unsafe { build_wg_config_blob(&tun.config, &resolved) };
                            let ok = unsafe {
                                (tun.wg.set_configuration)(
                                    tun.adapter,
                                    blob.as_ptr() as *const WireGuardInterface,
                                    blob.len() as u32,
                                ) != 0
                            };
                            drop(blob);
                            if ok {
                                let wait_start = Instant::now();
                                let mut last_kick = Instant::now() - Duration::from_secs(5);
                                while wait_start.elapsed() < Duration::from_secs(6) {
                                    match rx.try_recv() {
                                        Ok(SupervisorCmd::Disconnect) => {
                                            action_after = Some("disconnect");
                                            break;
                                        }
                                        Ok(SupervisorCmd::Shutdown) => {
                                            action_after = Some("shutdown");
                                            break;
                                        }
                                        Ok(SupervisorCmd::EmergencyRestore { ack }) => {
                                            pending_er = Some(ack);
                                            action_after = Some("emergency_restore");
                                            break;
                                        }
                                        _ => {}
                                    }
                                    maybe_kick_tunnel_dns(&tun.dns_probe_target, &mut last_kick);
                                    if let Some((tx_b, rx_b, hs)) =
                                        read_peer_stats(&tun.wg, tun.adapter)
                                    {
                                        if hs > prev_hs {
                                            tun.last_handshake_raw = hs;
                                            tun.last_tx = tx_b;
                                            tun.last_rx = rx_b;
                                            rebound = true;
                                            break;
                                        }
                                    }
                                    let step = if wait_start.elapsed() < Duration::from_millis(1200)
                                    {
                                        100
                                    } else {
                                        250
                                    };
                                    thread::sleep(Duration::from_millis(step));
                                }
                            }
                        }
                        if rebound || action_after.is_some() {
                            break;
                        }
                        if let Ok(mut g) = status.lock() {
                            g.reconnect_attempt = (attempt_idx + 1) as u32;
                            g.phase_note = format!(
                                "Reconnect attempt {} failed; retrying in {wait_s}s...",
                                attempt_idx + 1
                            );
                        }
                        // Interruptible backoff sleep so Disconnect / Emergency Restore stay instant.
                        match rx.recv_timeout(Duration::from_secs(*wait_s)) {
                            Ok(SupervisorCmd::Disconnect) => {
                                action_after = Some("disconnect");
                                break;
                            }
                            Ok(SupervisorCmd::Shutdown) => {
                                action_after = Some("shutdown");
                                break;
                            }
                            Ok(SupervisorCmd::EmergencyRestore { ack }) => {
                                pending_er = Some(ack);
                                action_after = Some("emergency_restore");
                                break;
                            }
                            _ => {}
                        }
                    }

                    if rebound {
                        push_service_log("INFO", "Tunnel reconnected after network change.");
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Connected;
                            g.reconnect_attempt = 0;
                            g.last_handshake_unix = filetime_to_unix_secs(tun.last_handshake_raw);
                            g.phase_note = "Reconnected cleanly.".to_string();
                            g.note = "Connected".to_string();
                        }
                    } else if action_after.is_none() {
                        action_after = Some("exhausted");
                    }
                }
                match action_after {
                    Some("emergency_restore") => {
                        active.take();
                        if let Some(ack) = pending_er {
                            let _ = tx_self.send(SupervisorCmd::EmergencyRestore { ack });
                        }
                    }
                    Some("shutdown") => {
                        active.take();
                        proxy_mgr.stop_all();
                        dns_srv.stop_listener();
                        if current_policy.kill_switch != KillSwitchMode::StrictBoot {
                            let _ = wfp_ctrl.disarm_all();
                        }
                        break;
                    }
                    Some("disconnect") => {
                        active.take();
                        dns_srv.set_upstream_context(DnsUpstreamContext::default());
                        reconcile_proxy_context(
                            &mut proxy_mgr,
                            &current_split,
                            &current_policy,
                            None,
                            &cached_phys,
                        );
                        if let Ok(mut g) = status.lock() {
                            *g = ServiceStatusSnapshot {
                                note: "Disconnected cleanly.".to_string(),
                                ..Default::default()
                            };
                        }
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            None,
                        );
                    }
                    Some("exhausted") => {
                        push_service_log(
                            "ERR",
                            "Auto-reconnect exhausted retries; closing tunnel cleanly.",
                        );
                        active.take();
                        dns_srv.set_upstream_context(DnsUpstreamContext::default());
                        reconcile_proxy_context(
                            &mut proxy_mgr,
                            &current_split,
                            &current_policy,
                            None,
                            &cached_phys,
                        );
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Error;
                            g.error_code = EngineErrorCode::HandshakeTimeout;
                            g.note = "Lost connection after network change and could not re-establish handshake.".to_string();
                            g.phase_note = g.note.clone();
                            g.adapter_luid = None;
                            g.tunnel_ip = None;
                        }
                        sync_all_snapshots(
                            &status,
                            &dns_snap_arc,
                            &current_policy,
                            &current_split,
                            &proxy_mgr,
                            &dns_srv,
                            None,
                        );
                    }
                    _ => {}
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Periodic 1s live stats, adapter presence guard, and handshake freshness check.
        let mut adapter_dropped = false;
        if let Some(ref mut tun) = active {
            if !is_interface_up_and_present(tun.luid) {
                adapter_dropped = true;
            } else if let Some((tx_b, rx_b, hs)) = read_peer_stats(&tun.wg, tun.adapter) {
                tun.consecutive_stat_misses = 0;
                let dt = tun.last_poll.elapsed().as_secs_f64().max(0.2);
                let tx_bps = ((tx_b.saturating_sub(tun.last_tx)) as f64 / dt) as u64;
                let rx_bps = ((rx_b.saturating_sub(tun.last_rx)) as f64 / dt) as u64;
                tun.last_tx = tx_b;
                tun.last_rx = rx_b;
                tun.last_poll = Instant::now();
                if hs > tun.last_handshake_raw {
                    tun.last_handshake_raw = hs;
                }

                // Offload in-tunnel ICMP health check to a non-blocking background worker every 12s
                // so the supervisor loop never blocks on ICMP timeouts while handling UI/IPC commands.
                if tun.last_probe_at.elapsed() >= Duration::from_secs(12)
                    && !icmp_in_flight.swap(true, Ordering::SeqCst)
                {
                    tun.last_probe_at = Instant::now();
                    if let Some(target) = tun.dns_probe_target.clone() {
                        let status_probe = Arc::clone(&status);
                        let flight_flag = Arc::clone(&icmp_in_flight);
                        thread::spawn(move || {
                            let mut p = probe_icmp_host(&target, 5, 1500);
                            if !p.reachable && target != "1.1.1.1" {
                                let fallback = probe_icmp_host("1.1.1.1", 5, 1500);
                                if fallback.reachable {
                                    p = fallback;
                                }
                            }
                            if let Ok(mut g) = status_probe.lock() {
                                g.tunnel_ping_ms = p.avg_ms;
                                g.tunnel_jitter_ms = p.jitter_ms;
                                g.tunnel_loss_pct = Some(p.loss_pct);
                            }
                            flight_flag.store(false, Ordering::SeqCst);
                        });
                    } else {
                        icmp_in_flight.store(false, Ordering::SeqCst);
                    }
                }

                // Stale handshake guard (> 185s with keepalive active) -> trigger reconnect
                let hs_unix = filetime_to_unix_secs(tun.last_handshake_raw);
                let stale = hs_unix
                    .map(|u| now_unix().saturating_sub(u) > 185)
                    .unwrap_or(false);

                if let Ok(mut g) = status.lock() {
                    g.tx_bytes = tx_b;
                    g.rx_bytes = rx_b;
                    g.tx_bps = tx_bps;
                    g.rx_bps = rx_bps;
                    g.last_handshake_unix = hs_unix;
                    g.active_profile_id = Some(tun.profile_id.clone());
                    g.active_profile_name = Some(tun.profile_name.clone());
                    g.endpoint_redacted = Some(tun.endpoint_redacted.clone());
                    g.tunnel_ip = Some(tun.tunnel_ip.clone());
                    let luid_v = unsafe { tun.luid.Value };
                    g.adapter_luid = Some(format!("0x{luid_v:016X}"));
                }
                sync_all_snapshots(
                    &status,
                    &dns_snap_arc,
                    &current_policy,
                    &current_split,
                    &proxy_mgr,
                    &dns_srv,
                    Some(tun),
                );

                if stale {
                    let _ = tx_self.send(SupervisorCmd::NetworkChanged);
                }
            } else {
                tun.consecutive_stat_misses += 1;
                if tun.consecutive_stat_misses >= 2 {
                    adapter_dropped = true;
                }
            }
        }
        if adapter_dropped {
            push_service_log(
                "ERR",
                "HoneyShield tunnel adapter was disabled or removed externally; failing closed.",
            );
            active.take();
            dns_srv.set_upstream_context(DnsUpstreamContext::default());
            reconcile_proxy_context(
                &mut proxy_mgr,
                &current_split,
                &current_policy,
                None,
                &cached_phys,
            );
            if let Ok(mut g) = status.lock() {
                g.state = ConnectionState::Error;
                g.error_code = EngineErrorCode::AdapterCreateFailed;
                g.note = if current_policy.kill_switch != KillSwitchMode::Off {
                    "Tunnel adapter dropped/disabled externally; Kill Switch kept traffic blocked."
                        .to_string()
                } else {
                    "Tunnel adapter was disabled or removed externally.".to_string()
                };
                g.phase_note = g.note.clone();
                g.adapter_luid = None;
                g.tunnel_ip = None;
            }
            sync_all_snapshots(
                &status,
                &dns_snap_arc,
                &current_policy,
                &current_split,
                &proxy_mgr,
                &dns_srv,
                None,
            );
        }
    }
}

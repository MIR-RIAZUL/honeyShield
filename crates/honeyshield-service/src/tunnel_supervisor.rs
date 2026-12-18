use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use honeyshield_core::config::{parse_config_strict, ParsedConfig};
use honeyshield_core::{probe_icmp_host, redact_endpoint};
use honeyshield_shared::{ConnectionState, EngineErrorCode, KillSwitchMode, ServiceStatusSnapshot};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use zeroize::Zeroizing;

use crate::netconfig::{
    add_route, configure_interface_addresses, configure_interface_metric_mtu, set_interface_dns,
    wait_for_address_preferred, InterfaceChangeWatcher,
};
use crate::wfp_tunnel::DynamicTunnelWfp;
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
    NetworkChanged,
    PowerResumed,
    Shutdown,
}

struct ActiveTunnel {
    wg: Arc<WireGuardNt>,
    adapter: WireGuardAdapterHandle,
    luid: NET_LUID_LH,
    _wfp: Option<DynamicTunnelWfp>,
    _watcher: Option<InterfaceChangeWatcher>,
    config: ParsedConfig,
    profile_id: String,
    profile_name: String,
    endpoint_redacted: String,
    tunnel_ip: String,
    dns_probe_target: Option<String>,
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
            let _ = self.wg.set_adapter_down(self.adapter);
            (self.wg.close_adapter)(self.adapter);
        }
        push_service_log("INFO", "Tunnel adapter closed and resources released.");
    }
}

pub struct TunnelSupervisor {
    tx: mpsc::Sender<SupervisorCmd>,
    status: Arc<Mutex<ServiceStatusSnapshot>>,
    net_event_flag: Arc<AtomicBool>,
}

impl TunnelSupervisor {
    pub fn start() -> Self {
        let (tx, rx) = mpsc::channel::<SupervisorCmd>();
        let status = Arc::new(Mutex::new(ServiceStatusSnapshot::default()));
        let net_event_flag = Arc::new(AtomicBool::new(false));

        let status_bg = Arc::clone(&status);
        let net_flag_bg = Arc::clone(&net_event_flag);
        let tx_self = tx.clone();

        thread::spawn(move || {
            supervisor_loop(rx, tx_self, status_bg, net_flag_bg);
        });

        Self {
            tx,
            status,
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

    pub fn set_kill_switch_mode(&self, mode: KillSwitchMode) {
        if let Ok(mut g) = self.status.lock() {
            g.kill_switch = mode;
        }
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
        let addr_str = format!("{}:{}", peer.endpoint_host, peer.endpoint_port);
        let sa = addr_str
            .to_socket_addrs()
            .map_err(|e| {
                (
                    EngineErrorCode::EndpointDnsFailed,
                    format!(
                        "Failed resolving endpoint {}: {e}",
                        redact_endpoint(&peer.endpoint_host, peer.endpoint_port)
                    ),
                )
            })?
            .next()
            .ok_or_else(|| {
                (
                    EngineErrorCode::EndpointDnsFailed,
                    format!(
                        "No IP resolved for endpoint {}",
                        redact_endpoint(&peer.endpoint_host, peer.endpoint_port)
                    ),
                )
            })?;
        out.push(sa);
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

fn bring_up_tunnel(
    profile_id: String,
    profile_name: String,
    cfg: ParsedConfig,
    rx: &mpsc::Receiver<SupervisorCmd>,
    tx_self: &mpsc::Sender<SupervisorCmd>,
    status: &Arc<Mutex<ServiceStatusSnapshot>>,
) -> Result<ActiveTunnel, (EngineErrorCode, String)> {
    let update_phase = |note: &str| {
        if let Ok(mut g) = status.lock() {
            g.phase_note = note.to_string();
            g.note = note.to_string();
        }
    };

    update_phase("Resolving peer endpoint...");
    let resolved = resolve_peer_endpoints(&cfg)?;
    let primary_ep_ip = resolved.first().map(|sa| (sa.ip(), sa.port()));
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
    let dns_probe_target = cfg
        .dns_servers
        .iter()
        .find(|ip| ip.is_ipv4())
        .map(ToString::to_string);

    let full_tunnel =
        cfg.peers.len() == 1 && cfg.peers[0].allowed_ips.iter().any(|a| a.prefix_len == 0);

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

    let wfp = match DynamicTunnelWfp::activate(luid_val, primary_ep_ip, full_tunnel) {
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
    let net_res = unsafe {
        (|| -> Result<(), String> {
            configure_interface_addresses(luid, &cfg.addresses)?;
            let has_v4 = cfg.addresses.iter().any(|a| a.addr.is_ipv4());
            let has_v6 = cfg.addresses.iter().any(|a| a.addr.is_ipv6());
            let mtu = cfg.mtu.unwrap_or(1420);
            if has_v4 {
                let _ = configure_interface_metric_mtu(luid, AF_INET, mtu);
            }
            if has_v6 {
                let _ = configure_interface_metric_mtu(luid, AF_INET6, mtu);
            }
            for p in &cfg.peers {
                for a in &p.allowed_ips {
                    if a.addr.is_ipv6() && !has_v6 {
                        continue;
                    }
                    add_route(luid, *a)?;
                }
            }
            set_interface_dns(luid, &cfg.dns_servers)?;
            wait_for_address_preferred(luid, cfg.addresses.first().copied());
            Ok(())
        })()
    };
    if let Err(e) = net_res {
        drop(wfp);
        unsafe {
            let _ = wg.set_adapter_down(adapter);
            (wg.close_adapter)(adapter);
        }
        return Err((EngineErrorCode::NetworkConfigFailed, e));
    }

    update_phase("Waiting for cryptographic WireGuard handshake...");
    let start = Instant::now();
    let mut verified_stats = None;
    let mut last_kick = Instant::now() - Duration::from_secs(5);
    while start.elapsed() < Duration::from_secs(15) {
        if let Ok(SupervisorCmd::Disconnect | SupervisorCmd::Shutdown) = rx.try_recv() {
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
        maybe_kick_tunnel_dns(&dns_probe_target, &mut last_kick);
        if let Some((tx_b, rx_b, hs)) = read_peer_stats(&wg, adapter) {
            // Never report Connected unless handshake completed AND real encrypted response bytes arrived.
            if hs != 0 && rx_b > 0 {
                verified_stats = Some((tx_b, rx_b, hs));
                break;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }

    let Some((tx_b, rx_b, hs_raw)) = verified_stats else {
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
        dns_probe_target,
        last_tx: tx_b,
        last_rx: rx_b,
        last_poll: Instant::now(),
        last_handshake_raw: hs_raw,
        last_probe_at: Instant::now() - Duration::from_secs(10),
    })
}

fn supervisor_loop(
    rx: mpsc::Receiver<SupervisorCmd>,
    tx_self: mpsc::Sender<SupervisorCmd>,
    status: Arc<Mutex<ServiceStatusSnapshot>>,
    net_event_flag: Arc<AtomicBool>,
) {
    let mut active: Option<ActiveTunnel> = None;
    let mut last_rebind_attempt = Instant::now() - Duration::from_secs(60);

    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(SupervisorCmd::Shutdown) => {
                active.take();
                break;
            }
            Ok(SupervisorCmd::Disconnect) => {
                active.take();
                if let Ok(mut g) = status.lock() {
                    let ks = g.kill_switch;
                    *g = ServiceStatusSnapshot {
                        kill_switch: ks,
                        note: "Disconnected cleanly.".to_string(),
                        ..Default::default()
                    };
                }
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
                        continue;
                    }
                };
                drop(config_text);

                if let Ok(mut g) = status.lock() {
                    let ks = g.kill_switch;
                    *g = ServiceStatusSnapshot {
                        state: ConnectionState::Connecting,
                        phase_note: "Starting connection...".to_string(),
                        kill_switch: ks,
                        active_profile_id: Some(profile_id.clone()),
                        active_profile_name: Some(profile_name.clone()),
                        note: "Establishing WireGuardNT tunnel...".to_string(),
                        ..Default::default()
                    };
                }

                match bring_up_tunnel(
                    profile_id.clone(),
                    profile_name.clone(),
                    parsed,
                    &rx,
                    &tx_self,
                    &status,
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
                    }
                    Err((EngineErrorCode::None, msg)) => {
                        if let Ok(mut g) = status.lock() {
                            let ks = g.kill_switch;
                            *g = ServiceStatusSnapshot {
                                kill_switch: ks,
                                note: msg,
                                ..Default::default()
                            };
                        }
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
                    }
                }
            }
            Ok(SupervisorCmd::NetworkChanged | SupervisorCmd::PowerResumed) => {
                net_event_flag.store(false, Ordering::SeqCst);
                let mut action_after: Option<&'static str> = None;
                if let Some(ref mut tun) = active {
                    if last_rebind_attempt.elapsed() < Duration::from_secs(3) {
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
                                while wait_start.elapsed() < Duration::from_secs(8) {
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
                                    thread::sleep(Duration::from_millis(250));
                                }
                            }
                        }
                        if rebound {
                            break;
                        }
                        if let Ok(mut g) = status.lock() {
                            g.reconnect_attempt = (attempt_idx + 1) as u32;
                            g.phase_note = format!(
                                "Reconnect attempt {} failed; retrying in {wait_s}s...",
                                attempt_idx + 1
                            );
                        }
                        thread::sleep(Duration::from_secs(*wait_s));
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
                    Some("shutdown") => {
                        active.take();
                        break;
                    }
                    Some("disconnect") => {
                        active.take();
                        if let Ok(mut g) = status.lock() {
                            let ks = g.kill_switch;
                            *g = ServiceStatusSnapshot {
                                kill_switch: ks,
                                note: "Disconnected cleanly.".to_string(),
                                ..Default::default()
                            };
                        }
                    }
                    Some("exhausted") => {
                        push_service_log(
                            "ERR",
                            "Auto-reconnect exhausted retries; closing tunnel cleanly.",
                        );
                        active.take();
                        if let Ok(mut g) = status.lock() {
                            g.state = ConnectionState::Error;
                            g.error_code = EngineErrorCode::HandshakeTimeout;
                            g.note = "Lost connection after network change and could not re-establish handshake.".to_string();
                            g.phase_note = g.note.clone();
                            g.adapter_luid = None;
                            g.tunnel_ip = None;
                        }
                    }
                    _ => {}
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Periodic 1s live stats & handshake freshness check when connected.
        if let Some(ref mut tun) = active {
            if let Some((tx_b, rx_b, hs)) = read_peer_stats(&tun.wg, tun.adapter) {
                let dt = tun.last_poll.elapsed().as_secs_f64().max(0.2);
                let tx_bps = ((tx_b.saturating_sub(tun.last_tx)) as f64 / dt) as u64;
                let rx_bps = ((rx_b.saturating_sub(tun.last_rx)) as f64 / dt) as u64;
                tun.last_tx = tx_b;
                tun.last_rx = rx_b;
                tun.last_poll = Instant::now();
                if hs > tun.last_handshake_raw {
                    tun.last_handshake_raw = hs;
                }

                // Periodic in-tunnel ICMP health check to configured tunnel DNS (never hits 3rd parties).
                let mut probe_update = None;
                if tun.last_probe_at.elapsed() >= Duration::from_secs(12) {
                    tun.last_probe_at = Instant::now();
                    if let Some(ref target) = tun.dns_probe_target {
                        probe_update = Some(probe_icmp_host(target, 2, 1000));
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
                    if let Some(p) = probe_update {
                        g.tunnel_ping_ms = p.avg_ms;
                        g.tunnel_jitter_ms = p.jitter_ms;
                        g.tunnel_loss_pct = Some(p.loss_pct);
                    }
                }

                if stale {
                    let _ = tx_self.send(SupervisorCmd::NetworkChanged);
                }
            }
        }
    }
}

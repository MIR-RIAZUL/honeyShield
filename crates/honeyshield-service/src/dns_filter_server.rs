use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use honeyshield_core::{
    build_nxdomain_reply, parse_dns_question_domain, DnsFilterDecision, DnsFilterMatcher,
};
use honeyshield_shared::{
    BlockedDnsEvent, DnsBlocklistChunkEntry, DnsCategoryCounts, DnsFilterCategory, DnsFilterPolicy,
    DnsFilterSnapshot, DnsFilterTestResult,
};

pub const DNS_FILTER_LISTEN_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);
pub const DNS_FILTER_LISTEN_PORT: u16 = 53;

#[derive(Debug, Clone, Default)]
pub struct DnsUpstreamContext {
    pub tunnel_active: bool,
    pub tunnel_v4: Option<Ipv4Addr>,
    pub upstream_servers: Vec<IpAddr>,
}

struct FilterState {
    policy: DnsFilterPolicy,
    chunks: Vec<DnsBlocklistChunkEntry>,
    matcher: DnsFilterMatcher,
    stats: DnsCategoryCounts,
    recent_blocked: VecDeque<BlockedDnsEvent>,
    fail_open_active: bool,
    fail_open_reason: Option<String>,
    bind_error: Option<String>,
    consecutive_upstream_errors: u32,
    upstream: DnsUpstreamContext,
}

pub type FailOpenCallback = Arc<RwLock<Option<Box<dyn Fn() + Send + Sync>>>>;

pub struct DnsFilterServer {
    listen_target: SocketAddrV4,
    active_udp_addr: Option<SocketAddrV4>,
    active_tcp_addr: Option<SocketAddrV4>,
    state: Arc<RwLock<FilterState>>,
    stop_flag: Option<Arc<AtomicBool>>,
    udp_thread: Option<thread::JoinHandle<()>>,
    tcp_thread: Option<thread::JoinHandle<()>>,
    fail_open_notifier: FailOpenCallback,
}

impl DnsFilterServer {
    pub fn new(policy: DnsFilterPolicy, chunks: Vec<DnsBlocklistChunkEntry>) -> Self {
        Self::with_bind_addr(
            SocketAddrV4::new(DNS_FILTER_LISTEN_IP, DNS_FILTER_LISTEN_PORT),
            policy,
            chunks,
        )
    }

    pub fn with_bind_addr(
        listen_target: SocketAddrV4,
        policy: DnsFilterPolicy,
        chunks: Vec<DnsBlocklistChunkEntry>,
    ) -> Self {
        let matcher = DnsFilterMatcher::build(&policy, &chunks);
        Self {
            listen_target,
            active_udp_addr: None,
            active_tcp_addr: None,
            state: Arc::new(RwLock::new(FilterState {
                policy,
                chunks,
                matcher,
                stats: DnsCategoryCounts::default(),
                recent_blocked: VecDeque::with_capacity(100),
                fail_open_active: false,
                fail_open_reason: None,
                bind_error: None,
                consecutive_upstream_errors: 0,
                upstream: DnsUpstreamContext::default(),
            })),
            stop_flag: None,
            udp_thread: None,
            tcp_thread: None,
            fail_open_notifier: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_fail_open_callback<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.fail_open_notifier.write() {
            *g = Some(Box::new(cb));
        }
    }

    pub fn set_upstream_context(&self, ctx: DnsUpstreamContext) {
        if let Ok(mut g) = self.state.write() {
            g.upstream = ctx;
            g.consecutive_upstream_errors = 0;
        }
    }

    pub fn update_policy(&mut self, policy: DnsFilterPolicy) -> DnsFilterSnapshot {
        let enabled = policy.enabled;
        if let Ok(mut g) = self.state.write() {
            g.matcher = DnsFilterMatcher::build(&policy, &g.chunks);
            g.policy = policy;
            if !enabled || g.bind_error.is_some() {
                g.fail_open_active = false;
                g.fail_open_reason = None;
                g.bind_error = None;
                g.consecutive_upstream_errors = 0;
            }
        }
        self.reconcile_listener();
        self.snapshot()
    }

    pub fn replace_chunks(
        &mut self,
        reset: bool,
        commit: bool,
        mut entries: Vec<DnsBlocklistChunkEntry>,
    ) -> DnsFilterSnapshot {
        if let Ok(mut g) = self.state.write() {
            if reset {
                g.chunks.clear();
            }
            g.chunks.append(&mut entries);
            if commit {
                g.matcher = DnsFilterMatcher::build(&g.policy, &g.chunks);
            }
        }
        self.snapshot()
    }

    pub fn current_chunks(&self) -> Vec<DnsBlocklistChunkEntry> {
        self.state
            .read()
            .map(|g| g.chunks.clone())
            .unwrap_or_default()
    }

    pub fn clear_log(&self) -> DnsFilterSnapshot {
        if let Ok(mut g) = self.state.write() {
            g.recent_blocked.clear();
        }
        self.snapshot()
    }

    pub fn reset_stats(&self) -> DnsFilterSnapshot {
        if let Ok(mut g) = self.state.write() {
            g.stats = DnsCategoryCounts::default();
            g.recent_blocked.clear();
        }
        self.snapshot()
    }

    pub fn reset_fail_open(&mut self) -> DnsFilterSnapshot {
        if let Ok(mut g) = self.state.write() {
            g.fail_open_active = false;
            g.fail_open_reason = None;
            g.bind_error = None;
            g.consecutive_upstream_errors = 0;
        }
        self.reconcile_listener();
        self.snapshot()
    }

    pub fn is_actively_filtering(&self) -> bool {
        self.state
            .read()
            .map(|g| g.policy.enabled && !g.fail_open_active && g.bind_error.is_none())
            .unwrap_or(false)
            && self.stop_flag.is_some()
    }

    pub fn snapshot(&self) -> DnsFilterSnapshot {
        let listening = self
            .active_udp_addr
            .filter(|_| self.stop_flag.is_some())
            .map(|a| a.to_string());
        self.state
            .read()
            .map(|g| DnsFilterSnapshot {
                policy: g.policy.clone(),
                stats: g.stats.clone(),
                fail_open_active: g.fail_open_active,
                fail_open_reason: g.fail_open_reason.clone(),
                bind_error: g.bind_error.clone(),
                listener_addr: listening,
                loaded_rule_count: g.matcher.total_rules_loaded(),
                recent_blocked: g.recent_blocked.iter().cloned().collect(),
            })
            .unwrap_or_default()
    }

    pub fn test_domain(&self, domain: &str) -> DnsFilterTestResult {
        let Ok(g) = self.state.read() else {
            return DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "error".into(),
                category: None,
                matched_rule: None,
                detail: "Filter state unavailable".into(),
            };
        };
        match g.matcher.evaluate(domain) {
            DnsFilterDecision::AllowedByAllowlist { matched_rule } => DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "allowed_allowlist".into(),
                category: None,
                matched_rule: Some(matched_rule.clone()),
                detail: format!(
                    "Allowed by allowlist rule '{matched_rule}' (allowlist always wins)."
                ),
            },
            DnsFilterDecision::Blocked {
                category,
                matched_rule,
            } => DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "blocked".into(),
                category: Some(category),
                matched_rule: Some(matched_rule.clone()),
                detail: format!("Blocked as {category:?} matching rule '{matched_rule}'."),
            },
            DnsFilterDecision::PausedPassThrough => DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "paused".into(),
                category: None,
                matched_rule: None,
                detail: "Filtering is paused (one-tap pause); query passes upstream.".into(),
            },
            DnsFilterDecision::DisabledPassThrough => DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "disabled".into(),
                category: None,
                matched_rule: None,
                detail: "DNS filtering is off; query passes upstream.".into(),
            },
            DnsFilterDecision::PassThrough => DnsFilterTestResult {
                domain: domain.to_string(),
                decision: "allowed".into(),
                category: None,
                matched_rule: None,
                detail: "Not matched by any enabled blocklist; query forwards upstream cleanly."
                    .into(),
            },
        }
    }

    pub fn reconcile_listener(&mut self) {
        let want_run = self
            .state
            .read()
            .map(|g| g.policy.enabled && !g.fail_open_active)
            .unwrap_or(false);
        if !want_run {
            self.stop_listener();
            return;
        }
        if self.stop_flag.is_some() {
            return;
        }

        let target = self.listen_target;
        let udp = match UdpSocket::bind(target) {
            Ok(s) => s,
            Err(e) => {
                let err_msg = format!(
                    "DNS filter could not bind {target}: {e}. Filtering is NOT active; DNS fell back to direct tunnel resolver."
                );
                if let Ok(mut g) = self.state.write() {
                    g.bind_error = Some(err_msg.clone());
                    g.fail_open_active = true;
                    g.fail_open_reason = Some(err_msg);
                }
                return;
            }
        };
        let bound_v4 = match udp.local_addr() {
            Ok(SocketAddr::V4(v4)) => v4,
            _ => target,
        };
        let _ = udp.set_read_timeout(Some(Duration::from_millis(250)));

        let tcp = TcpListener::bind(bound_v4).ok();
        let tcp_bound_v4 = tcp
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .and_then(|sa| match sa {
                SocketAddr::V4(v4) => Some(v4),
                SocketAddr::V6(_) => None,
            });
        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = Some(Arc::clone(&stop));
        self.active_udp_addr = Some(bound_v4);
        self.active_tcp_addr = tcp_bound_v4;

        if let Ok(mut g) = self.state.write() {
            g.bind_error = None;
        }

        let st_udp = Arc::clone(&self.state);
        let stop_udp = Arc::clone(&stop);
        let fo_udp = Arc::clone(&self.fail_open_notifier);
        self.udp_thread = Some(thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_udp.load(Ordering::SeqCst) {
                match udp.recv_from(&mut buf) {
                    Ok((len, peer)) => {
                        if stop_udp.load(Ordering::SeqCst) {
                            break;
                        }
                        if len < 12 {
                            continue;
                        }
                        let pkt = buf[..len].to_vec();
                        let udp_clone = match udp.try_clone() {
                            Ok(u) => u,
                            Err(_) => continue,
                        };
                        let st_req = Arc::clone(&st_udp);
                        let fo_req = Arc::clone(&fo_udp);
                        thread::spawn(move || {
                            if let Some(reply) = process_dns_query(&pkt, &st_req, &fo_req) {
                                let _ = udp_clone.send_to(&reply, peer);
                            }
                        });
                    }
                    Err(_) => {
                        if stop_udp.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }
            }
        }));

        if let Some(tcp_listener) = tcp {
            let st_tcp = Arc::clone(&self.state);
            let stop_tcp = Arc::clone(&stop);
            let fo_tcp = Arc::clone(&self.fail_open_notifier);
            self.tcp_thread = Some(thread::spawn(move || {
                for stream in tcp_listener.incoming() {
                    if stop_tcp.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(s) = stream {
                        if stop_tcp.load(Ordering::SeqCst) {
                            break;
                        }
                        let st_c = Arc::clone(&st_tcp);
                        let fo_c = Arc::clone(&fo_tcp);
                        thread::spawn(move || {
                            let _ = handle_tcp_dns(s, &st_c, &fo_c);
                        });
                    }
                }
            }));
        }
    }

    pub fn stop_listener(&mut self) {
        if let Some(stop) = self.stop_flag.take() {
            stop.store(true, Ordering::SeqCst);
            if let Some(udp_addr) = self.active_udp_addr.take() {
                if let Ok(wake_sock) =
                    UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
                {
                    let _ = wake_sock.send_to(&[0u8], SocketAddr::V4(udp_addr));
                }
            }
            if let Some(tcp_addr) = self.active_tcp_addr.take() {
                let _ = TcpStream::connect_timeout(
                    &SocketAddr::V4(tcp_addr),
                    Duration::from_millis(120),
                );
            }
            if let Some(h) = self.udp_thread.take() {
                let _ = h.join();
            }
            if let Some(h) = self.tcp_thread.take() {
                let _ = h.join();
            }
        } else {
            self.active_udp_addr = None;
            self.active_tcp_addr = None;
        }
    }
}

impl Drop for DnsFilterServer {
    fn drop(&mut self) {
        self.stop_listener();
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn handle_tcp_dns(
    mut stream: TcpStream,
    state: &RwLock<FilterState>,
    fail_open_notifier: &RwLock<Option<Box<dyn Fn() + Send + Sync>>>,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let mut len_b = [0u8; 2];
    stream.read_exact(&mut len_b).map_err(|e| e.to_string())?;
    let qlen = u16::from_be_bytes(len_b) as usize;
    if qlen == 0 || qlen > 4096 {
        return Err("Invalid TCP DNS frame length".into());
    }
    let mut query = vec![0u8; qlen];
    stream.read_exact(&mut query).map_err(|e| e.to_string())?;
    if let Some(reply) = process_dns_query(&query, state, fail_open_notifier) {
        let rlen = (reply.len() as u16).to_be_bytes();
        stream.write_all(&rlen).map_err(|e| e.to_string())?;
        stream.write_all(&reply).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn process_dns_query(
    query: &[u8],
    state: &RwLock<FilterState>,
    fail_open_notifier: &RwLock<Option<Box<dyn Fn() + Send + Sync>>>,
) -> Option<Vec<u8>> {
    let parsed_q = parse_dns_question_domain(query).map(|(d, _)| d);

    let (decision, upstream_ctx, log_enabled) = {
        let mut g = state.write().ok()?;
        g.stats.total_queries += 1;
        let dec = parsed_q
            .as_deref()
            .map(|d| g.matcher.evaluate(d))
            .unwrap_or(DnsFilterDecision::PassThrough);
        if let DnsFilterDecision::Blocked {
            category,
            ref matched_rule,
        } = dec
        {
            g.stats.total_blocked += 1;
            match category {
                DnsFilterCategory::Ad => g.stats.ads += 1,
                DnsFilterCategory::Tracker => g.stats.trackers += 1,
                DnsFilterCategory::Malware => g.stats.malware += 1,
                DnsFilterCategory::Phishing => g.stats.phishing += 1,
                DnsFilterCategory::Botnet => g.stats.botnet += 1,
                DnsFilterCategory::Adult => g.stats.adult += 1,
                DnsFilterCategory::Social => g.stats.social += 1,
                DnsFilterCategory::Custom => g.stats.custom += 1,
            }
            if g.policy.log_blocked_domains {
                if let Some(ref dom) = parsed_q {
                    if g.recent_blocked.len() >= 100 {
                        g.recent_blocked.pop_back();
                    }
                    g.recent_blocked.push_front(BlockedDnsEvent {
                        timestamp_unix: now_unix(),
                        domain: dom.clone(),
                        category,
                        source_label: matched_rule.clone(),
                    });
                }
            }
        }
        (dec, g.upstream.clone(), g.policy.log_blocked_domains)
    };
    let _ = log_enabled;

    if matches!(decision, DnsFilterDecision::Blocked { .. }) {
        return build_nxdomain_reply(query);
    }

    match forward_dns_upstream(query, &upstream_ctx) {
        Ok(resp) => {
            if let Ok(mut g) = state.write() {
                g.consecutive_upstream_errors = 0;
            }
            Some(resp)
        }
        Err(err) => {
            let mut trigger_cb = false;
            if upstream_ctx.tunnel_active {
                if let Ok(mut g) = state.write() {
                    g.consecutive_upstream_errors += 1;
                    if g.consecutive_upstream_errors >= 3 && !g.fail_open_active {
                        g.fail_open_active = true;
                        g.fail_open_reason = Some(format!(
                            "Fail-open activated after upstream DNS errors ({err}); reverted adapter DNS to direct tunnel resolver."
                        ));
                        trigger_cb = true;
                    }
                }
            }
            if trigger_cb {
                if let Ok(cb_g) = fail_open_notifier.read() {
                    if let Some(ref cb) = *cb_g {
                        cb();
                    }
                }
            }
            build_servfail_reply(query)
        }
    }
}

fn forward_dns_upstream(query: &[u8], ctx: &DnsUpstreamContext) -> Result<Vec<u8>, String> {
    let mut servers = ctx.upstream_servers.clone();
    if servers.is_empty() {
        servers.push(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
        servers.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }
    let bind_addr = if ctx.tunnel_active {
        ctx.tunnel_v4
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 0)))
            .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };

    let mut last_err = "No upstream DNS servers".to_string();
    for srv in servers {
        if !srv.is_ipv4() && ctx.tunnel_active && ctx.tunnel_v4.is_some() {
            continue;
        }
        let target = SocketAddr::new(srv, 53);
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("bind({bind_addr}) failed: {e}");
                continue;
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(1600)));
        if let Err(e) = sock.send_to(query, target) {
            last_err = format!("send_to({target}) failed: {e}");
            continue;
        }
        let mut resp = [0u8; 4096];
        match sock.recv_from(&mut resp) {
            Ok((n, _)) if n >= 12 => return Ok(resp[..n].to_vec()),
            Ok(_) => last_err = "Truncated upstream DNS response".into(),
            Err(e) => last_err = format!("recv_from({target}) failed: {e}"),
        }
    }
    Err(last_err)
}

fn build_servfail_reply(query: &[u8]) -> Option<Vec<u8>> {
    let (_, q_end) =
        parse_dns_question_domain(query).unwrap_or((String::new(), query.len().min(12)));
    let mut out = query[..q_end].to_vec();
    if out.len() < 12 {
        return None;
    }
    out[2] = (query[2] & 0x79) | 0x80;
    out[3] = 0x82; // RCODE=2 (SERVFAIL)
    out[6..12].fill(0);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use honeyshield_core::build_dns_query_packet;

    fn reserve_loopback_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    }

    #[test]
    fn rapid_disable_enable_cycles_always_rebind_and_filter() {
        let port = reserve_loopback_port();
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let mut srv = DnsFilterServer::with_bind_addr(
            addr,
            DnsFilterPolicy {
                enabled: false,
                ..Default::default()
            },
            vec![DnsBlocklistChunkEntry {
                domain: "doubleclick.net".into(),
                category: DnsFilterCategory::Ad,
            }],
        );

        let started = std::time::Instant::now();
        for cycle in 0..12 {
            let snap_on = srv.update_policy(DnsFilterPolicy {
                enabled: true,
                ..Default::default()
            });
            assert!(
                srv.is_actively_filtering(),
                "cycle {cycle}: expected active listener after enable: {snap_on:?}"
            );
            assert!(
                snap_on.bind_error.is_none() && !snap_on.fail_open_active,
                "cycle {cycle}: unexpected bind/fail-open error: {snap_on:?}"
            );

            // Send real UDP query for blocked tracker domain -> must get immediate NXDOMAIN (RCODE 3)
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            let _ = client.set_read_timeout(Some(Duration::from_secs(1)));
            let q = build_dns_query_packet(0x4100 + cycle as u16, "doubleclick.net", 1).unwrap();
            client.send_to(&q, SocketAddr::V4(addr)).unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = client.recv_from(&mut buf).expect("filtered reply");
            assert!(n >= 12);
            assert_eq!(buf[3] & 0x0f, 3, "expected NXDOMAIN (RCODE 3)");

            let snap_off = srv.update_policy(DnsFilterPolicy {
                enabled: false,
                ..Default::default()
            });
            assert!(!srv.is_actively_filtering());
            assert!(snap_off.listener_addr.is_none());
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "12 rapid stop/start cycles should wake promptly without 500ms spin per cycle"
        );
    }

    #[test]
    fn bind_failure_surfaces_explicit_bind_error_and_recovers_when_freed() {
        let blocker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = match blocker.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        };

        let mut srv = DnsFilterServer::with_bind_addr(
            addr,
            DnsFilterPolicy {
                enabled: false,
                ..Default::default()
            },
            Vec::new(),
        );
        let snap_fail = srv.update_policy(DnsFilterPolicy {
            enabled: true,
            ..Default::default()
        });
        assert!(snap_fail.fail_open_active);
        assert!(snap_fail.bind_error.is_some());
        assert!(snap_fail.fail_open_reason.is_some());
        assert!(snap_fail.listener_addr.is_none());
        assert!(!srv.is_actively_filtering());

        // Drop blocker socket and retry -> bind_error clears and filter becomes active.
        drop(blocker);
        let snap_ok = srv.reset_fail_open();
        assert!(snap_ok.bind_error.is_none());
        assert!(!snap_ok.fail_open_active);
        assert!(srv.is_actively_filtering());
    }
}

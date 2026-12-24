use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, RwLock};
use std::thread;
use std::time::Duration;

use honeyshield_core::{query_dns_udp, DnsQueryBind};
use windows_sys::Win32::Networking::WinSock::{
    bind as wsa_bind, closesocket, connect as wsa_connect, setsockopt, socket as wsa_socket,
    WSAStartup, AF_INET, INVALID_SOCKET, IPPROTO_IP, IPPROTO_TCP, SOCKADDR, SOCKADDR_IN,
    SOCKET_ERROR, SOCK_STREAM, WSADATA,
};

const IP_UNICAST_IF: i32 = 31;
static WSA_INIT: Once = Once::new();

fn ensure_wsa_started() {
    WSA_INIT.call_once(|| unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

/// Opens a TCP connection bound explicitly to `bind_v4` + `IP_UNICAST_IF(if_index)` so
/// traffic deterministically exits either the physical NIC or the WireGuardNT tunnel adapter.
pub fn connect_tcp_on_interface(
    dest: SocketAddrV4,
    bind_v4: Option<Ipv4Addr>,
    if_index: Option<u32>,
) -> Result<TcpStream, String> {
    ensure_wsa_started();
    unsafe {
        let sock = wsa_socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        if sock == INVALID_SOCKET {
            return Err("WSASocket/socket creation failed".into());
        }

        if let Some(idx) = if_index {
            let idx_be = idx.to_be();
            let rc = setsockopt(
                sock,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&idx_be as *const u32) as *const u8,
                std::mem::size_of::<u32>() as i32,
            );
            if rc == SOCKET_ERROR {
                closesocket(sock);
                return Err(format!("setsockopt(IP_UNICAST_IF={idx}) failed"));
            }
        }

        if let Some(local_ip) = bind_v4 {
            let mut local_sa: SOCKADDR_IN = std::mem::zeroed();
            local_sa.sin_family = AF_INET;
            local_sa.sin_port = 0;
            local_sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(local_ip.octets());
            let rc = wsa_bind(
                sock,
                (&local_sa as *const SOCKADDR_IN) as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            );
            if rc == SOCKET_ERROR {
                closesocket(sock);
                return Err(format!("bind({local_ip}:0) failed"));
            }
        }

        let mut remote_sa: SOCKADDR_IN = std::mem::zeroed();
        remote_sa.sin_family = AF_INET;
        remote_sa.sin_port = dest.port().to_be();
        remote_sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.ip().octets());
        let rc = wsa_connect(
            sock,
            (&remote_sa as *const SOCKADDR_IN) as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        );
        if rc == SOCKET_ERROR {
            closesocket(sock);
            return Err(format!("connect({dest}) failed"));
        }

        Ok(TcpStream::from_raw_socket(sock as RawSocket))
    }
}

#[derive(Debug, Default, Clone)]
pub struct SplitProxyContext {
    pub tunnel_active: bool,
    pub tunnel_if_index: Option<u32>,
    pub tunnel_v4: Option<Ipv4Addr>,
    pub tunnel_dns: Vec<Ipv4Addr>,
    pub phys_if_index: Option<u32>,
    pub phys_v4: Option<Ipv4Addr>,
    pub phys_dns: Vec<Ipv4Addr>,
    pub allow_bypass: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyRole {
    DirectBypass,
    TunnelBound,
}

struct RunningListener {
    port: u16,
    stop: Arc<AtomicBool>,
    listen_addr: String,
}

pub struct SplitProxyManager {
    ctx: Arc<RwLock<SplitProxyContext>>,
    bypass: Option<RunningListener>,
    tunnel: Option<RunningListener>,
}

impl SplitProxyManager {
    pub fn new() -> Self {
        Self {
            ctx: Arc::new(RwLock::new(SplitProxyContext::default())),
            bypass: None,
            tunnel: None,
        }
    }

    pub fn update_context(&self, next: SplitProxyContext) {
        if let Ok(mut g) = self.ctx.write() {
            *g = next;
        }
    }

    pub fn reconcile(
        &mut self,
        enabled: bool,
        bypass_port: u16,
        tunnel_port: u16,
    ) -> Result<(), String> {
        if !enabled {
            self.stop_all();
            return Ok(());
        }
        if self.bypass.as_ref().map(|b| b.port) != Some(bypass_port) {
            self.bypass = None;
            self.bypass = Some(start_listener(
                bypass_port,
                ProxyRole::DirectBypass,
                Arc::clone(&self.ctx),
            )?);
        }
        if self.tunnel.as_ref().map(|t| t.port) != Some(tunnel_port) {
            self.tunnel = None;
            self.tunnel = Some(start_listener(
                tunnel_port,
                ProxyRole::TunnelBound,
                Arc::clone(&self.ctx),
            )?);
        }
        Ok(())
    }

    pub fn stop_all(&mut self) {
        if let Some(b) = self.bypass.take() {
            b.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], b.port)),
                Duration::from_millis(80),
            );
        }
        if let Some(t) = self.tunnel.take() {
            t.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], t.port)),
                Duration::from_millis(80),
            );
        }
    }

    pub fn bypass_addr(&self) -> Option<String> {
        self.bypass.as_ref().map(|b| b.listen_addr.clone())
    }

    pub fn tunnel_addr(&self) -> Option<String> {
        self.tunnel.as_ref().map(|t| t.listen_addr.clone())
    }
}

impl Drop for SplitProxyManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn start_listener(
    port: u16,
    role: ProxyRole,
    ctx: Arc<RwLock<SplitProxyContext>>,
) -> Result<RunningListener, String> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let listener =
        TcpListener::bind(addr).map_err(|e| format!("Failed binding split proxy {addr}: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = incoming {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let ctx_bg = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _ = handle_proxy_client(stream, role, &ctx_bg);
                });
            }
        }
    });

    Ok(RunningListener {
        port,
        stop,
        listen_addr: addr.to_string(),
    })
}

fn dns_bind_for_role(role: ProxyRole, ctx: &SplitProxyContext) -> DnsQueryBind {
    match role {
        ProxyRole::DirectBypass => DnsQueryBind {
            local_ip: ctx.phys_v4.map(IpAddr::V4),
            if_index: ctx.phys_if_index,
        },
        ProxyRole::TunnelBound => DnsQueryBind {
            local_ip: ctx.tunnel_v4.map(IpAddr::V4),
            if_index: ctx.tunnel_if_index,
        },
    }
}

fn resolve_target_v4_with<F>(
    host: &str,
    port: u16,
    role: ProxyRole,
    ctx: &SplitProxyContext,
    mut query_dns: F,
) -> Result<SocketAddrV4, String>
where
    F: FnMut(IpAddr, &str, &DnsQueryBind) -> Result<Vec<IpAddr>, String>,
{
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(SocketAddrV4::new(v4, port));
    }

    let (servers, role_label) = match role {
        ProxyRole::DirectBypass => (&ctx.phys_dns, "physical NIC"),
        ProxyRole::TunnelBound => (&ctx.tunnel_dns, "tunnel"),
    };
    if servers.is_empty() {
        return Err(format!(
            "No {role_label} DNS servers available to resolve '{host}' (refusing system DNS fallback)."
        ));
    }

    let bind = dns_bind_for_role(role, ctx);
    let mut last_err: Option<String> = None;
    for &dns_ip in servers {
        match query_dns(IpAddr::V4(dns_ip), host, &bind) {
            Ok(ips) => {
                if let Some(IpAddr::V4(v4)) = ips.into_iter().find(|ip| ip.is_ipv4()) {
                    return Ok(SocketAddrV4::new(v4, port));
                }
                last_err = Some(format!("No IPv4 answer from {dns_ip}"));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    Err(format!(
        "{role_label} DNS resolution failed for '{host}' (refusing system DNS fallback): {}",
        last_err.unwrap_or_else(|| "no valid IPv4 answer".into())
    ))
}

fn resolve_target_v4(
    host: &str,
    port: u16,
    role: ProxyRole,
    ctx: &SplitProxyContext,
) -> Result<SocketAddrV4, String> {
    resolve_target_v4_with(host, port, role, ctx, |dns_ip, qhost, bind| {
        query_dns_udp(dns_ip, qhost, 1200, false, Some(bind))
    })
}

fn open_role_upstream(
    host: &str,
    port: u16,
    role: ProxyRole,
    ctx_arc: &RwLock<SplitProxyContext>,
) -> Result<TcpStream, String> {
    let ctx = ctx_arc
        .read()
        .map_err(|_| "Proxy context lock poisoned".to_string())?
        .clone();

    match role {
        ProxyRole::DirectBypass => {
            if !ctx.allow_bypass {
                return Err("Kill Switch prohibits Direct split bypass".into());
            }
            let target = resolve_target_v4(host, port, role, &ctx)?;
            connect_tcp_on_interface(target, ctx.phys_v4, ctx.phys_if_index)
        }
        ProxyRole::TunnelBound => {
            if !ctx.tunnel_active {
                return Err("Tunnel is not active".into());
            }
            let target = resolve_target_v4(host, port, role, &ctx)?;
            connect_tcp_on_interface(target, ctx.tunnel_v4, ctx.tunnel_if_index)
        }
    }
}

fn handle_proxy_client(
    client: TcpStream,
    role: ProxyRole,
    ctx: &RwLock<SplitProxyContext>,
) -> Result<(), String> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let mut first = [0u8; 1];
    if client.peek(&mut first).map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        handle_socks5(client, role, ctx)
    } else {
        handle_http_proxy(client, role, ctx)
    }
}

fn handle_socks5(
    mut client: TcpStream,
    role: ProxyRole,
    ctx: &RwLock<SplitProxyContext>,
) -> Result<(), String> {
    let mut ver_nmethods = [0u8; 2];
    client
        .read_exact(&mut ver_nmethods)
        .map_err(|e| e.to_string())?;
    if ver_nmethods[0] != 0x05 {
        return Err("Unsupported SOCKS version".into());
    }
    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    client.read_exact(&mut methods).map_err(|e| e.to_string())?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]);
        return Err("No acceptable SOCKS5 auth method".into());
    }
    client.write_all(&[0x05, 0x00]).map_err(|e| e.to_string())?;

    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Err("Only SOCKS5 CONNECT is supported".into());
    }

    let host = match hdr[3] {
        0x01 => {
            let mut ip4 = [0u8; 4];
            client.read_exact(&mut ip4).map_err(|e| e.to_string())?;
            Ipv4Addr::from(ip4).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut d = vec![0u8; len[0] as usize];
            client.read_exact(&mut d).map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&d).into_owned()
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return Err("IPv6 SOCKS5 targets not supported on IPv4 tunnel".into());
        }
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_b);

    match open_role_upstream(&host, port, role, ctx) {
        Ok(upstream) => {
            let _ = client.set_read_timeout(None);
            let _ = upstream.set_read_timeout(None);
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .map_err(|e| e.to_string())?;
            relay_bidirectional(client, upstream);
            Ok(())
        }
        Err(e) => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            Err(e)
        }
    }
}

fn build_forward_http_head(method: &str, path_rest: &str, version: &str, head: &str) -> String {
    let mut rebuilt = format!("{method} {path_rest} {version}\r\n");
    for line in head.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((hdr_name, _)) = line.split_once(':') {
            let trimmed = hdr_name.trim();
            if trimmed.eq_ignore_ascii_case("proxy-connection")
                || trimmed.eq_ignore_ascii_case("connection")
            {
                continue;
            }
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("Connection: close\r\n\r\n");
    rebuilt
}

fn handle_http_proxy(
    client: TcpStream,
    role: ProxyRole,
    ctx: &RwLock<SplitProxyContext>,
) -> Result<(), String> {
    handle_http_proxy_with(client, |host, port| {
        open_role_upstream(host, port, role, ctx)
    })
}

fn handle_http_proxy_with<F>(mut client: TcpStream, mut open_upstream: F) -> Result<(), String>
where
    F: FnMut(&str, u16) -> Result<TcpStream, String>,
{
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        let n = client.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err("HTTP proxy header too large".into());
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        match open_upstream(&host, port) {
            Ok(mut upstream) => {
                let _ = client.set_read_timeout(None);
                let _ = upstream.set_read_timeout(None);
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .map_err(|e| e.to_string())?;
                if buf.len() > header_end {
                    upstream
                        .write_all(&buf[header_end..])
                        .map_err(|e| e.to_string())?;
                }
                relay_bidirectional(client, upstream);
                Ok(())
            }
            Err(e) => {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
                Err(e)
            }
        }
    } else {
        // Plain HTTP proxy request (e.g., GET http://example.com/path HTTP/1.1)
        let stripped = uri.strip_prefix("http://").unwrap_or(uri);
        let (authority, path_rest) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/"),
        };
        let (host, port) = parse_host_port(authority, 80)?;
        match open_upstream(&host, port) {
            Ok(mut upstream) => {
                let _ = client.set_read_timeout(None);
                let _ = upstream.set_read_timeout(None);
                let rebuilt = build_forward_http_head(method, path_rest, version, &head);
                upstream
                    .write_all(rebuilt.as_bytes())
                    .map_err(|e| e.to_string())?;
                if buf.len() > header_end {
                    upstream
                        .write_all(&buf[header_end..])
                        .map_err(|e| e.to_string())?;
                }
                relay_bidirectional(client, upstream);
                Ok(())
            }
            Err(e) => {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
                Err(e)
            }
        }
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.to_string(), port));
        }
    }
    if trimmed.is_empty() {
        return Err("Empty proxy target host".into());
    }
    Ok((trimmed.to_string(), default_port))
}

fn relay_bidirectional(mut c: TcpStream, mut u: TcpStream) {
    let Ok(mut c2) = c.try_clone() else { return };
    let Ok(mut u2) = u.try_clone() else { return };
    let h = thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut u2);
        let _ = u2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut u, &mut c);
    let _ = c.shutdown(std::net::Shutdown::Write);
    let _ = h.join();
    // Silence unused AsRawSocket import on non-test builds cleanly.
    let _ = c.as_raw_socket();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_target_never_falls_back_to_system_dns() {
        let tunnel_ctx = SplitProxyContext {
            tunnel_if_index: Some(55),
            tunnel_v4: Some(Ipv4Addr::new(10, 2, 0, 2)),
            tunnel_dns: vec![Ipv4Addr::new(10, 2, 0, 1)],
            phys_if_index: Some(2),
            phys_v4: Some(Ipv4Addr::new(192, 168, 0, 101)),
            phys_dns: vec![Ipv4Addr::new(192, 168, 0, 1)],
            ..Default::default()
        };

        // IP literal passes directly without DNS queries.
        let lit = resolve_target_v4_with(
            "1.1.1.1",
            443,
            ProxyRole::TunnelBound,
            &tunnel_ctx,
            |_, _, _| panic!("should not query DNS for literal IPv4"),
        )
        .expect("literal passes");
        assert_eq!(lit, SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443));

        // TunnelBound binds strictly to tunnel_v4 + tunnel_if_index and never falls back to system DNS.
        let mut queried = Vec::new();
        let err_tun = resolve_target_v4_with(
            "localhost",
            80,
            ProxyRole::TunnelBound,
            &tunnel_ctx,
            |dns, _, bind| {
                queried.push((dns, *bind));
                Err("timeout".into())
            },
        )
        .unwrap_err();
        assert_eq!(
            queried,
            vec![(
                IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
                DnsQueryBind {
                    local_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))),
                    if_index: Some(55),
                }
            )]
        );
        assert!(err_tun.contains("refusing system DNS fallback"));

        // DirectBypass binds strictly to phys_v4 + phys_if_index and never queries tunnel_dns.
        queried.clear();
        let err_dir = resolve_target_v4_with(
            "localhost",
            443,
            ProxyRole::DirectBypass,
            &tunnel_ctx,
            |dns, _, bind| {
                queried.push((dns, *bind));
                Err("unreachable".into())
            },
        )
        .unwrap_err();
        assert_eq!(
            queried,
            vec![(
                IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
                DnsQueryBind {
                    local_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 101))),
                    if_index: Some(2),
                }
            )]
        );
        assert!(err_dir.contains("refusing system DNS fallback"));

        // Empty DNS server list rejects immediately without system DNS fallback.
        let empty_ctx = SplitProxyContext::default();
        assert!(resolve_target_v4_with(
            "localhost",
            80,
            ProxyRole::TunnelBound,
            &empty_ctx,
            |_, _, _| Ok(vec![])
        )
        .is_err());
    }

    #[test]
    fn http_connect_forwards_trailing_bytes_after_headers() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (proxy_stream, _) = proxy_listener.accept().unwrap();
            handle_http_proxy_with(proxy_stream, |_, _| {
                TcpStream::connect(up_addr).map_err(|e| e.to_string())
            })
        });

        let up_srv = thread::spawn(move || {
            let (mut up_sock, _) = up_listener.accept().unwrap();
            let mut got = Vec::new();
            let _ = up_sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut b = [0u8; 256];
            while let Ok(n) = up_sock.read(&mut b) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&b[..n]);
                if got.ends_with(b"EARLY_TLS_PAYLOAD") {
                    let _ = up_sock.write_all(b"UPSTREAM_ACK");
                    break;
                }
            }
            got
        });

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nEARLY_TLS_PAYLOAD")
            .unwrap();
        let mut resp = [0u8; 128];
        let mut total = Vec::new();
        while total.len() < b"HTTP/1.1 200 Connection Established\r\n\r\nUPSTREAM_ACK".len() {
            let n = client.read(&mut resp).unwrap();
            if n == 0 {
                break;
            }
            total.extend_from_slice(&resp[..n]);
        }
        drop(client);

        let received_up = up_srv.join().unwrap();
        assert_eq!(received_up, b"EARLY_TLS_PAYLOAD");
        assert!(String::from_utf8_lossy(&total)
            .starts_with("HTTP/1.1 200 Connection Established\r\n\r\nUPSTREAM_ACK"));
        assert!(srv.join().unwrap().is_ok());
    }

    #[test]
    fn plain_http_strips_existing_connection_header_before_adding_close() {
        let raw = concat!(
            "GET http://example.com/path HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "Connection: keep-alive\r\n",
            "X-Test: ok\r\n\r\n"
        );
        let rebuilt = build_forward_http_head("GET", "/path", "HTTP/1.1", raw);
        let conn_count = rebuilt
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("connection:"))
            .count();
        assert_eq!(conn_count, 1);
        assert!(rebuilt.contains("Connection: close\r\n\r\n"));
        assert!(!rebuilt.to_ascii_lowercase().contains("keep-alive"));
        assert!(!rebuilt.to_ascii_lowercase().contains("proxy-connection"));
        assert!(rebuilt.contains("X-Test: ok\r\n"));
    }
}

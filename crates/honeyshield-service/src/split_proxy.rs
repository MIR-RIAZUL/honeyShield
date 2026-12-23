use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, RwLock};
use std::thread;
use std::time::Duration;

use honeyshield_core::query_dns_udp;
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

fn resolve_target_v4(
    host: &str,
    port: u16,
    role: ProxyRole,
    ctx: &SplitProxyContext,
) -> Result<SocketAddrV4, String> {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(SocketAddrV4::new(v4, port));
    }

    if role == ProxyRole::DirectBypass {
        for &dns_ip in &ctx.phys_dns {
            if let Ok(ips) = query_dns_udp(IpAddr::V4(dns_ip), host, 1200, false) {
                if let Some(IpAddr::V4(v4)) = ips.into_iter().find(|ip| ip.is_ipv4()) {
                    return Ok(SocketAddrV4::new(v4, port));
                }
            }
        }
    } else {
        for &dns_ip in &ctx.tunnel_dns {
            if let Ok(ips) = query_dns_udp(IpAddr::V4(dns_ip), host, 1200, false) {
                if let Some(IpAddr::V4(v4)) = ips.into_iter().find(|ip| ip.is_ipv4()) {
                    return Ok(SocketAddrV4::new(v4, port));
                }
            }
        }
    }

    let resolved = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .find_map(|sa| match sa {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("No IPv4 address for {host}"))?;
    Ok(resolved)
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

fn handle_http_proxy(
    mut client: TcpStream,
    role: ProxyRole,
    ctx: &RwLock<SplitProxyContext>,
) -> Result<(), String> {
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

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        match open_role_upstream(&host, port, role, ctx) {
            Ok(upstream) => {
                let _ = client.set_read_timeout(None);
                let _ = upstream.set_read_timeout(None);
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .map_err(|e| e.to_string())?;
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
        match open_role_upstream(&host, port, role, ctx) {
            Ok(mut upstream) => {
                let _ = client.set_read_timeout(None);
                let _ = upstream.set_read_timeout(None);
                let version = parts.next().unwrap_or("HTTP/1.1");
                let mut rebuilt = format!("{method} {path_rest} {version}\r\n");
                for line in head.lines().skip(1) {
                    if line.is_empty() {
                        continue;
                    }
                    if line.to_ascii_lowercase().starts_with("proxy-connection:") {
                        continue;
                    }
                    rebuilt.push_str(line);
                    rebuilt.push_str("\r\n");
                }
                rebuilt.push_str("Connection: close\r\n\r\n");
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

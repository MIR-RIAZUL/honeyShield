use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterDnsInfo {
    pub friendly_name: String,
    pub is_up: bool,
    pub has_global_ipv6: bool,
    #[serde(default)]
    pub if_index: u32,
    #[serde(default)]
    pub local_v4: Option<Ipv4Addr>,
    pub dns_servers: Vec<IpAddr>,
}

/// Optional adapter binding constraints (source IP and/or Windows interface index)
/// used so split-tunnel DNS queries deterministically exit the chosen interface.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DnsQueryBind {
    pub local_ip: Option<IpAddr>,
    pub if_index: Option<u32>,
}

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

/// Encodes a standard RFC-1035 recursion-desired DNS query packet.
pub fn build_dns_query_packet(tx_id: u16, hostname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = hostname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid DNS query hostname.".to_string());
    }

    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("Invalid DNS label length.".to_string());
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if pos >= buf.len() || jumps > 32 {
            return None;
        }
        let len = buf[pos];
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + (len as usize);
        jumps += 1;
    }
}

fn read_dns_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = 0usize;
    let mut steps = 0usize;

    loop {
        if pos >= buf.len() || steps > 64 {
            return None;
        }
        steps += 1;
        let len = buf[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = u16::from_be_bytes([len & 0x3F, buf[pos + 1]]) as usize;
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            if ptr >= buf.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        if len == 0 {
            let final_pos = if jumped { end_pos } else { pos + 1 };
            return Some((labels.join("."), final_pos));
        }
        let l = len as usize;
        pos += 1;
        if pos + l > buf.len() {
            return None;
        }
        let label = std::str::from_utf8(&buf[pos..pos + l]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += l;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsParseError {
    Mismatch(String),
    ServerOrFormat(String),
}

fn parse_dns_ip_answers_checked(
    resp: &[u8],
    expected_id: u16,
    expected_question: Option<(&str, u16)>,
) -> Result<Vec<IpAddr>, DnsParseError> {
    if resp.len() < 12 {
        return Err(DnsParseError::Mismatch(
            "Truncated DNS response header.".to_string(),
        ));
    }
    let rx_id = u16::from_be_bytes([resp[0], resp[1]]);
    if rx_id != expected_id {
        return Err(DnsParseError::Mismatch(
            "Mismatched DNS transaction ID.".to_string(),
        ));
    }
    if (resp[2] & 0x80) == 0 {
        return Err(DnsParseError::Mismatch(
            "Received DNS packet without response (QR) flag.".to_string(),
        ));
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;

    if expected_question.is_some() && qdcount == 0 {
        return Err(DnsParseError::Mismatch(
            "DNS response missing question section.".to_string(),
        ));
    }

    for q_idx in 0..qdcount {
        let (qname, next_pos) = read_dns_name(resp, pos)
            .ok_or_else(|| DnsParseError::Mismatch("Malformed DNS question.".to_string()))?;
        if next_pos + 4 > resp.len() {
            return Err(DnsParseError::Mismatch(
                "Truncated DNS question.".to_string(),
            ));
        }
        let qtype = u16::from_be_bytes([resp[next_pos], resp[next_pos + 1]]);
        let qclass = u16::from_be_bytes([resp[next_pos + 2], resp[next_pos + 3]]);
        if q_idx == 0 {
            if let Some((exp_host, exp_qtype)) = expected_question {
                let norm_exp = exp_host.trim().trim_end_matches('.').to_ascii_lowercase();
                if qname != norm_exp || qtype != exp_qtype || qclass != DNS_CLASS_IN {
                    return Err(DnsParseError::Mismatch(
                        "DNS response question does not match query.".to_string(),
                    ));
                }
            }
        }
        pos = next_pos + 4;
    }

    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return Err(DnsParseError::ServerOrFormat(format!(
            "DNS server returned RCODE {rcode}."
        )));
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)
            .ok_or_else(|| DnsParseError::ServerOrFormat("Malformed DNS answer name.".into()))?;
        if pos + 10 > resp.len() {
            return Err(DnsParseError::ServerOrFormat(
                "Truncated DNS answer RR.".into(),
            ));
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return Err(DnsParseError::ServerOrFormat(
                "Truncated DNS answer RDATA.".into(),
            ));
        }
        if rclass == DNS_CLASS_IN {
            if rtype == DNS_TYPE_A && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    resp[pos],
                    resp[pos + 1],
                    resp[pos + 2],
                    resp[pos + 3],
                )));
            } else if rtype == DNS_TYPE_AAAA && rdlen == 16 {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&resp[pos..pos + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(raw)));
            }
        }
        pos += rdlen;
    }
    Ok(out)
}

/// Extracts A and AAAA answer IPs from an RFC-1035 DNS response packet.
pub fn parse_dns_ip_answers(resp: &[u8], expected_id: u16) -> Result<Vec<IpAddr>, String> {
    parse_dns_ip_answers_checked(resp, expected_id, None).map_err(|e| match e {
        DnsParseError::Mismatch(m) | DnsParseError::ServerOrFormat(m) => m,
    })
}

fn random_tx_id() -> Result<u16, String> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(|e| format!("OS RNG failure for DNS query ID: {e}"))?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(windows)]
fn apply_udp_unicast_if(sock: &UdpSocket, is_v6: bool, if_index: u32) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, SOCKET, SOCKET_ERROR,
    };

    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;
    let raw = sock.as_raw_socket() as SOCKET;
    let rc = unsafe {
        if is_v6 {
            let idx_host = if_index;
            setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&idx_host as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        } else {
            let idx_be = if_index.to_be();
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&idx_be as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        }
    };
    if rc == SOCKET_ERROR {
        return Err(format!(
            "setsockopt({}_UNICAST_IF={if_index}) failed",
            if is_v6 { "IPV6" } else { "IP" }
        ));
    }
    Ok(())
}

/// Sends a hardened UDP DNS query to an arbitrary `SocketAddr`, using OS CSPRNG transaction IDs,
/// `UdpSocket::connect` source filtering, reply ID/question validation, and optional adapter binding.
pub fn query_dns_udp_at(
    dest: SocketAddr,
    hostname: &str,
    timeout_ms: u32,
    want_v6: bool,
    bind: Option<&DnsQueryBind>,
) -> Result<Vec<IpAddr>, String> {
    let bind_addr = if dest.ip().is_loopback() {
        if dest.is_ipv6() {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        }
    } else {
        match (dest, bind.and_then(|b| b.local_ip)) {
            (SocketAddr::V4(_), Some(IpAddr::V4(v4))) => SocketAddr::V4(SocketAddrV4::new(v4, 0)),
            (SocketAddr::V6(_), Some(IpAddr::V6(v6))) => {
                SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, 0))
            }
            (SocketAddr::V4(_), _) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            (SocketAddr::V6(_), _) => {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            }
        }
    };

    let sock =
        UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind({bind_addr}) failed: {e}"))?;

    #[cfg(windows)]
    if !dest.ip().is_loopback() {
        if let Some(idx) = bind.and_then(|b| b.if_index).filter(|&i| i != 0) {
            apply_udp_unicast_if(&sock, dest.is_ipv6(), idx)?;
        }
    }

    let timeout = Duration::from_millis(timeout_ms.max(250) as u64);
    let _ = sock.set_write_timeout(Some(timeout));
    sock.connect(dest)
        .map_err(|e| format!("DNS UDP connect({dest}) failed: {e}"))?;

    let tx_id = random_tx_id()?;
    let qtype = if want_v6 { DNS_TYPE_AAAA } else { DNS_TYPE_A };
    let pkt = build_dns_query_packet(tx_id, hostname, qtype)?;
    sock.send(&pkt)
        .map_err(|e| format!("DNS UDP send failed (blocked/unreachable): {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(
                "DNS UDP recv failed: timed out waiting for matching response.".to_string(),
            );
        }
        let rem = (deadline - now).max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(rem));
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(format!("DNS UDP recv failed: {e}"));
                }
                continue;
            }
            Err(e) => return Err(format!("DNS UDP recv failed: {e}")),
        };

        match parse_dns_ip_answers_checked(&buf[..n], tx_id, Some((hostname, qtype))) {
            Ok(ips) => return Ok(ips),
            Err(DnsParseError::Mismatch(_)) => continue,
            Err(DnsParseError::ServerOrFormat(msg)) => return Err(msg),
        }
    }
}

/// Sends a direct UDP port 53 query, optionally bound to an explicit adapter IP / interface index.
pub fn query_dns_udp(
    server: IpAddr,
    hostname: &str,
    timeout_ms: u32,
    want_v6: bool,
    bind: Option<&DnsQueryBind>,
) -> Result<Vec<IpAddr>, String> {
    query_dns_udp_at(
        SocketAddr::new(server, 53),
        hostname,
        timeout_ms,
        want_v6,
        bind,
    )
}

#[cfg(windows)]
fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Lists active Windows network adapters alongside their configured DNS servers and
/// whether any non-link-local global IPv6 unicast address is assigned.
#[cfg(windows)]
pub fn list_active_adapter_dns() -> Result<Vec<AdapterDnsInfo>, String> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut size: u32 = 32 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut ret = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut size,
        );
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            ret = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            );
        }
        if ret != 0 {
            return Err(format!("GetAdaptersAddresses failed: Win32 {ret}"));
        }

        let mut adapters = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let entry = &*cur;
            let name = wide_ptr_to_string(entry.FriendlyName);
            let is_up = entry.OperStatus == IfOperStatusUp;
            let is_loopback = entry.IfType == 24;

            if is_up && !is_loopback {
                let mut dns_servers = Vec::new();
                let mut dns = entry.FirstDnsServerAddress;
                while !dns.is_null() {
                    let sa = (*dns).Address.lpSockaddr;
                    if !sa.is_null() {
                        match (*sa).sa_family {
                            AF_INET => {
                                let v4 = &*(sa.cast::<SOCKADDR_IN>());
                                let ip = Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes());
                                dns_servers.push(IpAddr::V4(ip));
                            }
                            AF_INET6 => {
                                let v6 = &*(sa.cast::<SOCKADDR_IN6>());
                                let ip = Ipv6Addr::from(v6.sin6_addr.u.Byte);
                                // Skip deprecated FEC0:: DNS auto placeholders
                                let seg0 = u16::from_be_bytes([ip.octets()[0], ip.octets()[1]]);
                                if (seg0 & 0xFFC0) != 0xFEC0 {
                                    dns_servers.push(IpAddr::V6(ip));
                                }
                            }
                            _ => {}
                        }
                    }
                    dns = (*dns).Next;
                }

                let mut local_v4 = None;
                let mut has_global_ipv6 = false;
                let mut uni = entry.FirstUnicastAddress;
                while !uni.is_null() {
                    let sa = (*uni).Address.lpSockaddr;
                    if !sa.is_null() {
                        match (*sa).sa_family {
                            AF_INET => {
                                let v4 = &*(sa.cast::<SOCKADDR_IN>());
                                let ip = Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes());
                                if !ip.is_loopback() && !ip.is_unspecified() && local_v4.is_none() {
                                    local_v4 = Some(ip);
                                }
                            }
                            AF_INET6 => {
                                let v6 = &*(sa.cast::<SOCKADDR_IN6>());
                                let octs = v6.sin6_addr.u.Byte;
                                // Global unicast 2000::/3 (not loopback/link-local fe80)
                                if (octs[0] & 0xE0) == 0x20 {
                                    has_global_ipv6 = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    uni = (*uni).Next;
                }

                adapters.push(AdapterDnsInfo {
                    friendly_name: name,
                    is_up,
                    has_global_ipv6,
                    if_index: entry.Anonymous1.Anonymous.IfIndex,
                    local_v4,
                    dns_servers,
                });
            }

            cur = entry.Next;
        }
        Ok(adapters)
    }
}

#[cfg(not(windows))]
pub fn list_active_adapter_dns() -> Result<Vec<AdapterDnsInfo>, String> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_a_record_response() {
        let q = build_dns_query_packet(0x1234, "vpn.example.org", DNS_TYPE_A).expect("query");
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Synthetic response echoing question + compressed A record 198.51.100.77
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // pointer to QNAME at offset 12
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLEN 4
            198, 51, 100, 77,
        ]);

        let ips = parse_dns_ip_answers(&resp, 0x1234).expect("parse");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    }

    #[test]
    fn rejects_mismatched_question_in_checked_parse() {
        let q = build_dns_query_packet(0x2233, "wrong.example.org", DNS_TYPE_A).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        let res =
            parse_dns_ip_answers_checked(&resp, 0x2233, Some(("right.example.org", DNS_TYPE_A)));
        assert!(matches!(res, Err(DnsParseError::Mismatch(_))));

        let res_type =
            parse_dns_ip_answers_checked(&resp, 0x2233, Some(("wrong.example.org", DNS_TYPE_AAAA)));
        assert!(matches!(res_type, Err(DnsParseError::Mismatch(_))));
    }

    #[test]
    fn ignores_spoofed_sender_mismatched_id_and_wrong_question_packets() {
        use std::thread;

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();

        let h = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = &buf[..n];
            let rx_id = u16::from_be_bytes([req[0], req[1]]);

            let make_reply = |tx_id: u16, dom: &str, ip: [u8; 4]| {
                let mut r = build_dns_query_packet(tx_id, dom, DNS_TYPE_A).unwrap();
                r[2] = 0x81;
                r[3] = 0x80;
                r[6] = 0x00;
                r[7] = 0x01;
                r.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                ]);
                r.extend_from_slice(&ip);
                r
            };

            let spoof_pkt = make_reply(rx_id, "vpn.example.org", [198, 51, 100, 99]);
            spoofer.send_to(&spoof_pkt, peer).unwrap();

            let bad_id_pkt = make_reply(rx_id ^ 0xFFFF, "vpn.example.org", [198, 51, 100, 98]);
            srv.send_to(&bad_id_pkt, peer).unwrap();

            let bad_q_pkt = make_reply(rx_id, "evil.example.org", [198, 51, 100, 97]);
            srv.send_to(&bad_q_pkt, peer).unwrap();

            let real_pkt = make_reply(rx_id, "vpn.example.org", [203, 0, 113, 42]);
            srv.send_to(&real_pkt, peer).unwrap();
            rx_id
        });

        let ans = query_dns_udp_at(srv_addr, "vpn.example.org", 1500, false, None)
            .expect("should accept authentic response after skipping spoofed/bogus packets");
        assert_eq!(ans, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
        let seen_id = h.join().unwrap();
        let id2 = random_tx_id().unwrap();
        let id3 = random_tx_id().unwrap();
        assert!(!(seen_id == 0x4853 && id2 == 0x4853 && id3 == 0x4853));
    }
}

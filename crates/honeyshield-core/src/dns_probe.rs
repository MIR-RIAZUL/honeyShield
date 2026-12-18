use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterDnsInfo {
    pub friendly_name: String,
    pub is_up: bool,
    pub has_global_ipv6: bool,
    pub dns_servers: Vec<IpAddr>,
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

/// Extracts A and AAAA answer IPs from an RFC-1035 DNS response packet.
pub fn parse_dns_ip_answers(resp: &[u8], expected_id: u16) -> Result<Vec<IpAddr>, String> {
    if resp.len() < 12 {
        return Err("Truncated DNS response header.".to_string());
    }
    let rx_id = u16::from_be_bytes([resp[0], resp[1]]);
    if rx_id != expected_id {
        return Err("Mismatched DNS transaction ID.".to_string());
    }
    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE {rcode}."));
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos).ok_or_else(|| "Malformed DNS question.".to_string())?;
        if pos + 4 > resp.len() {
            return Err("Truncated DNS question.".to_string());
        }
        pos += 4;
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos).ok_or_else(|| "Malformed DNS answer name.".to_string())?;
        if pos + 10 > resp.len() {
            return Err("Truncated DNS answer RR.".to_string());
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return Err("Truncated DNS answer RDATA.".to_string());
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

/// Sends a direct UDP port 53 query from the current process socket.
pub fn query_dns_udp(
    server: IpAddr,
    hostname: &str,
    timeout_ms: u32,
    want_v6: bool,
) -> Result<Vec<IpAddr>, String> {
    let bind_addr = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {e}"))?;
    let timeout = Duration::from_millis(timeout_ms.max(250) as u64);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let tx_id: u16 = 0x4853; // "HS"
    let qtype = if want_v6 { DNS_TYPE_AAAA } else { DNS_TYPE_A };
    let pkt = build_dns_query_packet(tx_id, hostname, qtype)?;
    let dest = SocketAddr::new(server, 53);
    sock.send_to(&pkt, dest)
        .map_err(|e| format!("DNS UDP send failed (blocked/unreachable): {e}"))?;

    let mut buf = [0u8; 1024];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("DNS UDP recv failed: {e}"))?;
    parse_dns_ip_answers(&buf[..n], tx_id)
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
                                let ip = Ipv4Addr::from(u32::from_ne_bytes(
                                    v4.sin_addr.S_un.S_addr.to_ne_bytes(),
                                ));
                                // Skip Windows legacy stateless site-local FEC0::/10 handled below for v6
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

                let mut has_global_ipv6 = false;
                let mut uni = entry.FirstUnicastAddress;
                while !uni.is_null() {
                    let sa = (*uni).Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET6 {
                        let v6 = &*(sa.cast::<SOCKADDR_IN6>());
                        let octs = v6.sin6_addr.u.Byte;
                        // Global unicast 2000::/3 (not loopback/link-local fe80)
                        if (octs[0] & 0xE0) == 0x20 {
                            has_global_ipv6 = true;
                        }
                    }
                    uni = (*uni).Next;
                }

                adapters.push(AdapterDnsInfo {
                    friendly_name: name,
                    is_up,
                    has_global_ipv6,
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
}

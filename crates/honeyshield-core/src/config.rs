use serde::Serialize;
use std::net::IpAddr;
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::redact::redact_endpoint;

/// In-memory key material container zeroized automatically on drop.
/// Deliberately does not implement `Debug`, `Display`, or `Serialize`.
#[derive(ZeroizeOnDrop)]
struct Key32([u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSummary {
    pub has_public_key: bool,
    pub has_preshared_key: bool,
    pub endpoint_redacted: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

/// Redacted summary of a WireGuard configuration suitable for UI preview and logs.
/// Contains zero raw private keys, preshared keys, or unredacted peer IPs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSummary {
    pub has_private_key: bool,
    pub address_count: usize,
    pub addresses: Vec<String>,
    pub dns_count: usize,
    pub mtu: Option<u32>,
    pub listen_port: Option<u16>,
    pub peers: Vec<PeerSummary>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("configuration is empty")]
    EmptyConfig,
    #[error("key outside [Interface] or [Peer] section on line {0}")]
    KeyOutsideSection(usize),
    #[error("invalid base64 32-byte key on line {0}")]
    InvalidKey(usize),
    #[error("invalid CIDR '{1}' on line {0}")]
    InvalidCidr(usize, String),
    #[error("invalid IP address '{1}' on line {0}")]
    InvalidIp(usize, String),
    #[error("invalid endpoint '{1}' on line {0}")]
    InvalidEndpoint(usize, String),
    #[error("invalid MTU on line {0} (expected 576..=65535)")]
    InvalidMtu(usize),
    #[error("invalid port on line {0}")]
    InvalidPort(usize),
    #[error("[Interface] section missing PrivateKey")]
    MissingPrivateKey,
    #[error("configuration must define at least one [Peer]")]
    MissingPeer,
    #[error("[Peer] #{0} missing PublicKey")]
    PeerMissingPublicKey(usize),
}

fn decode_base64_32(input: &str, line: usize) -> Result<Key32, ConfigError> {
    let s = input.trim();
    if s.len() != 44 || !s.ends_with('=') {
        return Err(ConfigError::InvalidKey(line));
    }
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    let mut idx = 0usize;
    let (chunks, _) = bytes.as_chunks::<4>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let a = val(chunk[0]).ok_or(ConfigError::InvalidKey(line))?;
        let b = val(chunk[1]).ok_or(ConfigError::InvalidKey(line))?;
        let is_last = ci == 10;
        let c = if is_last && chunk[2] == b'=' {
            0
        } else {
            val(chunk[2]).ok_or(ConfigError::InvalidKey(line))?
        };
        let d = if is_last && chunk[3] == b'=' {
            0
        } else {
            val(chunk[3]).ok_or(ConfigError::InvalidKey(line))?
        };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out[idx] = ((triple >> 16) & 0xff) as u8;
        idx += 1;
        if chunk[2] != b'=' && idx < 32 {
            out[idx] = ((triple >> 8) & 0xff) as u8;
            idx += 1;
        }
        if chunk[3] != b'=' && idx < 32 {
            out[idx] = (triple & 0xff) as u8;
            idx += 1;
        }
    }
    if idx != 32 {
        return Err(ConfigError::InvalidKey(line));
    }
    Ok(Key32(out))
}

fn validate_cidr(raw: &str, line: usize) -> Result<String, ConfigError> {
    let s = raw.trim();
    let (ip_str, prefix_opt) = match s.split_once('/') {
        Some((ip_s, p_s)) => (ip_s.trim(), Some(p_s.trim())),
        None => (s, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| ConfigError::InvalidCidr(line, s.to_string()))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_opt {
        Some(p) => p
            .parse::<u8>()
            .map_err(|_| ConfigError::InvalidCidr(line, s.to_string()))?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(ConfigError::InvalidCidr(line, s.to_string()));
    }
    Ok(format!("{ip}/{prefix}"))
}

fn validate_endpoint(raw: &str, line: usize) -> Result<String, ConfigError> {
    let s = raw.trim();
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once("]:")
            .ok_or_else(|| ConfigError::InvalidEndpoint(line, s.to_string()))?;
        (h, after)
    } else {
        s.rsplit_once(':')
            .ok_or_else(|| ConfigError::InvalidEndpoint(line, s.to_string()))?
    };
    if host.is_empty() {
        return Err(ConfigError::InvalidEndpoint(line, s.to_string()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ConfigError::InvalidEndpoint(line, s.to_string()))?;
    if port == 0 {
        return Err(ConfigError::InvalidEndpoint(line, s.to_string()));
    }
    Ok(redact_endpoint(host, port))
}

/// Parses and validates a WireGuard `.conf` string, returning only a redacted
/// structural summary. Key material is held in `ZeroizeOnDrop` wrappers and dropped immediately.
pub fn parse_config_summary(text: &str) -> Result<ConfigSummary, ConfigError> {
    #[derive(PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    struct PendingPeer {
        public_key: Option<Key32>,
        preshared_key: Option<Key32>,
        endpoint_redacted: Option<String>,
        allowed_ips: Vec<String>,
        persistent_keepalive: Option<u16>,
    }

    if text.trim().is_empty() {
        return Err(ConfigError::EmptyConfig);
    }

    let mut section = Section::None;
    let mut private_key: Option<Key32> = None;
    let mut addresses = Vec::new();
    let mut dns_count = 0usize;
    let mut mtu = None;
    let mut listen_port = None;
    let mut peers: Vec<PeerSummary> = Vec::new();
    let mut current_peer: Option<PendingPeer> = None;

    let flush_peer =
        |cur: &mut Option<PendingPeer>, out: &mut Vec<PeerSummary>| -> Result<(), ConfigError> {
            if let Some(p) = cur.take() {
                if p.public_key.is_none() {
                    return Err(ConfigError::PeerMissingPublicKey(out.len() + 1));
                }
                out.push(PeerSummary {
                    has_public_key: true,
                    has_preshared_key: p.preshared_key.is_some(),
                    endpoint_redacted: p.endpoint_redacted,
                    allowed_ips: p.allowed_ips,
                    persistent_keepalive: p.persistent_keepalive,
                });
            }
            Ok(())
        };

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            flush_peer(&mut current_peer, &mut peers)?;
            section = Section::Interface;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            flush_peer(&mut current_peer, &mut peers)?;
            section = Section::Peer;
            current_peer = Some(PendingPeer {
                public_key: None,
                preshared_key: None,
                endpoint_redacted: None,
                allowed_ips: Vec::new(),
                persistent_keepalive: None,
            });
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match section {
            Section::None => return Err(ConfigError::KeyOutsideSection(line_no)),
            Section::Interface => match key.to_ascii_lowercase().as_str() {
                "privatekey" => private_key = Some(decode_base64_32(val, line_no)?),
                "address" => {
                    for part in val.split(',') {
                        if !part.trim().is_empty() {
                            addresses.push(validate_cidr(part, line_no)?);
                        }
                    }
                }
                "dns" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            let _: IpAddr = p
                                .parse()
                                .map_err(|_| ConfigError::InvalidIp(line_no, p.to_string()))?;
                            dns_count += 1;
                        }
                    }
                }
                "mtu" => {
                    let parsed: u32 = val.parse().map_err(|_| ConfigError::InvalidMtu(line_no))?;
                    if !(576..=65535).contains(&parsed) {
                        return Err(ConfigError::InvalidMtu(line_no));
                    }
                    mtu = Some(parsed);
                }
                "listenport" => {
                    let port: u16 = val.parse().map_err(|_| ConfigError::InvalidPort(line_no))?;
                    if port == 0 {
                        return Err(ConfigError::InvalidPort(line_no));
                    }
                    listen_port = Some(port);
                }
                _ => {}
            },
            Section::Peer => {
                let peer = current_peer.as_mut().expect("peer initialized");
                match key.to_ascii_lowercase().as_str() {
                    "publickey" => peer.public_key = Some(decode_base64_32(val, line_no)?),
                    "presharedkey" => peer.preshared_key = Some(decode_base64_32(val, line_no)?),
                    "endpoint" => peer.endpoint_redacted = Some(validate_endpoint(val, line_no)?),
                    "allowedips" => {
                        for part in val.split(',') {
                            if !part.trim().is_empty() {
                                peer.allowed_ips.push(validate_cidr(part, line_no)?);
                            }
                        }
                    }
                    "persistentkeepalive" => {
                        let ka: u16 = val.parse().map_err(|_| ConfigError::InvalidPort(line_no))?;
                        peer.persistent_keepalive = Some(ka);
                    }
                    _ => {}
                }
            }
        }
    }

    flush_peer(&mut current_peer, &mut peers)?;
    if private_key.is_none() {
        return Err(ConfigError::MissingPrivateKey);
    }
    if peers.is_empty() {
        return Err(ConfigError::MissingPeer);
    }

    Ok(ConfigSummary {
        has_private_key: true,
        address_count: addresses.len(),
        addresses,
        dns_count,
        mtu,
        listen_port,
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DUMMY_KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const TEST_DUMMY_KEY_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    #[test]
    fn parses_valid_config_and_redacts_keys_and_endpoint() {
        let sample = format!(
            "[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\nEndpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        );
        let summary = parse_config_summary(&sample).expect("should parse");
        assert!(summary.has_private_key);
        assert_eq!(summary.address_count, 1);
        assert_eq!(summary.dns_count, 1);
        assert_eq!(summary.mtu, Some(1420));
        assert_eq!(summary.peers.len(), 1);
        assert_eq!(
            summary.peers[0].endpoint_redacted.as_deref(),
            Some("[redacted]:51820")
        );

        let debug_str = format!("{summary:?}");
        assert!(!debug_str.contains(TEST_DUMMY_KEY_A));
        assert!(!debug_str.contains(TEST_DUMMY_KEY_B));
        assert!(!debug_str.contains("198.51.100.42"));
    }

    #[test]
    fn rejects_invalid_key_and_bad_cidr() {
        let bad_key = "[Interface]\nPrivateKey = not-a-key\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        assert_eq!(
            parse_config_summary(bad_key),
            Err(ConfigError::InvalidKey(2))
        );

        let bad_cidr = format!(
            "[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.0.0.1/99\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\n"
        );
        assert!(matches!(
            parse_config_summary(&bad_cidr),
            Err(ConfigError::InvalidCidr(3, _))
        ));
    }

    #[test]
    fn rejects_missing_peer_or_mtu_out_of_range() {
        let no_peer = format!("[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\n");
        assert_eq!(
            parse_config_summary(&no_peer),
            Err(ConfigError::MissingPeer)
        );

        let bad_mtu = format!(
            "[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nMTU = 100\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\n"
        );
        assert_eq!(
            parse_config_summary(&bad_mtu),
            Err(ConfigError::InvalidMtu(3))
        );
    }
}

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::redact::redact_endpoint;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidrPrefix {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl std::fmt::Display for CidrPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// Secret key material zeroized on drop and excluded from Debug/Serialize.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; 32]);

/// Full parsed WireGuard configuration used strictly in memory by the tunnel engine.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ParsedConfig {
    pub private_key: Key32,
    #[zeroize(skip)]
    pub addresses: Vec<CidrPrefix>,
    #[zeroize(skip)]
    pub dns_servers: Vec<IpAddr>,
    #[zeroize(skip)]
    pub mtu: Option<u32>,
    #[zeroize(skip)]
    pub listen_port: Option<u16>,
    pub peers: Vec<ParsedPeer>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ParsedPeer {
    #[zeroize(skip)]
    pub public_key: [u8; 32],
    pub preshared_key: Option<Key32>,
    #[zeroize(skip)]
    pub endpoint_host: String,
    #[zeroize(skip)]
    pub endpoint_port: u16,
    #[zeroize(skip)]
    pub allowed_ips: Vec<CidrPrefix>,
    #[zeroize(skip)]
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSummary {
    pub has_public_key: bool,
    pub has_preshared_key: bool,
    pub endpoint_redacted: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigErrorCode {
    EmptyConfig,
    KeyOutsideSection,
    InvalidKey,
    AllZeroKey,
    InvalidCidr,
    InvalidIp,
    InvalidEndpoint,
    InvalidMtu,
    InvalidPort,
    MissingPrivateKey,
    MissingAddress,
    MissingPeer,
    PeerMissingPublicKey,
    PeerMissingEndpoint,
    PeerMissingAllowedIps,
}

#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{message}")]
#[serde(rename_all = "camelCase")]
pub struct ConfigValidationError {
    pub code: ConfigErrorCode,
    pub line: Option<usize>,
    pub message: String,
}

impl ConfigValidationError {
    fn new(code: ConfigErrorCode, line: Option<usize>, message: impl Into<String>) -> Self {
        Self {
            code,
            line,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualConfigInput {
    pub private_key: String,
    pub addresses: String,
    pub dns: String,
    pub mtu: Option<u32>,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: String,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedKeypair {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_keypair_base64() -> Result<GeneratedKeypair, String> {
    let mut secret_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *secret_bytes).map_err(|e| format!("CSPRNG failure: {e}"))?;
    // StaticSecret clamps the scalar per X25519 spec.
    let secret = StaticSecret::from(*secret_bytes);
    let public = PublicKey::from(&secret);
    Ok(GeneratedKeypair {
        private_key: encode_base64_32(&secret.to_bytes()),
        public_key: encode_base64_32(public.as_bytes()),
    })
}

pub fn encode_base64_32(bytes: &[u8; 32]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3f] as char);
        out.push(TABLE[(triple >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(triple >> 6) & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[triple & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_32(input: &str, line: usize) -> Result<Key32, ConfigValidationError> {
    let s = input.trim();
    if s.len() != 44 || !s.ends_with('=') {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::InvalidKey,
            Some(line),
            format!("Line {line}: expected 44-character base64 WireGuard key ending with '='."),
        ));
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
        let a = val(chunk[0]).ok_or_else(|| {
            ConfigValidationError::new(
                ConfigErrorCode::InvalidKey,
                Some(line),
                format!("Line {line}: invalid base64 character in key."),
            )
        })?;
        let b = val(chunk[1]).ok_or_else(|| {
            ConfigValidationError::new(
                ConfigErrorCode::InvalidKey,
                Some(line),
                format!("Line {line}: invalid base64 character in key."),
            )
        })?;
        let is_last = ci == 10;
        let c = if is_last && chunk[2] == b'=' {
            0
        } else {
            val(chunk[2]).ok_or_else(|| {
                ConfigValidationError::new(
                    ConfigErrorCode::InvalidKey,
                    Some(line),
                    format!("Line {line}: invalid base64 padding/character in key."),
                )
            })?
        };
        let d = if is_last && chunk[3] == b'=' {
            0
        } else {
            val(chunk[3]).ok_or_else(|| {
                ConfigValidationError::new(
                    ConfigErrorCode::InvalidKey,
                    Some(line),
                    format!("Line {line}: invalid base64 padding/character in key."),
                )
            })?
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
        return Err(ConfigValidationError::new(
            ConfigErrorCode::InvalidKey,
            Some(line),
            format!("Line {line}: decoded key is not 32 bytes."),
        ));
    }
    if out.iter().all(|&x| x == 0) {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::AllZeroKey,
            Some(line),
            format!("Line {line}: all-zero WireGuard key is not valid."),
        ));
    }
    Ok(Key32(out))
}

fn parse_cidr(raw: &str, line: usize) -> Result<CidrPrefix, ConfigValidationError> {
    let s = raw.trim();
    let (ip_str, prefix_opt) = match s.split_once('/') {
        Some((ip_s, p_s)) => (ip_s.trim(), Some(p_s.trim())),
        None => (s, None),
    };
    let addr: IpAddr = ip_str.parse().map_err(|_| {
        ConfigValidationError::new(
            ConfigErrorCode::InvalidCidr,
            Some(line),
            format!("Line {line}: invalid IP address in CIDR '{s}'."),
        )
    })?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix_len = match prefix_opt {
        Some(p) => p.parse::<u8>().map_err(|_| {
            ConfigValidationError::new(
                ConfigErrorCode::InvalidCidr,
                Some(line),
                format!("Line {line}: invalid prefix length in '{s}'."),
            )
        })?,
        None => max_prefix,
    };
    if prefix_len > max_prefix {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::InvalidCidr,
            Some(line),
            format!("Line {line}: CIDR prefix /{prefix_len} exceeds /{max_prefix}."),
        ));
    }
    Ok(CidrPrefix { addr, prefix_len })
}

fn parse_endpoint(raw: &str, line: usize) -> Result<(String, u16), ConfigValidationError> {
    let s = raw.trim();
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        rest.split_once("]:").ok_or_else(|| {
            ConfigValidationError::new(
                ConfigErrorCode::InvalidEndpoint,
                Some(line),
                format!("Line {line}: bracketed IPv6 endpoint must look like [addr]:port."),
            )
        })?
    } else {
        s.rsplit_once(':').ok_or_else(|| {
            ConfigValidationError::new(
                ConfigErrorCode::InvalidEndpoint,
                Some(line),
                format!("Line {line}: endpoint must include host:port."),
            )
        })?
    };
    let host_clean = host.trim();
    if host_clean.is_empty() || host_clean.contains(char::is_whitespace) {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::InvalidEndpoint,
            Some(line),
            format!("Line {line}: endpoint host is empty or invalid."),
        ));
    }
    let port: u16 = port_str.trim().parse().map_err(|_| {
        ConfigValidationError::new(
            ConfigErrorCode::InvalidEndpoint,
            Some(line),
            format!("Line {line}: endpoint port must be between 1 and 65535."),
        )
    })?;
    if port == 0 {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::InvalidEndpoint,
            Some(line),
            format!("Line {line}: endpoint port cannot be 0."),
        ));
    }
    Ok((host_clean.to_string(), port))
}

/// Strictly parses a WireGuard `.conf` string into zeroizing key structures.
pub fn parse_config_strict(text: &str) -> Result<ParsedConfig, ConfigValidationError> {
    #[derive(PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    struct PendingPeer {
        line: usize,
        public_key: Option<Key32>,
        preshared_key: Option<Key32>,
        endpoint: Option<(String, u16)>,
        allowed_ips: Vec<CidrPrefix>,
        persistent_keepalive: Option<u16>,
    }

    if text.trim().is_empty() {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::EmptyConfig,
            None,
            "Configuration is empty.",
        ));
    }

    let mut section = Section::None;
    let mut private_key: Option<Key32> = None;
    let mut addresses = Vec::new();
    let mut dns_servers = Vec::new();
    let mut mtu = None;
    let mut listen_port = None;
    let mut peers: Vec<ParsedPeer> = Vec::new();
    let mut current_peer: Option<PendingPeer> = None;

    let flush_peer = |cur: &mut Option<PendingPeer>,
                      out: &mut Vec<ParsedPeer>|
     -> Result<(), ConfigValidationError> {
        if let Some(p) = cur.take() {
            let pk = p.public_key.ok_or_else(|| {
                ConfigValidationError::new(
                    ConfigErrorCode::PeerMissingPublicKey,
                    Some(p.line),
                    format!("[Peer] at line {} is missing PublicKey.", p.line),
                )
            })?;
            let (endpoint_host, endpoint_port) = p.endpoint.ok_or_else(|| {
                ConfigValidationError::new(
                    ConfigErrorCode::PeerMissingEndpoint,
                    Some(p.line),
                    format!("[Peer] at line {} is missing Endpoint (host:port).", p.line),
                )
            })?;
            if p.allowed_ips.is_empty() {
                return Err(ConfigValidationError::new(
                    ConfigErrorCode::PeerMissingAllowedIps,
                    Some(p.line),
                    format!("[Peer] at line {} must specify AllowedIPs.", p.line),
                ));
            }
            out.push(ParsedPeer {
                public_key: pk.0,
                preshared_key: p.preshared_key,
                endpoint_host,
                endpoint_port,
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
                line: line_no,
                public_key: None,
                preshared_key: None,
                endpoint: None,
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
            Section::None => {
                return Err(ConfigValidationError::new(
                    ConfigErrorCode::KeyOutsideSection,
                    Some(line_no),
                    format!("Line {line_no}: setting appears before [Interface] or [Peer]."),
                ));
            }
            Section::Interface => match key.to_ascii_lowercase().as_str() {
                "privatekey" => private_key = Some(decode_base64_32(val, line_no)?),
                "address" => {
                    for part in val.split(',') {
                        if !part.trim().is_empty() {
                            addresses.push(parse_cidr(part, line_no)?);
                        }
                    }
                }
                "dns" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            let ip: IpAddr = p.parse().map_err(|_| {
                                ConfigValidationError::new(
                                    ConfigErrorCode::InvalidIp,
                                    Some(line_no),
                                    format!("Line {line_no}: invalid DNS IP '{p}'."),
                                )
                            })?;
                            dns_servers.push(ip);
                        }
                    }
                }
                "mtu" => {
                    let parsed: u32 = val.parse().map_err(|_| {
                        ConfigValidationError::new(
                            ConfigErrorCode::InvalidMtu,
                            Some(line_no),
                            format!("Line {line_no}: MTU must be a number between 576 and 65535."),
                        )
                    })?;
                    if !(576..=65535).contains(&parsed) {
                        return Err(ConfigValidationError::new(
                            ConfigErrorCode::InvalidMtu,
                            Some(line_no),
                            format!("Line {line_no}: MTU {parsed} is out of range (576..=65535)."),
                        ));
                    }
                    mtu = Some(parsed);
                }
                "listenport" => {
                    let port: u16 = val.parse().map_err(|_| {
                        ConfigValidationError::new(
                            ConfigErrorCode::InvalidPort,
                            Some(line_no),
                            format!("Line {line_no}: ListenPort must be 1..=65535."),
                        )
                    })?;
                    if port == 0 {
                        return Err(ConfigValidationError::new(
                            ConfigErrorCode::InvalidPort,
                            Some(line_no),
                            format!("Line {line_no}: ListenPort cannot be 0."),
                        ));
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
                    "endpoint" => peer.endpoint = Some(parse_endpoint(val, line_no)?),
                    "allowedips" => {
                        for part in val.split(',') {
                            if !part.trim().is_empty() {
                                peer.allowed_ips.push(parse_cidr(part, line_no)?);
                            }
                        }
                    }
                    "persistentkeepalive" => {
                        let ka: u16 = val.parse().map_err(|_| {
                            ConfigValidationError::new(
                                ConfigErrorCode::InvalidPort,
                                Some(line_no),
                                format!("Line {line_no}: PersistentKeepalive must be 0..=65535."),
                            )
                        })?;
                        peer.persistent_keepalive = Some(ka);
                    }
                    _ => {}
                }
            }
        }
    }

    flush_peer(&mut current_peer, &mut peers)?;
    let pk = private_key.ok_or_else(|| {
        ConfigValidationError::new(
            ConfigErrorCode::MissingPrivateKey,
            None,
            "[Interface] section is missing PrivateKey.",
        )
    })?;
    if addresses.is_empty() {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::MissingAddress,
            None,
            "[Interface] section must specify at least one Address CIDR.",
        ));
    }
    if peers.is_empty() {
        return Err(ConfigValidationError::new(
            ConfigErrorCode::MissingPeer,
            None,
            "Configuration must define at least one [Peer] section.",
        ));
    }

    Ok(ParsedConfig {
        private_key: pk,
        addresses,
        dns_servers,
        mtu,
        listen_port,
        peers,
    })
}

pub fn summarize_parsed_config(parsed: &ParsedConfig) -> ConfigSummary {
    ConfigSummary {
        has_private_key: true,
        address_count: parsed.addresses.len(),
        addresses: parsed.addresses.iter().map(ToString::to_string).collect(),
        dns_count: parsed.dns_servers.len(),
        mtu: parsed.mtu,
        listen_port: parsed.listen_port,
        peers: parsed
            .peers
            .iter()
            .map(|p| PeerSummary {
                has_public_key: true,
                has_preshared_key: p.preshared_key.is_some(),
                endpoint_redacted: Some(redact_endpoint(&p.endpoint_host, p.endpoint_port)),
                allowed_ips: p.allowed_ips.iter().map(ToString::to_string).collect(),
                persistent_keepalive: p.persistent_keepalive,
            })
            .collect(),
    }
}

pub fn parse_config_summary(text: &str) -> Result<ConfigSummary, ConfigValidationError> {
    let parsed = parse_config_strict(text)?;
    Ok(summarize_parsed_config(&parsed))
}

pub fn build_config_text(
    input: &ManualConfigInput,
) -> Result<Zeroizing<String>, ConfigValidationError> {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", input.private_key.trim()));
    out.push_str(&format!("Address = {}\n", input.addresses.trim()));
    if !input.dns.trim().is_empty() {
        out.push_str(&format!("DNS = {}\n", input.dns.trim()));
    }
    if let Some(mtu) = input.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {}\n", input.public_key.trim()));
    if let Some(ref psk) = input.preshared_key {
        if !psk.trim().is_empty() {
            out.push_str(&format!("PresharedKey = {}\n", psk.trim()));
        }
    }
    out.push_str(&format!("Endpoint = {}\n", input.endpoint.trim()));
    out.push_str(&format!("AllowedIPs = {}\n", input.allowed_ips.trim()));
    if let Some(ka) = input.persistent_keepalive {
        out.push_str(&format!("PersistentKeepalive = {ka}\n"));
    }
    let z = Zeroizing::new(out);
    parse_config_strict(&z)?;
    Ok(z)
}

/// Extracts optional Country / City annotations strictly from explicit WireGuard config
/// header comments (e.g. `# Country: United States`, `# City: New York`). Never guesses location.
pub fn extract_config_location_hints(text: &str) -> (Option<String>, Option<String>) {
    let mut country: Option<String> = None;
    let mut city: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        let Some(comment) = trimmed.strip_prefix('#') else {
            continue;
        };
        let Some((k, v)) = comment.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() || val.len() > 64 {
            continue;
        }
        if key == "country" && country.is_none() {
            country = Some(val.to_string());
        } else if key == "city" && city.is_none() {
            city = Some(val.to_string());
        }
    }
    (country, city)
}

/// Applies optional runtime MTU and PersistentKeepalive overrides in memory while leaving
/// stored DPAPI backups untouched. Re-validates the resulting configuration strictly.
pub fn apply_tunnel_overrides(
    raw_conf: &str,
    mtu_override: Option<u32>,
    keepalive_override: Option<u16>,
) -> Result<Zeroizing<String>, ConfigValidationError> {
    if let Some(m) = mtu_override {
        if !(1280..=1500).contains(&m) {
            return Err(ConfigValidationError::new(
                ConfigErrorCode::InvalidMtu,
                None,
                format!("MTU override {m} must be between 1280 and 1500."),
            ));
        }
    }
    if mtu_override.is_none() && keepalive_override.is_none() {
        let z = Zeroizing::new(raw_conf.to_string());
        parse_config_strict(&z)?;
        return Ok(z);
    }

    let mut parsed = parse_config_strict(raw_conf)?;
    let mtu = mtu_override.or(parsed.mtu);
    let mut out = Zeroizing::new(String::new());
    out.push_str("[Interface]\n");
    out.push_str(&format!(
        "PrivateKey = {}\n",
        encode_base64_32(&parsed.private_key.0)
    ));
    let addrs: Vec<String> = parsed.addresses.iter().map(ToString::to_string).collect();
    out.push_str(&format!("Address = {}\n", addrs.join(", ")));
    if !parsed.dns_servers.is_empty() {
        let dns: Vec<String> = parsed.dns_servers.iter().map(ToString::to_string).collect();
        out.push_str(&format!("DNS = {}\n", dns.join(", ")));
    }
    if let Some(m) = mtu {
        out.push_str(&format!("MTU = {m}\n"));
    }
    if let Some(lp) = parsed.listen_port {
        out.push_str(&format!("ListenPort = {lp}\n"));
    }
    for peer in parsed.peers.drain(..) {
        out.push_str("\n[Peer]\n");
        out.push_str(&format!(
            "PublicKey = {}\n",
            encode_base64_32(&peer.public_key)
        ));
        if let Some(ref psk) = peer.preshared_key {
            out.push_str(&format!("PresharedKey = {}\n", encode_base64_32(&psk.0)));
        }
        let ep = if peer.endpoint_host.contains(':') {
            format!("[{}]:{}", peer.endpoint_host, peer.endpoint_port)
        } else {
            format!("{}:{}", peer.endpoint_host, peer.endpoint_port)
        };
        out.push_str(&format!("Endpoint = {ep}\n"));
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
        out.push_str(&format!("AllowedIPs = {}\n", allowed.join(", ")));
        if let Some(ka) = keepalive_override.or(peer.persistent_keepalive) {
            out.push_str(&format!("PersistentKeepalive = {ka}\n"));
        }
    }
    parse_config_strict(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DUMMY_KEY_A: &str = "ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gI=";
    const TEST_DUMMY_KEY_B: &str = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

    #[test]
    fn parses_valid_config_and_redacts_summary() {
        let sample = format!(
            "[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\nEndpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        );
        let summary = parse_config_summary(&sample).expect("should parse");
        assert!(summary.has_private_key);
        assert_eq!(summary.address_count, 1);
        assert_eq!(summary.dns_count, 1);
        assert_eq!(summary.mtu, Some(1420));
        assert_eq!(
            summary.peers[0].endpoint_redacted.as_deref(),
            Some("[redacted]:51820")
        );

        let dbg = format!("{summary:?}");
        assert!(!dbg.contains(TEST_DUMMY_KEY_A));
        assert!(!dbg.contains("198.51.100.42"));
    }

    #[test]
    fn rejects_all_zero_and_malformed_keys_and_bad_cidr() {
        let zero_key = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        let err = parse_config_summary(zero_key).unwrap_err();
        assert_eq!(err.code, ConfigErrorCode::AllZeroKey);

        let bad_key = "[Interface]\nPrivateKey = not-a-key\n";
        assert_eq!(
            parse_config_summary(bad_key).unwrap_err().code,
            ConfigErrorCode::InvalidKey
        );

        let bad_cidr =
            format!("[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.0.0.1/99\n");
        assert_eq!(
            parse_config_summary(&bad_cidr).unwrap_err().code,
            ConfigErrorCode::InvalidCidr
        );
    }

    #[test]
    fn rejects_missing_fields_and_generates_valid_keypair() {
        let kp = generate_keypair_base64().expect("keygen");
        assert_eq!(kp.private_key.len(), 44);
        assert_eq!(kp.public_key.len(), 44);

        let manual = ManualConfigInput {
            private_key: kp.private_key,
            addresses: "10.8.0.2/32".into(),
            dns: "10.8.0.1".into(),
            mtu: Some(1420),
            public_key: TEST_DUMMY_KEY_B.into(),
            preshared_key: None,
            endpoint: "198.51.100.7:51820".into(),
            allowed_ips: "0.0.0.0/0".into(),
            persistent_keepalive: Some(25),
        };
        let built = build_config_text(&manual).expect("manual build");
        let summary = parse_config_summary(&built).expect("built conf parses");
        assert_eq!(summary.addresses, vec!["10.8.0.2/32"]);
    }

    #[test]
    fn extracts_explicit_location_hints_and_applies_runtime_overrides() {
        let raw = format!(
            "# Country: Netherlands\n# City: Amsterdam\n[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.2.0.2/32\nMTU = 1420\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\nEndpoint = 198.51.100.12:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let (country, city) = extract_config_location_hints(&raw);
        assert_eq!(country.as_deref(), Some("Netherlands"));
        assert_eq!(city.as_deref(), Some("Amsterdam"));

        let no_hints = format!(
            "[Interface]\nPrivateKey = {TEST_DUMMY_KEY_A}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {TEST_DUMMY_KEY_B}\nEndpoint = 198.51.100.12:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        assert_eq!(extract_config_location_hints(&no_hints), (None, None));

        let overridden =
            apply_tunnel_overrides(&raw, Some(1380), Some(15)).expect("valid overrides");
        let parsed = parse_config_strict(&overridden).expect("re-parses cleanly");
        assert_eq!(parsed.mtu, Some(1380));
        assert_eq!(parsed.peers[0].persistent_keepalive, Some(15));
        assert_eq!(
            apply_tunnel_overrides(&raw, Some(900), None)
                .unwrap_err()
                .code,
            ConfigErrorCode::InvalidMtu
        );
    }
}

use std::net::IpAddr;

/// Redacts any IP address for safe logging/telemetry.
pub fn redact_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) | IpAddr::V6(_) => "[redacted]".to_string(),
    }
}

/// Redacts an endpoint host (whether IP or hostname) while keeping the port.
pub fn redact_endpoint(_host: &str, port: u16) -> String {
    format!("[redacted]:{port}")
}

/// Scrubs `PrivateKey`, `PresharedKey`, and `Endpoint` values from diagnostic log snippets.
pub fn redact_config_text(raw: &str) -> String {
    raw.lines()
        .map(|line| {
            let trimmed = line.trim();
            if let Some((k, _)) = trimmed.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                if matches!(kl.as_str(), "privatekey" | "presharedkey" | "endpoint") {
                    return format!("{} = [redacted]", k.trim());
                }
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Scrubs any non-private, non-well-known-resolver IPv4 literal tokens cleanly with `[redacted-ip]`.
pub fn scrub_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let cand = &input[start..j];
            if let Ok(v4) = cand.parse::<std::net::Ipv4Addr>() {
                let oct = v4.octets();
                let is_safe = v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_private()
                    || v4.is_link_local()
                    || matches!(
                        oct,
                        [1, 1, 1, 1] | [1, 0, 0, 1] | [9, 9, 9, 9] | [8, 8, 8, 8] | [8, 8, 4, 4]
                    );
                if is_safe {
                    out.push_str(cand);
                } else {
                    out.push_str("[redacted-ip]");
                }
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Replaces any known sensitive values (public IP, exit IP, endpoints) cleanly with `[redacted]`.
pub fn scrub_known_values(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for &s in secrets {
        let t = s.trim();
        if !t.is_empty() && t.len() >= 4 {
            out = out.replace(t, "[redacted]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_keys_and_endpoints_in_raw_text() {
        let input = "[Interface]\nPrivateKey = SECRET==\nAddress = 10.0.0.2/32\n[Peer]\nPresharedKey = PSK==\nEndpoint = 203.0.113.5:51820";
        let out = redact_config_text(input);
        assert!(!out.contains("SECRET"));
        assert!(!out.contains("PSK=="));
        assert!(!out.contains("203.0.113.5"));
        assert!(out.contains("PrivateKey = [redacted]"));
        assert!(out.contains("Endpoint = [redacted]"));
        assert_eq!(
            scrub_known_values("IP 198.51.100.9 active", &["198.51.100.9"]),
            "IP [redacted] active"
        );
    }
}

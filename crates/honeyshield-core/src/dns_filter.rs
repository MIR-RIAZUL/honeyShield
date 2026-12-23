use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use honeyshield_shared::{DnsBlocklistChunkEntry, DnsFilterCategory, DnsFilterPolicy};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltInBlocklistFeed {
    pub id: &'static str,
    pub name: &'static str,
    pub category: DnsFilterCategory,
    pub url: &'static str,
    pub license: &'static str,
}

pub const BUILT_IN_FEEDS: &[BuiltInBlocklistFeed] = &[
    BuiltInBlocklistFeed {
        id: "stevenblack-ads-trackers",
        name: "StevenBlack Hosts (Ads & Malware)",
        category: DnsFilterCategory::Ad,
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        license: "MIT",
    },
    BuiltInBlocklistFeed {
        id: "blocklistproject-tracking",
        name: "BlocklistProject Tracking",
        category: DnsFilterCategory::Tracker,
        url: "https://blocklistproject.github.io/Lists/tracking.txt",
        license: "Unlicense / MIT",
    },
    BuiltInBlocklistFeed {
        id: "urlhaus-malware",
        name: "URLHaus abuse.ch Filter",
        category: DnsFilterCategory::Malware,
        url: "https://curben.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
        license: "CC0-1.0",
    },
    BuiltInBlocklistFeed {
        id: "phishing-database",
        name: "Phishing.Database Active",
        category: DnsFilterCategory::Phishing,
        url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        license: "MIT",
    },
    BuiltInBlocklistFeed {
        id: "blocklistproject-ransomware-botnet",
        name: "BlocklistProject Ransomware / Botnet",
        category: DnsFilterCategory::Botnet,
        url: "https://blocklistproject.github.io/Lists/ransomware.txt",
        license: "Unlicense / MIT",
    },
    BuiltInBlocklistFeed {
        id: "stevenblack-adult",
        name: "StevenBlack Adult Alternates",
        category: DnsFilterCategory::Adult,
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        license: "MIT",
    },
    BuiltInBlocklistFeed {
        id: "stevenblack-social",
        name: "StevenBlack Social Alternates",
        category: DnsFilterCategory::Social,
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
        license: "MIT",
    },
];

pub fn starter_domains_for_category(cat: DnsFilterCategory) -> &'static [&'static str] {
    match cat {
        DnsFilterCategory::Ad => &[
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "pagead2.googlesyndication.com",
            "adnxs.com",
            "adsrvr.org",
            "criteo.com",
            "taboola.com",
            "outbrain.com",
            "pubmatic.com",
            "rubiconproject.com",
            "ads.yahoo.com",
            "media.net",
            "moatads.com",
        ],
        DnsFilterCategory::Tracker => &[
            "google-analytics.com",
            "ssl.google-analytics.com",
            "www.google-analytics.com",
            "googletagmanager.com",
            "analytics.google.com",
            "mixpanel.com",
            "api.mixpanel.com",
            "segment.io",
            "api.segment.io",
            "amplitude.com",
            "hotjar.com",
            "scorecardresearch.com",
            "clarity.ms",
            "pixel.facebook.com",
            "connect.facebook.net",
            "bat.bing.com",
            "analytics.tiktok.com",
            "telemetry.mozilla.org",
            "app-measurement.com",
        ],
        DnsFilterCategory::Malware => &[
            "malware.wicar.org",
            "testsafebrowsing.appspot.com",
            "malwaredomainlist.com",
            "download-malware-test.invalid",
        ],
        DnsFilterCategory::Phishing => &["phishing.testcategory.com", "phishtank-test.invalid"],
        DnsFilterCategory::Botnet => &["botnet-c2-sinkhole.invalid", "conficker-sinkhole.invalid"],
        DnsFilterCategory::Adult => &["adult-example-filter.invalid"],
        DnsFilterCategory::Social => {
            &["tiktok.com", "snapchat.com", "instagram.com", "threads.net"]
        }
        DnsFilterCategory::Custom => &[],
    }
}

/// Normalizes a domain string cleanly; returns `None` for comments, localhost, IP literals, or invalid labels.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if matches!(
        s.as_str(),
        "localhost" | "localhost.localdomain" | "local" | "broadcasthost" | "ip6-localhost"
    ) {
        return None;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !s.contains('.') {
        return None;
    }
    let valid = s.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if valid {
        Some(s)
    } else {
        None
    }
}

/// Parses hosts-file (`0.0.0.0 dom`), AdGuard DNS (`||dom^`), and plain domain-per-line blocklists fail-open.
pub fn parse_blocklist_text(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split('!')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() || line.starts_with("@@") {
            continue;
        }
        let candidate = if let Some(rest) = line.strip_prefix("||") {
            rest.split('^').next().unwrap_or("")
        } else {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].parse::<std::net::IpAddr>().is_ok() {
                parts[1]
            } else if parts.len() == 1 {
                parts[0]
            } else {
                ""
            }
        };
        if let Some(dom) = normalize_domain(candidate) {
            if seen.insert(dom.clone()) {
                out.push(dom);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFilterDecision {
    AllowedByAllowlist {
        matched_rule: String,
    },
    PausedPassThrough,
    DisabledPassThrough,
    Blocked {
        category: DnsFilterCategory,
        matched_rule: String,
    },
    PassThrough,
}

#[derive(Debug, Default, Clone)]
pub struct DnsFilterMatcher {
    pub enabled: bool,
    pub paused: bool,
    allowlist: HashSet<String>,
    sets: HashMap<DnsFilterCategory, HashSet<String>>,
}

impl DnsFilterMatcher {
    pub fn build(policy: &DnsFilterPolicy, extra_entries: &[DnsBlocklistChunkEntry]) -> Self {
        let mut allowlist = HashSet::new();
        for d in &policy.allowlist {
            if let Some(norm) = normalize_domain(d) {
                allowlist.insert(norm);
            }
        }

        let mut sets: HashMap<DnsFilterCategory, HashSet<String>> = HashMap::new();
        let enabled_cats = [
            (DnsFilterCategory::Malware, policy.categories.malware),
            (DnsFilterCategory::Phishing, policy.categories.phishing),
            (DnsFilterCategory::Botnet, policy.categories.botnet),
            (DnsFilterCategory::Tracker, policy.categories.trackers),
            (DnsFilterCategory::Ad, policy.categories.ads),
            (DnsFilterCategory::Adult, policy.categories.adult),
            (DnsFilterCategory::Social, policy.categories.social),
        ];

        for (cat, is_on) in enabled_cats {
            if is_on {
                let set = sets.entry(cat).or_default();
                for &d in starter_domains_for_category(cat) {
                    set.insert(d.to_string());
                }
            }
        }

        let custom_set = sets.entry(DnsFilterCategory::Custom).or_default();
        for d in &policy.custom_block_domains {
            if let Some(norm) = normalize_domain(d) {
                custom_set.insert(norm);
            }
        }

        for entry in extra_entries {
            let cat_enabled = match entry.category {
                DnsFilterCategory::Ad => policy.categories.ads,
                DnsFilterCategory::Tracker => policy.categories.trackers,
                DnsFilterCategory::Malware => policy.categories.malware,
                DnsFilterCategory::Phishing => policy.categories.phishing,
                DnsFilterCategory::Botnet => policy.categories.botnet,
                DnsFilterCategory::Adult => policy.categories.adult,
                DnsFilterCategory::Social => policy.categories.social,
                DnsFilterCategory::Custom => true,
            };
            if cat_enabled {
                if let Some(norm) = normalize_domain(&entry.domain) {
                    sets.entry(entry.category).or_default().insert(norm);
                }
            }
        }

        Self {
            enabled: policy.enabled,
            paused: policy.paused,
            allowlist,
            sets,
        }
    }

    pub fn total_rules_loaded(&self) -> u64 {
        self.sets.values().map(|s| s.len() as u64).sum()
    }

    /// Evaluates a domain with strict Allowlist-always-wins precedence across suffix chains.
    pub fn evaluate(&self, raw_domain: &str) -> DnsFilterDecision {
        let Some(dom) = normalize_domain(raw_domain) else {
            return DnsFilterDecision::PassThrough;
        };

        // Allowlist always wins across exact match or any parent suffix.
        for candidate in suffix_chain(&dom) {
            if self.allowlist.contains(candidate) {
                return DnsFilterDecision::AllowedByAllowlist {
                    matched_rule: candidate.to_string(),
                };
            }
        }

        if !self.enabled {
            return DnsFilterDecision::DisabledPassThrough;
        }
        if self.paused {
            return DnsFilterDecision::PausedPassThrough;
        }

        let priority = [
            DnsFilterCategory::Malware,
            DnsFilterCategory::Phishing,
            DnsFilterCategory::Botnet,
            DnsFilterCategory::Custom,
            DnsFilterCategory::Tracker,
            DnsFilterCategory::Ad,
            DnsFilterCategory::Adult,
            DnsFilterCategory::Social,
        ];
        for cat in priority {
            if let Some(set) = self.sets.get(&cat) {
                for candidate in suffix_chain(&dom) {
                    if set.contains(candidate) {
                        return DnsFilterDecision::Blocked {
                            category: cat,
                            matched_rule: candidate.to_string(),
                        };
                    }
                }
            }
        }
        DnsFilterDecision::PassThrough
    }
}

fn suffix_chain(domain: &str) -> Vec<&str> {
    let mut out = vec![domain];
    let bytes = domain.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'.' && idx + 1 < domain.len() {
            let suffix = &domain[idx + 1..];
            if suffix.contains('.') {
                out.push(suffix);
            }
        }
    }
    out
}

/// Safely extracts the first DNS query domain (`QNAME`) and the end offset of the question record.
pub fn parse_dns_question_domain(pkt: &[u8]) -> Option<(String, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    while idx < pkt.len() {
        let len = pkt[idx];
        idx += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            // Unexpected pointer in QNAME header
            return None;
        }
        let l = len as usize;
        if idx + l > pkt.len() {
            return None;
        }
        let lbl = std::str::from_utf8(&pkt[idx..idx + l]).ok()?;
        labels.push(lbl);
        idx += l;
    }
    if idx + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    Some((labels.join(".").to_ascii_lowercase(), idx + 4))
}

/// Builds an RFC-compliant `NXDOMAIN` (RCODE=3) reply for a blocked DNS wire query.
pub fn build_nxdomain_reply(query: &[u8]) -> Option<Vec<u8>> {
    let (_, q_end) = parse_dns_question_domain(query)?;
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&query[..q_end]);
    // QR=1 (0x80), Opcode preserved, AA=0, TC=0, RD preserved
    out[2] = (query[2] & 0x79) | 0x80;
    // RA=1 (0x80), Z=0, RCODE=3 (NXDOMAIN)
    out[3] = 0x83;
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// Loads and parses domains from an explicit HTTPS/HTTP blocklist URL or a local `.txt`/`.hosts` file.
pub fn load_blocklist_source(source: &str) -> Result<Vec<String>, String> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err("Blocklist source URL or file path must not be empty.".into());
    }
    let text = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let mut cmd = Command::new("curl.exe");
        cmd.args([
            "-fsSL",
            "--max-time",
            "20",
            "--max-filesize",
            "16777216",
            trimmed,
        ]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("Failed launching curl.exe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Blocklist download failed (curl exit {:?}).",
                out.status.code()
            ));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        let path = Path::new(trimmed);
        let meta = fs::metadata(path).map_err(|e| format!("Blocklist file error: {e}"))?;
        if meta.len() > 16 * 1024 * 1024 {
            return Err("Local blocklist file exceeds 16 MiB limit.".into());
        }
        fs::read_to_string(path).map_err(|e| format!("Failed reading blocklist file: {e}"))?
    };
    Ok(parse_blocklist_text(&text))
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedBlocklistsFile {
    pub version: u32,
    pub policy: DnsFilterPolicy,
    pub feed_domains: HashMap<String, Vec<String>>,
}

pub struct DnsFilterStore {
    path: PathBuf,
}

impl DnsFilterStore {
    pub fn default_user_store() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA is unavailable".to_string())?;
        let dir = base.join("HoneyShield");
        fs::create_dir_all(&dir).map_err(|e| format!("Failed creating app dir: {e}"))?;
        Ok(Self {
            path: dir.join("dns_filter_cache.json"),
        })
    }

    pub fn load(&self) -> CachedBlocklistsFile {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_else(|| CachedBlocklistsFile {
                version: 1,
                policy: DnsFilterPolicy::default(),
                feed_domains: HashMap::new(),
            })
    }

    pub fn save(&self, data: &CachedBlocklistsFile) -> Result<(), String> {
        let json = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
        fs::write(&self.path, json).map_err(|e| format!("Failed writing DNS filter cache: {e}"))
    }

    pub fn flatten_entries(data: &CachedBlocklistsFile) -> Vec<DnsBlocklistChunkEntry> {
        let mut entries = Vec::new();
        for src in &data.policy.custom_sources {
            if !src.enabled {
                continue;
            }
            if let Some(list) = data.feed_domains.get(&src.id) {
                for dom in list {
                    entries.push(DnsBlocklistChunkEntry {
                        domain: dom.clone(),
                        category: src.category,
                    });
                }
            }
        }
        for feed in BUILT_IN_FEEDS {
            if let Some(list) = data.feed_domains.get(feed.id) {
                for dom in list {
                    entries.push(DnsBlocklistChunkEntry {
                        domain: dom.clone(),
                        category: feed.category,
                    });
                }
            }
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_probe::build_dns_query_packet;

    #[test]
    fn parses_hosts_adguard_and_plain_lists_resiliently() {
        let raw = "\
# Comment line\n\
0.0.0.0 localhost\n\
127.0.0.1 tracker.example.com # inline comment\n\
||ads.example.net^\n\
@@||whitelist.ignored.com^\n\
malformed singleword\n\
bad..domain.com\n\
phish.example.org\n";
        let parsed = parse_blocklist_text(raw);
        assert_eq!(
            parsed,
            vec![
                "tracker.example.com",
                "ads.example.net",
                "phish.example.org"
            ]
        );
    }

    #[test]
    fn allowlist_always_wins_over_malware_tracker_and_custom() {
        let mut policy = DnsFilterPolicy {
            enabled: true,
            ..Default::default()
        };
        policy.allowlist.push("google-analytics.com".into());
        policy.allowlist.push("bank-cdn.example.com".into());
        policy.custom_block_domains.push("example.com".into());

        let matcher = DnsFilterMatcher::build(&policy, &[]);
        // Subdomain of allowlisted tracker must still be allowed even though Tracker + Custom are enabled
        assert!(matches!(
            matcher.evaluate("ssl.google-analytics.com"),
            DnsFilterDecision::AllowedByAllowlist { .. }
        ));
        // Allowlisted subdomain overrides parent custom block rule
        assert!(matches!(
            matcher.evaluate("login.bank-cdn.example.com"),
            DnsFilterDecision::AllowedByAllowlist { .. }
        ));
        // Unrelated ad domain is blocked cleanly
        assert!(matches!(
            matcher.evaluate("ad.doubleclick.net"),
            DnsFilterDecision::Blocked {
                category: DnsFilterCategory::Ad,
                ..
            }
        ));

        // Paused state passes everything through (except explicit allowlist label)
        policy.paused = true;
        let paused_matcher = DnsFilterMatcher::build(&policy, &[]);
        assert_eq!(
            paused_matcher.evaluate("ad.doubleclick.net"),
            DnsFilterDecision::PausedPassThrough
        );
    }

    #[test]
    fn builds_valid_nxdomain_reply_from_wire_query() {
        let q = build_dns_query_packet(0x4242, "tracker.example.com", 1).expect("query");
        let (qname, _) = parse_dns_question_domain(&q).expect("parse qname");
        assert_eq!(qname, "tracker.example.com");

        let reply = build_nxdomain_reply(&q).expect("nxdomain");
        assert_eq!(reply[0..2], q[0..2]); // TxID preserved
        assert_eq!(reply[3] & 0x0F, 3); // RCODE = NXDOMAIN
        let (rqname, _) = parse_dns_question_domain(&reply).expect("reply qname");
        assert_eq!(rqname, "tracker.example.com");
    }
}

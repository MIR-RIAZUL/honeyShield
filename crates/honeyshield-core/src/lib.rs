pub mod config;
pub mod dns_probe;
pub mod dpapi;
pub mod icmp;
pub mod profiles;
pub mod redact;
pub mod scoring;

pub use config::{
    build_config_text, generate_keypair_base64, parse_config_strict, parse_config_summary,
    CidrPrefix, ConfigErrorCode, ConfigSummary, ConfigValidationError, ManualConfigInput,
    ParsedConfig, ParsedPeer, PeerSummary,
};
pub use dns_probe::{
    build_dns_query_packet, list_active_adapter_dns, parse_dns_ip_answers, query_dns_udp,
    AdapterDnsInfo,
};
pub use icmp::{probe_icmp_host, probe_path_mtu, MtuProbeResult};
pub use profiles::{ProfileMetadata, ProfileStore};
pub use redact::{redact_config_text, redact_endpoint, redact_ip, scrub_known_values};
pub use scoring::{rank_smart_connect, score_candidate, SmartConnectCandidate, SmartConnectScore};

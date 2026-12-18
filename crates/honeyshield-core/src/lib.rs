pub mod config;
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
pub use icmp::probe_icmp_host;
pub use profiles::{ProfileMetadata, ProfileStore};
pub use redact::{redact_config_text, redact_endpoint, redact_ip};
pub use scoring::{rank_smart_connect, score_candidate, SmartConnectCandidate, SmartConnectScore};

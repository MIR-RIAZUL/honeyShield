pub mod config;
pub mod dns_filter;
pub mod dns_probe;
pub mod dpapi;
pub mod icmp;
pub mod metrics;
pub mod profiles;
pub mod redact;
pub mod scoring;
pub mod split_tunnel;
pub mod stats;
pub mod wifi;

pub use config::{
    apply_tunnel_overrides, build_config_text, extract_config_location_hints,
    generate_keypair_base64, parse_config_strict, parse_config_summary, CidrPrefix,
    ConfigErrorCode, ConfigSummary, ConfigValidationError, ManualConfigInput, ParsedConfig,
    ParsedPeer, PeerSummary,
};
pub use dns_filter::{
    build_nxdomain_reply, load_blocklist_source, normalize_domain, parse_blocklist_text,
    parse_dns_question_domain, BuiltInBlocklistFeed, CachedBlocklistsFile, DnsFilterDecision,
    DnsFilterMatcher, DnsFilterStore, BUILT_IN_FEEDS,
};
pub use dns_probe::{
    build_dns_query_packet, list_active_adapter_dns, parse_dns_ip_answers, query_dns_udp,
    query_dns_udp_at, AdapterDnsInfo, DnsQueryBind,
};
pub use icmp::{probe_icmp_host, probe_path_mtu, MtuProbeResult};
pub use metrics::{
    preset_bundle, read_process_working_set_kb, SecurityPresetId, SecurityProfileBundle,
};
pub use profiles::{
    ProfileIntegrityReport, ProfileIntegrityStatus, ProfileMetadata, ProfileMetadataPatch,
    ProfileStore,
};
pub use redact::{
    redact_config_text, redact_endpoint, redact_ip, scrub_ipv4_literals, scrub_known_values,
};
pub use scoring::{rank_smart_connect, score_candidate, SmartConnectCandidate, SmartConnectScore};
pub use split_tunnel::{
    apply_game_split_preset, apply_game_split_preset_with_apps, classify_route_target,
    detect_split_conflicts, discover_installed_apps, InstalledAppInfo, RouteTargetKind,
    SplitConflictWarning, SplitTunnelStore,
};
pub use stats::{
    export_usage_csv, LatencySample, StabilityEvent, StabilityEventKind, UsageStatsSnapshot,
    UsageStatsStore,
};
pub use wifi::{
    classify_wifi_snapshot, probe_wifi_state, RawWifiReading, WifiNetworkSnapshot, WifiPolicy,
    WifiPolicyStore, WifiTrustClassification,
};

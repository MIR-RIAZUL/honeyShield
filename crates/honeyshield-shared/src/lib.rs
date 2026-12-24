use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Named pipe path used exclusively for local UI <-> LocalSystem service IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\HoneyShieldService";

/// Protocol version for UI/service compatibility checks.
pub const IPC_PROTOCOL_VERSION: u32 = 4;

/// Maximum allowed length-prefixed IPC frame payload (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Maximum length for a profile name passed over IPC.
pub const MAX_PROFILE_NAME_LEN: usize = 64;

/// Maximum length for a profile UUID/id passed over IPC.
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// Maximum config payload size over IPC (32 KiB).
pub const MAX_CONFIG_TEXT_BYTES: usize = 32 * 1024;

/// Secret-safe string wrapper that zeroizes on drop and never exposes content in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SensitiveString(String);

impl SensitiveString {
    pub fn new(inner: String) -> Self {
        Self(inner)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchMode {
    #[default]
    Off,
    Dynamic,
    StrictBoot,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsLeakMode {
    #[default]
    FromConfig,
    CustomPlain,
    DoH,
    DoT,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    #[default]
    TunnelOrBlock,
    BlockAll,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitAppMode {
    #[default]
    Disabled,
    ExcludeApps,
    IncludeApps,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitRouteAction {
    #[default]
    Direct,
    Tunnel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSplitRule {
    pub exe_path: String,
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteSplitRule {
    pub id: String,
    pub target: String,
    pub action: SplitRouteAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_bypass_port() -> u16 {
    10808
}

fn default_tunnel_proxy_port() -> u16 {
    10809
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SplitTunnelPolicy {
    pub enabled: bool,
    pub app_mode: SplitAppMode,
    #[serde(default)]
    pub allow_bypass_under_kill_switch: bool,
    #[serde(default = "default_true")]
    pub proxy_enabled: bool,
    #[serde(default = "default_bypass_port")]
    pub bypass_port: u16,
    #[serde(default = "default_tunnel_proxy_port")]
    pub tunnel_proxy_port: u16,
    #[serde(default)]
    pub app_rules: Vec<AppSplitRule>,
    #[serde(default)]
    pub route_rules: Vec<RouteSplitRule>,
}

impl Default for SplitTunnelPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            app_mode: SplitAppMode::Disabled,
            allow_bypass_under_kill_switch: false,
            proxy_enabled: true,
            bypass_port: default_bypass_port(),
            tunnel_proxy_port: default_tunnel_proxy_port(),
            app_rules: Vec::new(),
            route_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsFilterCategory {
    Malware,
    Phishing,
    Botnet,
    Tracker,
    Ad,
    Adult,
    Social,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsFilterCategories {
    pub ads: bool,
    pub trackers: bool,
    pub malware: bool,
    pub phishing: bool,
    pub botnet: bool,
    pub adult: bool,
    pub social: bool,
}

impl Default for DnsFilterCategories {
    fn default() -> Self {
        Self {
            ads: true,
            trackers: true,
            malware: true,
            phishing: true,
            botnet: true,
            adult: false,
            social: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomBlocklistSource {
    pub id: String,
    pub name: String,
    pub source: String,
    pub category: DnsFilterCategory,
    pub enabled: bool,
    #[serde(default)]
    pub domain_count: u32,
    #[serde(default)]
    pub last_updated_unix: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsFilterPolicy {
    pub enabled: bool,
    pub paused: bool,
    #[serde(default = "default_true")]
    pub log_blocked_domains: bool,
    pub categories: DnsFilterCategories,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub custom_block_domains: Vec<String>,
    #[serde(default)]
    pub custom_sources: Vec<CustomBlocklistSource>,
}

impl Default for DnsFilterPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            paused: false,
            log_blocked_domains: true,
            categories: DnsFilterCategories::default(),
            allowlist: Vec::new(),
            custom_block_domains: Vec::new(),
            custom_sources: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsCategoryCounts {
    pub ads: u64,
    pub trackers: u64,
    pub malware: u64,
    pub phishing: u64,
    pub botnet: u64,
    pub adult: u64,
    pub social: u64,
    pub custom: u64,
    pub total_blocked: u64,
    pub total_queries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedDnsEvent {
    pub timestamp_unix: u64,
    pub domain: String,
    pub category: DnsFilterCategory,
    pub source_label: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFilterSnapshot {
    pub policy: DnsFilterPolicy,
    pub stats: DnsCategoryCounts,
    pub fail_open_active: bool,
    pub fail_open_reason: Option<String>,
    #[serde(default)]
    pub bind_error: Option<String>,
    pub listener_addr: Option<String>,
    pub loaded_rule_count: u64,
    pub recent_blocked: Vec<BlockedDnsEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFilterTestResult {
    pub domain: String,
    pub decision: String,
    pub category: Option<DnsFilterCategory>,
    pub matched_rule: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsBlocklistChunkEntry {
    pub domain: String,
    pub category: DnsFilterCategory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectionPolicy {
    pub kill_switch: KillSwitchMode,
    pub allow_lan: bool,
    pub dns_mode: DnsLeakMode,
    pub custom_dns: Vec<String>,
    pub doh_template: Option<String>,
    pub dot_hostname: Option<String>,
    pub ipv6_mode: Ipv6Mode,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            kill_switch: KillSwitchMode::Off,
            allow_lan: false,
            dns_mode: DnsLeakMode::FromConfig,
            custom_dns: Vec::new(),
            doh_template: None,
            dot_hostname: None,
            ipv6_mode: Ipv6Mode::TunnelOrBlock,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyRestoreReport {
    pub filters_removed: u32,
    pub sublayer_removed: bool,
    pub provider_removed: bool,
    pub tunnel_disconnected: bool,
    pub kill_switch_cleared: bool,
    pub boot_start_reverted: bool,
    pub dns_flushed: bool,
    pub note: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineErrorCode {
    #[default]
    None,
    InvalidConfig,
    EndpointDnsFailed,
    AdapterCreateFailed,
    HandshakeTimeout,
    NetworkConfigFailed,
    WireGuardDllMissing,
    AccessDenied,
    InternalError,
}

/// Strictly whitelisted commands accepted by HoneyShieldService over Named Pipe IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "command",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum IpcRequest {
    Ping,
    GetStatus,
    Connect {
        profile_id: String,
        profile_name: String,
        config_text: SensitiveString,
    },
    Disconnect,
    SetKillSwitch {
        mode: KillSwitchMode,
    },
    GetProtectionPolicy,
    SetProtectionPolicy {
        policy: ProtectionPolicy,
    },
    EmergencyRestore,
    Diagnostics,
    GetLogs,
    ClearLogs,
    GetSplitTunnelPolicy,
    SetSplitTunnelPolicy {
        policy: SplitTunnelPolicy,
    },
    GetDnsFilterState,
    SetDnsFilterPolicy {
        policy: DnsFilterPolicy,
    },
    UploadDnsBlocklistChunk {
        reset: bool,
        commit: bool,
        entries: Vec<DnsBlocklistChunkEntry>,
    },
    ClearDnsFilterLog,
    ResetDnsFilterStats,
    ResetDnsFailOpen,
    TestDnsFilter {
        domain: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    InvalidFrame,
    PayloadTooLarge,
    UnauthorizedClient,
    ValidationError,
    EngineNotWired,
    ServiceError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatusSnapshot {
    pub state: ConnectionState,
    pub phase_note: String,
    pub error_code: EngineErrorCode,
    pub kill_switch: KillSwitchMode,
    pub allow_lan: bool,
    pub dns_mode: DnsLeakMode,
    pub ipv6_mode: Ipv6Mode,
    pub firewall_armed: bool,
    pub dns_leak_guard_active: bool,
    pub ipv6_blocked: bool,
    pub active_tunnel_dns: Vec<String>,
    pub doh_status_note: Option<String>,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub endpoint_redacted: Option<String>,
    pub tunnel_ip: Option<String>,
    pub adapter_luid: Option<String>,
    pub connected_since_unix: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub last_handshake_unix: Option<u64>,
    pub reconnect_attempt: u32,
    pub tunnel_ping_ms: Option<f64>,
    pub tunnel_jitter_ms: Option<f64>,
    pub tunnel_loss_pct: Option<f64>,
    #[serde(default)]
    pub split_tunnel_active: bool,
    #[serde(default)]
    pub split_direct_routes_count: u32,
    #[serde(default)]
    pub split_app_locks_count: u32,
    #[serde(default)]
    pub bypass_proxy_listening: Option<String>,
    #[serde(default)]
    pub tunnel_proxy_listening: Option<String>,
    #[serde(default)]
    pub dns_filter_active: bool,
    #[serde(default)]
    pub dns_filter_paused: bool,
    #[serde(default)]
    pub dns_filter_fail_open: bool,
    #[serde(default)]
    pub dns_filter_status_note: Option<String>,
    #[serde(default)]
    pub dns_blocked_total: u64,
    pub engine_wired: bool,
    pub note: String,
}

impl Default for ServiceStatusSnapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            phase_note: String::new(),
            error_code: EngineErrorCode::None,
            kill_switch: KillSwitchMode::Off,
            allow_lan: false,
            dns_mode: DnsLeakMode::FromConfig,
            ipv6_mode: Ipv6Mode::TunnelOrBlock,
            firewall_armed: false,
            dns_leak_guard_active: false,
            ipv6_blocked: false,
            active_tunnel_dns: Vec::new(),
            doh_status_note: None,
            active_profile_id: None,
            active_profile_name: None,
            endpoint_redacted: None,
            tunnel_ip: None,
            adapter_luid: None,
            connected_since_unix: None,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_bps: 0,
            rx_bps: 0,
            last_handshake_unix: None,
            reconnect_attempt: 0,
            tunnel_ping_ms: None,
            tunnel_jitter_ms: None,
            tunnel_loss_pct: None,
            split_tunnel_active: false,
            split_direct_routes_count: 0,
            split_app_locks_count: 0,
            bypass_proxy_listening: None,
            tunnel_proxy_listening: None,
            dns_filter_active: false,
            dns_filter_paused: false,
            dns_filter_fail_open: false,
            dns_filter_status_note: None,
            dns_blocked_total: 0,
            engine_wired: true,
            note: "Ready".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsSnapshot {
    pub service_version: String,
    pub protocol_version: u32,
    pub service_pid: u32,
    pub running_as_system: bool,
    pub pipe_acl_enforced: bool,
    pub client_pid: Option<u32>,
    pub client_session_id: Option<u32>,
    pub client_authenticated: bool,
    pub wfp_reachable: bool,
    pub wireguard_dll_present: bool,
    pub wireguard_driver_version: Option<String>,
    pub active_honeyshield_filters: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLogEntry {
    pub timestamp_unix: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        service_version: String,
        protocol_version: u32,
    },
    Status(Box<ServiceStatusSnapshot>),
    KillSwitchUpdated {
        mode: KillSwitchMode,
        applied: bool,
        note: String,
    },
    ProtectionPolicy(ProtectionPolicy),
    EmergencyRestore(EmergencyRestoreReport),
    Diagnostics(DiagnosticsSnapshot),
    Logs(Vec<ServiceLogEntry>),
    SplitTunnelPolicy(SplitTunnelPolicy),
    DnsFilterState(Box<DnsFilterSnapshot>),
    DnsFilterTest(DnsFilterTestResult),
    Ack {
        message: String,
    },
    Error {
        code: IpcErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingProbeResult {
    pub reachable: bool,
    pub avg_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
    pub sent: u32,
    pub received: u32,
    pub note: String,
}

#[derive(Debug, Error)]
pub enum IpcValidationError {
    #[error("profile name must not be empty")]
    EmptyProfileName,
    #[error("profile name exceeds {MAX_PROFILE_NAME_LEN} characters")]
    ProfileNameTooLong,
    #[error("profile name contains disallowed characters")]
    InvalidProfileNameChars,
    #[error("profile id invalid")]
    InvalidProfileId,
    #[error("config payload empty or exceeds {MAX_CONFIG_TEXT_BYTES} bytes")]
    InvalidConfigSize,
    #[error("IPC payload exceeds max frame limit of {MAX_IPC_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("invalid IPC frame encoding: {0}")]
    MalformedFrame(String),
    #[error("invalid protection policy: {0}")]
    InvalidPolicy(String),
}

pub fn validate_profile_name(name: &str) -> Result<(), IpcValidationError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IpcValidationError::EmptyProfileName);
    }
    if trimmed.len() > MAX_PROFILE_NAME_LEN {
        return Err(IpcValidationError::ProfileNameTooLong);
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(IpcValidationError::InvalidProfileNameChars);
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(IpcValidationError::InvalidProfileNameChars);
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(IpcValidationError::InvalidProfileNameChars);
    }
    Ok(())
}

pub fn validate_profile_id(id: &str) -> Result<(), IpcValidationError> {
    if id.is_empty() || id.len() > MAX_PROFILE_ID_LEN {
        return Err(IpcValidationError::InvalidProfileId);
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(IpcValidationError::InvalidProfileId);
    }
    Ok(())
}

pub fn validate_protection_policy(policy: &ProtectionPolicy) -> Result<(), IpcValidationError> {
    if policy.custom_dns.len() > 4 {
        return Err(IpcValidationError::InvalidPolicy(
            "at most 4 custom DNS servers are allowed".into(),
        ));
    }
    for raw in &policy.custom_dns {
        let trimmed = raw.trim();
        if trimmed.parse::<std::net::IpAddr>().is_err() {
            return Err(IpcValidationError::InvalidPolicy(format!(
                "invalid DNS IP address '{trimmed}'"
            )));
        }
    }
    if matches!(
        policy.dns_mode,
        DnsLeakMode::CustomPlain | DnsLeakMode::DoH | DnsLeakMode::DoT
    ) && policy.custom_dns.is_empty()
    {
        return Err(IpcValidationError::InvalidPolicy(
            "specify at least one resolver IP when using Custom DNS, DoH, or DoT".into(),
        ));
    }
    if let Some(ref tpl) = policy.doh_template {
        let t = tpl.trim();
        if t.len() > 160 || t.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(IpcValidationError::InvalidPolicy(
                "invalid DoH template URL format".into(),
            ));
        }
        if !t.is_empty() && !t.starts_with("https://") {
            return Err(IpcValidationError::InvalidPolicy(
                "DoH template must begin with https://".into(),
            ));
        }
    }
    if let Some(ref host) = policy.dot_hostname {
        let h = host.trim();
        if h.len() > 128
            || h.chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\'))
        {
            return Err(IpcValidationError::InvalidPolicy(
                "invalid DoT hostname".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_split_tunnel_policy(policy: &SplitTunnelPolicy) -> Result<(), IpcValidationError> {
    if policy.bypass_port < 1024 || policy.tunnel_proxy_port < 1024 {
        return Err(IpcValidationError::InvalidPolicy(
            "split proxy ports must be between 1024 and 65535".into(),
        ));
    }
    if policy.bypass_port == policy.tunnel_proxy_port {
        return Err(IpcValidationError::InvalidPolicy(
            "bypass and tunnel split proxy ports must be distinct".into(),
        ));
    }
    if policy.app_rules.len() > 128 || policy.route_rules.len() > 256 {
        return Err(IpcValidationError::InvalidPolicy(
            "split rule count limit exceeded".into(),
        ));
    }
    for app in &policy.app_rules {
        let p = app.exe_path.trim();
        if p.is_empty()
            || p.len() > 260
            || p.chars().any(|c| c.is_control())
            || !p.to_ascii_lowercase().ends_with(".exe")
        {
            return Err(IpcValidationError::InvalidPolicy(format!(
                "invalid executable path '{}'",
                app.exe_path
            )));
        }
    }
    for rule in &policy.route_rules {
        let t = rule.target.trim();
        if t.is_empty()
            || t.len() > 253
            || t.chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '*' | '<' | '>'))
        {
            return Err(IpcValidationError::InvalidPolicy(format!(
                "invalid routing rule target '{}'",
                rule.target
            )));
        }
    }
    Ok(())
}

pub fn validate_dns_filter_policy(policy: &DnsFilterPolicy) -> Result<(), IpcValidationError> {
    if policy.allowlist.len() > 2048 || policy.custom_block_domains.len() > 4096 {
        return Err(IpcValidationError::InvalidPolicy(
            "allowlist or inline block domain limit exceeded".into(),
        ));
    }
    if policy.custom_sources.len() > 32 {
        return Err(IpcValidationError::InvalidPolicy(
            "at most 32 custom blocklist sources supported".into(),
        ));
    }
    for d in policy
        .allowlist
        .iter()
        .chain(policy.custom_block_domains.iter())
    {
        let t = d.trim();
        if t.is_empty() || t.len() > 253 || t.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(IpcValidationError::InvalidPolicy(format!(
                "invalid domain entry '{t}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &IpcRequest) -> Result<(), IpcValidationError> {
    match req {
        IpcRequest::Connect {
            profile_id,
            profile_name,
            config_text,
        } => {
            validate_profile_id(profile_id)?;
            validate_profile_name(profile_name)?;
            let len = config_text.as_str().trim().len();
            if len == 0 || len > MAX_CONFIG_TEXT_BYTES {
                return Err(IpcValidationError::InvalidConfigSize);
            }
        }
        IpcRequest::SetProtectionPolicy { policy } => {
            validate_protection_policy(policy)?;
        }
        IpcRequest::SetSplitTunnelPolicy { policy } => {
            validate_split_tunnel_policy(policy)?;
        }
        IpcRequest::SetDnsFilterPolicy { policy } => {
            validate_dns_filter_policy(policy)?;
        }
        IpcRequest::UploadDnsBlocklistChunk { entries, .. } => {
            if entries.len() > 512 {
                return Err(IpcValidationError::InvalidPolicy(
                    "chunk entry count exceeds 512".into(),
                ));
            }
        }
        IpcRequest::TestDnsFilter { domain } => {
            let d = domain.trim();
            if d.is_empty()
                || d.len() > 253
                || d.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(IpcValidationError::InvalidPolicy(
                    "invalid test domain".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcValidationError> {
    let json =
        serde_json::to_vec(value).map_err(|e| IpcValidationError::MalformedFrame(e.to_string()))?;
    if json.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcValidationError::FrameTooLarge);
    }
    let len = u32::try_from(json.len()).map_err(|_| IpcValidationError::FrameTooLarge)?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(frame: &[u8]) -> Result<T, IpcValidationError> {
    if frame.len() < 4 {
        return Err(IpcValidationError::MalformedFrame(
            "frame shorter than 4-byte length prefix".into(),
        ));
    }
    let declared_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared_len > MAX_IPC_FRAME_BYTES {
        return Err(IpcValidationError::FrameTooLarge);
    }
    if frame.len() != 4 + declared_len {
        return Err(IpcValidationError::MalformedFrame(format!(
            "length mismatch: declared {declared_len}, actual {}",
            frame.len() - 4
        )));
    }
    serde_json::from_slice::<T>(&frame[4..])
        .map_err(|e| IpcValidationError::MalformedFrame(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_connect_redacts_debug_and_validates() {
        let req = IpcRequest::Connect {
            profile_id: "prof-123".into(),
            profile_name: "US Free 33".into(),
            config_text: SensitiveString::new("[Interface]\nPrivateKey = SUPERSECRETKEY=".into()),
        };
        validate_request(&req).expect("valid connect");
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SUPERSECRETKEY"));
        assert!(dbg.contains("[REDACTED]"));

        let bytes = encode_frame(&req).expect("encode");
        let decoded: IpcRequest = decode_frame(&bytes).expect("decode");
        assert_eq!(req, decoded);
    }

    #[test]
    fn rejects_unknown_command_and_extra_fields() {
        let bad_cmd = br#"{"command":"exec_shell","payload":{"cmd":"calc.exe"}}"#;
        let mut frame = (bad_cmd.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(bad_cmd);
        assert!(decode_frame::<IpcRequest>(&frame).is_err());

        let extra = br#"{"command":"ping","extra":123}"#;
        let mut frame2 = (extra.len() as u32).to_le_bytes().to_vec();
        frame2.extend_from_slice(extra);
        assert!(decode_frame::<IpcRequest>(&frame2).is_err());
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let huge_len = (MAX_IPC_FRAME_BYTES as u32 + 1).to_le_bytes();
        let err = decode_frame::<IpcRequest>(&huge_len).unwrap_err();
        assert!(matches!(err, IpcValidationError::FrameTooLarge));
    }

    #[test]
    fn rejects_path_traversal_and_unsafe_profile_names_or_ids() {
        for bad in ["", "../secret", "a/b", r"a\b", ".hidden", "trail.", "a\0b"] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
        assert!(validate_profile_id("../bad").is_err());
        assert!(validate_profile_name("Work Office 01").is_ok());
        assert!(validate_profile_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
    }

    #[test]
    fn validates_protection_policy_bounds() {
        let mut p = ProtectionPolicy {
            kill_switch: KillSwitchMode::StrictBoot,
            allow_lan: true,
            dns_mode: DnsLeakMode::DoH,
            custom_dns: vec!["9.9.9.9".into()],
            doh_template: Some("https://dns.quad9.net/dns-query".into()),
            dot_hostname: None,
            ipv6_mode: Ipv6Mode::BlockAll,
        };
        assert!(validate_protection_policy(&p).is_ok());

        p.custom_dns = vec!["not-an-ip".into()];
        assert!(validate_protection_policy(&p).is_err());

        p.custom_dns = vec!["9.9.9.9".into()];
        p.doh_template = Some("http://insecure.example/dns-query".into());
        assert!(validate_protection_policy(&p).is_err());

        p.doh_template = Some("https://dns.quad9.net/dns-query".into());
        p.custom_dns.clear();
        assert!(validate_protection_policy(&p).is_err());
    }

    #[test]
    fn validates_split_and_dns_filter_policies() {
        let mut sp = SplitTunnelPolicy::default();
        assert!(validate_split_tunnel_policy(&sp).is_ok());

        sp.bypass_port = 80;
        assert!(validate_split_tunnel_policy(&sp).is_err());

        sp.bypass_port = 10808;
        sp.app_rules.push(AppSplitRule {
            exe_path: r"C:\Windows\System32\curl.exe".into(),
            display_name: "curl".into(),
            enabled: true,
        });
        assert!(validate_split_tunnel_policy(&sp).is_ok());

        let mut df = DnsFilterPolicy::default();
        df.allowlist.push("bank.example.com".into());
        assert!(validate_dns_filter_policy(&df).is_ok());
        df.allowlist.push("bad domain".into());
        assert!(validate_dns_filter_policy(&df).is_err());
    }
}

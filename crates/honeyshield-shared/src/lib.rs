use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Named pipe path used exclusively for local UI <-> LocalSystem service IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\HoneyShieldService";

/// Protocol version for UI/service compatibility checks.
pub const IPC_PROTOCOL_VERSION: u32 = 2;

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
    Diagnostics,
    GetLogs,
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
    Status(ServiceStatusSnapshot),
    KillSwitchUpdated {
        mode: KillSwitchMode,
        applied: bool,
        note: String,
    },
    Diagnostics(DiagnosticsSnapshot),
    Logs(Vec<ServiceLogEntry>),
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

pub fn validate_request(req: &IpcRequest) -> Result<(), IpcValidationError> {
    if let IpcRequest::Connect {
        profile_id,
        profile_name,
        config_text,
    } = req
    {
        validate_profile_id(profile_id)?;
        validate_profile_name(profile_name)?;
        let len = config_text.as_str().trim().len();
        if len == 0 || len > MAX_CONFIG_TEXT_BYTES {
            return Err(IpcValidationError::InvalidConfigSize);
        }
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
}

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Named pipe path used exclusively for local UI <-> LocalSystem service IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\HoneyShieldService";

/// Protocol version for UI/service compatibility checks.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum allowed length-prefixed IPC frame payload (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Maximum length for a profile name passed over IPC.
pub const MAX_PROFILE_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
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

/// Strictly whitelisted commands accepted by HoneyShieldService over Named Pipe IPC.
/// Arbitrary command execution is impossible by design (`deny_unknown_fields`).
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
    Connect { profile_name: String },
    Disconnect,
    SetKillSwitch { mode: KillSwitchMode },
    Diagnostics,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatusSnapshot {
    pub state: ConnectionState,
    pub kill_switch: KillSwitchMode,
    pub active_profile: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_handshake_unix: Option<u64>,
    pub engine_wired: bool,
    pub note: String,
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
    pub active_honeyshield_filters: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    Ack {
        message: String,
    },
    Error {
        code: IpcErrorCode,
        message: String,
    },
}

#[derive(Debug, Error)]
pub enum IpcValidationError {
    #[error("profile name must not be empty")]
    EmptyProfileName,
    #[error("profile name exceeds {MAX_PROFILE_NAME_LEN} characters")]
    ProfileNameTooLong,
    #[error("profile name contains disallowed characters")]
    InvalidProfileNameChars,
    #[error("IPC payload exceeds max frame limit of {MAX_IPC_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("invalid IPC frame encoding: {0}")]
    MalformedFrame(String),
}

/// Validates a profile identifier passed over IPC, rejecting path separators,
/// traversal segments, control characters, and oversized strings.
pub fn validate_profile_name(name: &str) -> Result<(), IpcValidationError> {
    if name.is_empty() {
        return Err(IpcValidationError::EmptyProfileName);
    }
    if name.len() > MAX_PROFILE_NAME_LEN {
        return Err(IpcValidationError::ProfileNameTooLong);
    }
    if name.contains("..") {
        return Err(IpcValidationError::InvalidProfileNameChars);
    }
    let valid = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.'));
    if !valid || name.starts_with('.') || name.ends_with('.') {
        return Err(IpcValidationError::InvalidProfileNameChars);
    }
    Ok(())
}

/// Validates a decoded `IpcRequest` beyond JSON schema checks.
pub fn validate_request(req: &IpcRequest) -> Result<(), IpcValidationError> {
    if let IpcRequest::Connect { profile_name } = req {
        validate_profile_name(profile_name)?;
    }
    Ok(())
}

/// Encodes an `IpcRequest` or `IpcResponse` as a 4-byte little-endian length-prefixed JSON frame.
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

/// Decodes a 4-byte little-endian length-prefixed JSON payload (the 4-byte header + body).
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
    fn roundtrip_whitelisted_request_and_response() {
        let req = IpcRequest::Connect {
            profile_name: "us-east-01".into(),
        };
        validate_request(&req).expect("valid profile");
        let bytes = encode_frame(&req).expect("encode");
        let decoded: IpcRequest = decode_frame(&bytes).expect("decode");
        assert_eq!(req, decoded);

        let resp = IpcResponse::Pong {
            service_version: "0.1.0".into(),
            protocol_version: IPC_PROTOCOL_VERSION,
        };
        let rbytes = encode_frame(&resp).expect("encode resp");
        let rdecoded: IpcResponse = decode_frame(&rbytes).expect("decode resp");
        assert_eq!(resp, rdecoded);
    }

    #[test]
    fn rejects_unknown_command_or_extra_fields() {
        let bad_cmd = br#"{"command":"exec_shell","payload":{"cmd":"calc.exe"}}"#;
        let mut frame = (bad_cmd.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(bad_cmd);
        assert!(decode_frame::<IpcRequest>(&frame).is_err());

        let extra_field = br#"{"command":"ping","extra":123}"#;
        let mut frame2 = (extra_field.len() as u32).to_le_bytes().to_vec();
        frame2.extend_from_slice(extra_field);
        assert!(decode_frame::<IpcRequest>(&frame2).is_err());
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let huge_len = (MAX_IPC_FRAME_BYTES as u32 + 1).to_le_bytes();
        let err = decode_frame::<IpcRequest>(&huge_len).unwrap_err();
        assert!(matches!(err, IpcValidationError::FrameTooLarge));
    }

    #[test]
    fn rejects_path_traversal_and_unsafe_profile_names() {
        for bad in ["", "../secret", "a/b", r"a\b", ".hidden", "trail.", "a\0b"] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
        assert!(validate_profile_name("Work-Office_01").is_ok());
    }
}

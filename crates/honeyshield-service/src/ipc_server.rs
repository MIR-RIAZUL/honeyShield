use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use honeyshield_shared::{
    decode_frame, encode_frame, validate_request, ConnectionState, DiagnosticsSnapshot,
    IpcErrorCode, IpcRequest, IpcResponse, KillSwitchMode, ServiceStatusSnapshot,
    IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, PIPE_NAME,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_MORE_DATA, ERROR_PIPE_CONNECTED,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, RevertToSelf, TokenUser,
    WinAnonymousSid, WinLocalSystemSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::wfp_cleanup::inspect_wfp_state;

/// SDDL for `\\.\pipe\HoneyShieldService`:
/// - Explicitly denies Anonymous (`NU`) all access and denies `Authenticated Users` (`AU`)
///   `FILE_CREATE_PIPE_INSTANCE` (`0x0004`) to prevent pipe-squatting.
/// - Grants `LocalSystem` (`SY`) and `Built-in Administrators` (`BA`) `GENERIC_ALL`.
/// - Grants `Authenticated Users` (`AU`) `0x0012019B` (read/write data & attributes,
///   no `FILE_CREATE_PIPE_INSTANCE`, no `WRITE_DAC`, no `WRITE_OWNER`).
pub const PIPE_SDDL: &str =
    "D:(D;;FA;;;NU)(D;;0x0004;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)";

#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub pid: u32,
    pub session_id: u32,
    pub authenticated: bool,
}

#[derive(Default)]
pub struct ServiceState {
    pub kill_switch: KillSwitchMode,
}

impl ServiceState {
    pub fn new() -> Self {
        Self {
            kill_switch: KillSwitchMode::Off,
        }
    }
}

fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct OwnedSecurityDescriptor {
    pub ptr: PSECURITY_DESCRIPTOR,
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                LocalFree(self.ptr as HLOCAL);
                self.ptr = std::ptr::null_mut();
            }
        }
    }
}

pub fn build_pipe_security_descriptor() -> Result<OwnedSecurityDescriptor, String> {
    unsafe {
        let sddl_w = to_wstr(PIPE_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        );
        if ok == 0 || sd.is_null() {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: Win32 {}",
                GetLastError()
            ));
        }
        Ok(OwnedSecurityDescriptor { ptr: sd })
    }
}

pub fn is_running_as_local_system() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut sid_buf = [0u8; 64];
        let mut sid_len = sid_buf.len() as u32;
        let ok_sid = CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        );
        let mut is_member = 0i32;
        let res = if ok_sid != 0 {
            CheckTokenMembership(token, sid_buf.as_mut_ptr() as *mut c_void, &mut is_member) != 0
                && is_member != 0
        } else {
            false
        };
        CloseHandle(token);
        res
    }
}

unsafe fn verify_pipe_client(pipe: HANDLE) -> Result<ClientIdentity, String> {
    let mut pid: u32 = 0;
    if GetNamedPipeClientProcessId(pipe, &mut pid) == 0 {
        return Err(format!(
            "GetNamedPipeClientProcessId failed: Win32 {}",
            GetLastError()
        ));
    }
    let mut session_id: u32 = 0;
    if ProcessIdToSessionId(pid, &mut session_id) == 0 {
        return Err(format!(
            "ProcessIdToSessionId failed: Win32 {}",
            GetLastError()
        ));
    }

    if ImpersonateNamedPipeClient(pipe) == 0 {
        return Err(format!(
            "ImpersonateNamedPipeClient failed: Win32 {}",
            GetLastError()
        ));
    }

    let token_res = (|| -> Result<bool, String> {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
            return Err(format!("OpenThreadToken failed: Win32 {}", GetLastError()));
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return Err("GetTokenInformation(TokenUser) returned 0 size".into());
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        ) == 0
        {
            let err = GetLastError();
            CloseHandle(token);
            return Err(format!(
                "GetTokenInformation(TokenUser) failed: Win32 {err}"
            ));
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut anon_sid = [0u8; 64];
        let mut anon_len = anon_sid.len() as u32;
        let mut is_anon = 0i32;
        if CreateWellKnownSid(
            WinAnonymousSid,
            std::ptr::null_mut(),
            anon_sid.as_mut_ptr() as *mut c_void,
            &mut anon_len,
        ) != 0
        {
            CheckTokenMembership(token, anon_sid.as_mut_ptr() as *mut c_void, &mut is_anon);
        }
        let valid_sid = !user.User.Sid.is_null() && is_anon == 0;
        CloseHandle(token);
        Ok(valid_sid)
    })();

    let _ = RevertToSelf();
    let authenticated = token_res?;
    if !authenticated {
        return Err("Anonymous IPC client rejected".into());
    }

    Ok(ClientIdentity {
        pid,
        session_id,
        authenticated,
    })
}

pub fn dispatch_request(
    req: IpcRequest,
    state: &Arc<Mutex<ServiceState>>,
    client: Option<&ClientIdentity>,
) -> IpcResponse {
    if let Err(e) = validate_request(&req) {
        return IpcResponse::Error {
            code: IpcErrorCode::ValidationError,
            message: e.to_string(),
        };
    }

    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        IpcRequest::GetStatus => {
            let ks = state
                .lock()
                .map(|s| s.kill_switch)
                .unwrap_or(KillSwitchMode::Off);
            IpcResponse::Status(ServiceStatusSnapshot {
                state: ConnectionState::Disconnected,
                kill_switch: ks,
                active_profile: None,
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake_unix: None,
                engine_wired: false,
                note: "Prompt 2 IPC skeleton active; WireGuardNT dataplane wires in Prompt 3."
                    .to_string(),
            })
        }
        IpcRequest::Connect { profile_name } => IpcResponse::Error {
            code: IpcErrorCode::EngineNotWired,
            message: format!(
                "Connect request validated for '{profile_name}', but tunnel engine is not wired in Prompt 2."
            ),
        },
        IpcRequest::Disconnect => IpcResponse::Ack {
            message: "Already disconnected (Prompt 2 IPC skeleton).".to_string(),
        },
        IpcRequest::SetKillSwitch { mode } => {
            if let Ok(mut guard) = state.lock() {
                guard.kill_switch = mode;
            }
            IpcResponse::KillSwitchUpdated {
                mode,
                applied: false,
                note: "Recorded desired kill-switch mode in skeleton; WFP enforcement wires in Prompt 4.".to_string(),
            }
        }
        IpcRequest::Diagnostics => {
            let (wfp_reachable, active_honeyshield_filters) = inspect_wfp_state();
            let wireguard_dll_present = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("wireguard.dll").exists()))
                .unwrap_or(false);
            IpcResponse::Diagnostics(DiagnosticsSnapshot {
                service_version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: IPC_PROTOCOL_VERSION,
                service_pid: std::process::id(),
                running_as_system: is_running_as_local_system(),
                pipe_acl_enforced: true,
                client_pid: client.map(|c| c.pid),
                client_session_id: client.map(|c| c.session_id),
                client_authenticated: client.map(|c| c.authenticated).unwrap_or(false),
                wfp_reachable,
                wireguard_dll_present,
                active_honeyshield_filters,
            })
        }
    }
}

unsafe fn read_exact_bytes(pipe: HANDLE, buf: &mut [u8]) -> Result<(), u32> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut read: u32 = 0;
        let ok = ReadFile(
            pipe,
            buf[offset..].as_mut_ptr(),
            (buf.len() - offset) as u32,
            &mut read,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            let err = GetLastError();
            if err != ERROR_MORE_DATA {
                return Err(err);
            }
        }
        if read == 0 {
            return Err(ERROR_BROKEN_PIPE);
        }
        offset += read as usize;
    }
    Ok(())
}

unsafe fn write_all_bytes(pipe: HANDLE, buf: &[u8]) -> Result<(), u32> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut written: u32 = 0;
        let ok = WriteFile(
            pipe,
            buf[offset..].as_ptr(),
            (buf.len() - offset) as u32,
            &mut written,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            return Err(GetLastError());
        }
        offset += written as usize;
    }
    FlushFileBuffers(pipe);
    Ok(())
}

fn handle_client_session(pipe: HANDLE, state: &Arc<Mutex<ServiceState>>) {
    unsafe {
        let client = match verify_pipe_client(pipe) {
            Ok(c) => c,
            Err(msg) => {
                let resp = IpcResponse::Error {
                    code: IpcErrorCode::UnauthorizedClient,
                    message: msg,
                };
                if let Ok(frame) = encode_frame(&resp) {
                    let _ = write_all_bytes(pipe, &frame);
                }
                return;
            }
        };

        loop {
            let mut hdr = [0u8; 4];
            if read_exact_bytes(pipe, &mut hdr).is_err() {
                break;
            }
            let len = u32::from_le_bytes(hdr) as usize;
            if len > MAX_IPC_FRAME_BYTES {
                let resp = IpcResponse::Error {
                    code: IpcErrorCode::PayloadTooLarge,
                    message: format!("frame size {len} exceeds {MAX_IPC_FRAME_BYTES}"),
                };
                if let Ok(frame) = encode_frame(&resp) {
                    let _ = write_all_bytes(pipe, &frame);
                }
                break;
            }
            let mut frame = vec![0u8; 4 + len];
            frame[..4].copy_from_slice(&hdr);
            if read_exact_bytes(pipe, &mut frame[4..]).is_err() {
                break;
            }

            let response = match decode_frame::<IpcRequest>(&frame) {
                Ok(req) => dispatch_request(req, state, Some(&client)),
                Err(e) => IpcResponse::Error {
                    code: IpcErrorCode::InvalidFrame,
                    message: e.to_string(),
                },
            };

            match encode_frame(&response) {
                Ok(out) => {
                    if write_all_bytes(pipe, &out).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

/// Runs the blocking Named Pipe IPC server loop until `stop_flag` becomes true.
pub fn run_pipe_server(stop_flag: Arc<AtomicBool>) -> Result<(), String> {
    let sd = build_pipe_security_descriptor()?;
    let pipe_name = to_wstr(PIPE_NAME);
    let state = Arc::new(Mutex::new(ServiceState::new()));
    let mut first_instance = true;

    while !stop_flag.load(Ordering::SeqCst) {
        unsafe {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.ptr,
                bInheritHandle: 0,
            };
            let open_mode = if first_instance {
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            };
            let pipe = CreateNamedPipeW(
                pipe_name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                4,
                MAX_IPC_FRAME_BYTES as u32,
                MAX_IPC_FRAME_BYTES as u32,
                0,
                &sa,
            );
            if pipe == INVALID_HANDLE_VALUE {
                return Err(format!("CreateNamedPipeW failed: Win32 {}", GetLastError()));
            }
            first_instance = false;

            let connected = ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED;
            if connected && !stop_flag.load(Ordering::SeqCst) {
                handle_client_session(pipe, &state);
                DisconnectNamedPipe(pipe);
            }
            CloseHandle(pipe);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_sddl_parses_into_valid_security_descriptor() {
        let sd = build_pipe_security_descriptor().expect("SDDL should parse on Windows");
        assert!(!sd.ptr.is_null());
    }

    #[test]
    fn whitelisted_commands_dispatch_safely() {
        let state = Arc::new(Mutex::new(ServiceState::new()));
        let client = ClientIdentity {
            pid: 4242,
            session_id: 1,
            authenticated: true,
        };

        let pong = dispatch_request(IpcRequest::Ping, &state, Some(&client));
        assert!(matches!(pong, IpcResponse::Pong { .. }));

        let connect = dispatch_request(
            IpcRequest::Connect {
                profile_name: "../bad".into(),
            },
            &state,
            Some(&client),
        );
        assert!(matches!(
            connect,
            IpcResponse::Error {
                code: IpcErrorCode::ValidationError,
                ..
            }
        ));

        let valid_connect = dispatch_request(
            IpcRequest::Connect {
                profile_name: "office-tunnel".into(),
            },
            &state,
            Some(&client),
        );
        assert!(matches!(
            valid_connect,
            IpcResponse::Error {
                code: IpcErrorCode::EngineNotWired,
                ..
            }
        ));
    }
}

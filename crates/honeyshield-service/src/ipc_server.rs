use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use honeyshield_shared::{
    decode_frame, encode_frame, validate_request, DiagnosticsSnapshot, IpcErrorCode, IpcRequest,
    IpcResponse, IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, PIPE_NAME,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_MORE_DATA, ERROR_PIPE_CONNECTED,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CopySid, CreateWellKnownSid, EqualSid, GetLengthSid, GetTokenInformation,
    RevertToSelf, TokenUser, WinAnonymousSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};
use zeroize::Zeroizing;

use crate::tunnel_supervisor::{SupervisorCmd, TunnelSupervisor};
use crate::wfp_cleanup::inspect_wfp_state;
use crate::wireguard_nt::{clear_logs, snapshot_logs};

pub const PIPE_SDDL: &str = "D:(D;;FA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)";

#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub pid: u32,
    pub session_id: u32,
    pub authenticated: bool,
    pub is_admin: bool,
    pub user_sid: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessionOwner {
    pub session_id: u32,
    pub user_sid: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationContext {
    pub active_sessions: Vec<ActiveSessionOwner>,
    pub enforce_session_sid: bool,
}

unsafe fn sid_to_bytes(sid: PSID) -> Option<Vec<u8>> {
    if sid.is_null() {
        return None;
    }
    let len = GetLengthSid(sid);
    if len == 0 || len > 256 {
        return None;
    }
    let mut out = vec![0u8; len as usize];
    if CopySid(len, out.as_mut_ptr() as PSID, sid) == 0 {
        return None;
    }
    Some(out)
}

unsafe fn token_user_sid_bytes(token: HANDLE) -> Result<Vec<u8>, String> {
    let mut needed: u32 = 0;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    if needed == 0 {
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
        return Err(format!(
            "GetTokenInformation(TokenUser) failed: Win32 {}",
            GetLastError()
        ));
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    sid_to_bytes(user.User.Sid).ok_or_else(|| "CopySid(TokenUser) failed".to_string())
}

impl AuthorizationContext {
    pub fn live() -> Self {
        let running_as_system = is_running_as_local_system();
        let mut active_sessions = Vec::new();
        unsafe {
            let mut info_ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
            let mut count: u32 = 0;
            if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info_ptr, &mut count)
                != 0
                && !info_ptr.is_null()
            {
                let entries = std::slice::from_raw_parts(info_ptr, count as usize);
                for entry in entries {
                    if entry.State == WTSActive {
                        let mut tok: HANDLE = std::ptr::null_mut();
                        let user_sid = if WTSQueryUserToken(entry.SessionId, &mut tok) != 0
                            && !tok.is_null()
                        {
                            let sid = token_user_sid_bytes(tok).ok();
                            CloseHandle(tok);
                            sid
                        } else {
                            None
                        };
                        active_sessions.push(ActiveSessionOwner {
                            session_id: entry.SessionId,
                            user_sid,
                        });
                    }
                }
                WTSFreeMemory(info_ptr as *mut c_void);
            } else {
                let sess = WTSGetActiveConsoleSessionId();
                if sess != u32::MAX {
                    let mut tok: HANDLE = std::ptr::null_mut();
                    let user_sid = if WTSQueryUserToken(sess, &mut tok) != 0 && !tok.is_null() {
                        let sid = token_user_sid_bytes(tok).ok();
                        CloseHandle(tok);
                        sid
                    } else {
                        None
                    };
                    active_sessions.push(ActiveSessionOwner {
                        session_id: sess,
                        user_sid,
                    });
                }
            }
        }
        Self {
            active_sessions,
            enforce_session_sid: running_as_system,
        }
    }
}

pub fn is_state_changing_request(req: &IpcRequest) -> bool {
    !matches!(
        req,
        IpcRequest::Ping
            | IpcRequest::GetStatus
            | IpcRequest::GetProtectionPolicy
            | IpcRequest::Diagnostics
            | IpcRequest::GetLogs
            | IpcRequest::GetSplitTunnelPolicy
            | IpcRequest::GetDnsFilterState
            | IpcRequest::TestDnsFilter { .. }
    )
}

pub fn authorize_request(
    req: &IpcRequest,
    client: Option<&ClientIdentity>,
    ctx: &AuthorizationContext,
) -> Result<(), String> {
    let Some(c) = client else {
        return Err("Unauthorized IPC client: identity missing.".into());
    };
    if !c.authenticated {
        return Err("Unauthorized IPC client: session is not authenticated.".into());
    }
    if !is_state_changing_request(req) {
        return Ok(());
    }
    if c.is_admin {
        return Ok(());
    }

    let is_active_session_owner = ctx.active_sessions.iter().any(|sess| {
        if sess.session_id != c.session_id {
            return false;
        }
        match &sess.user_sid {
            Some(owner_sid) => !c.user_sid.is_empty() && c.user_sid == *owner_sid,
            None => !ctx.enforce_session_sid,
        }
    });

    if is_active_session_owner {
        Ok(())
    } else {
        let active_ids: Vec<u32> = ctx.active_sessions.iter().map(|s| s.session_id).collect();
        Err(format!(
            "Permission denied: state-changing command requires Administrator privileges or an active interactive session owner (client session={}, active sessions={active_ids:?}).",
            c.session_id
        ))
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
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return false;
        }
        let mut tok_buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            tok_buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return false;
        }
        let user = &*(tok_buf.as_ptr() as *const TOKEN_USER);
        let mut sid_buf = [0u8; 64];
        let mut sid_len = sid_buf.len() as u32;
        let ok_sid = CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        );
        let res = ok_sid != 0
            && !user.User.Sid.is_null()
            && EqualSid(user.User.Sid, sid_buf.as_ptr() as *mut c_void) != 0;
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

    let token_res = (|| -> Result<(bool, bool, Vec<u8>), String> {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
            return Err(format!("OpenThreadToken failed: Win32 {}", GetLastError()));
        }

        let user_sid_res = token_user_sid_bytes(token);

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

        let mut admin_sid = [0u8; 64];
        let mut admin_len = admin_sid.len() as u32;
        let mut is_admin_flag = 0i32;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            admin_sid.as_mut_ptr() as *mut c_void,
            &mut admin_len,
        ) != 0
        {
            CheckTokenMembership(
                token,
                admin_sid.as_mut_ptr() as *mut c_void,
                &mut is_admin_flag,
            );
        }

        CloseHandle(token);
        let user_sid = user_sid_res?;
        Ok((
            is_anon == 0 && !user_sid.is_empty(),
            is_admin_flag != 0,
            user_sid,
        ))
    })();

    let _ = RevertToSelf();
    let (authenticated, is_admin, user_sid) = token_res?;
    if !authenticated {
        return Err("Anonymous IPC client rejected".into());
    }

    Ok(ClientIdentity {
        pid,
        session_id,
        authenticated,
        is_admin,
        user_sid,
    })
}

pub fn dispatch_request(
    req: IpcRequest,
    supervisor: &TunnelSupervisor,
    client: Option<&ClientIdentity>,
) -> IpcResponse {
    let auth_ctx = AuthorizationContext::live();
    dispatch_request_with_auth(req, supervisor, client, &auth_ctx)
}

pub fn dispatch_request_with_auth(
    req: IpcRequest,
    supervisor: &TunnelSupervisor,
    client: Option<&ClientIdentity>,
    auth_ctx: &AuthorizationContext,
) -> IpcResponse {
    if let Err(e) = validate_request(&req) {
        return IpcResponse::Error {
            code: IpcErrorCode::ValidationError,
            message: e.to_string(),
        };
    }

    if let Err(msg) = authorize_request(&req, client, auth_ctx) {
        return IpcResponse::Error {
            code: IpcErrorCode::UnauthorizedClient,
            message: msg,
        };
    }

    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        IpcRequest::GetStatus => IpcResponse::Status(Box::new(supervisor.snapshot())),
        IpcRequest::Connect {
            profile_id,
            profile_name,
            config_text,
        } => {
            let z = Zeroizing::new(config_text.as_str().to_string());
            match supervisor.send(SupervisorCmd::Connect {
                profile_id,
                profile_name: profile_name.clone(),
                config_text: z,
            }) {
                Ok(()) => IpcResponse::Ack {
                    message: format!("Connecting '{profile_name}' via WireGuardNT..."),
                },
                Err(e) => IpcResponse::Error {
                    code: IpcErrorCode::ServiceError,
                    message: e,
                },
            }
        }
        IpcRequest::Disconnect => match supervisor.send(SupervisorCmd::Disconnect) {
            Ok(()) => IpcResponse::Ack {
                message: "Disconnecting tunnel...".to_string(),
            },
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::SetKillSwitch { mode } => {
            let mut pol = supervisor.current_policy();
            pol.kill_switch = mode;
            match supervisor.apply_policy(pol) {
                Ok(updated) => IpcResponse::KillSwitchUpdated {
                    mode: updated.kill_switch,
                    applied: true,
                    note: match updated.kill_switch {
                        honeyshield_shared::KillSwitchMode::Off => {
                            "Kill switch disabled; non-tunnel block rules removed.".to_string()
                        }
                        honeyshield_shared::KillSwitchMode::Dynamic => {
                            "Dynamic fail-closed WFP kill switch armed (service-lifetime).".to_string()
                        }
                        honeyshield_shared::KillSwitchMode::StrictBoot => {
                            "Strict boot-time persistent WFP kill switch armed (survives reboot before UI starts).".to_string()
                        }
                    },
                },
                Err(e) => IpcResponse::Error {
                    code: IpcErrorCode::ServiceError,
                    message: e,
                },
            }
        }
        IpcRequest::GetProtectionPolicy => {
            IpcResponse::ProtectionPolicy(supervisor.current_policy())
        }
        IpcRequest::SetProtectionPolicy { policy } => match supervisor.apply_policy(policy) {
            Ok(updated) => IpcResponse::ProtectionPolicy(updated),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::EmergencyRestore => match supervisor.emergency_restore() {
            Ok(report) => IpcResponse::EmergencyRestore(report),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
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
                wireguard_driver_version: TunnelSupervisor::driver_version_string(),
                active_honeyshield_filters,
            })
        }
        IpcRequest::GetLogs => IpcResponse::Logs(snapshot_logs()),
        IpcRequest::ClearLogs => {
            clear_logs();
            IpcResponse::Logs(Vec::new())
        }
        IpcRequest::GetSplitTunnelPolicy => {
            IpcResponse::SplitTunnelPolicy(supervisor.current_split_policy())
        }
        IpcRequest::SetSplitTunnelPolicy { policy } => {
            match supervisor.apply_split_policy(policy) {
                Ok(updated) => IpcResponse::SplitTunnelPolicy(updated),
                Err(e) => IpcResponse::Error {
                    code: IpcErrorCode::ServiceError,
                    message: e,
                },
            }
        }
        IpcRequest::GetDnsFilterState => {
            IpcResponse::DnsFilterState(Box::new(supervisor.current_dns_filter_state()))
        }
        IpcRequest::SetDnsFilterPolicy { policy } => {
            match supervisor.apply_dns_filter_policy(policy) {
                Ok(snap) => IpcResponse::DnsFilterState(Box::new(snap)),
                Err(e) => IpcResponse::Error {
                    code: IpcErrorCode::ServiceError,
                    message: e,
                },
            }
        }
        IpcRequest::UploadDnsBlocklistChunk {
            reset,
            commit,
            entries,
        } => match supervisor.upload_dns_blocklist_chunk(reset, commit, entries) {
            Ok(snap) => IpcResponse::DnsFilterState(Box::new(snap)),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::ClearDnsFilterLog => match supervisor.clear_dns_filter_log() {
            Ok(snap) => IpcResponse::DnsFilterState(Box::new(snap)),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::ResetDnsFilterStats => match supervisor.reset_dns_filter_stats() {
            Ok(snap) => IpcResponse::DnsFilterState(Box::new(snap)),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::ResetDnsFailOpen => match supervisor.reset_dns_fail_open() {
            Ok(snap) => IpcResponse::DnsFilterState(Box::new(snap)),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
        IpcRequest::TestDnsFilter { domain } => match supervisor.test_dns_filter(&domain) {
            Ok(res) => IpcResponse::DnsFilterTest(res),
            Err(e) => IpcResponse::Error {
                code: IpcErrorCode::ServiceError,
                message: e,
            },
        },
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

fn handle_client_session(pipe: HANDLE, supervisor: &Arc<TunnelSupervisor>) {
    unsafe {
        let mut client: Option<ClientIdentity> = None;

        loop {
            let mut hdr = [0u8; 4];
            if read_exact_bytes(pipe, &mut hdr).is_err() {
                break;
            }
            // ImpersonateNamedPipeClient fails with ERROR_CANNOT_IMPERSONATE (1368)
            // until at least one byte has been read from the pipe after connect.
            if client.is_none() {
                match verify_pipe_client(pipe) {
                    Ok(c) => client = Some(c),
                    Err(msg) => {
                        let resp = IpcResponse::Error {
                            code: IpcErrorCode::UnauthorizedClient,
                            message: msg,
                        };
                        if let Ok(frame) = encode_frame(&resp) {
                            let _ = write_all_bytes(pipe, &frame);
                        }
                        break;
                    }
                }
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
            let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
            frame[..4].copy_from_slice(&hdr);
            if read_exact_bytes(pipe, &mut frame[4..]).is_err() {
                break;
            }

            let response = match decode_frame::<IpcRequest>(&frame) {
                Ok(req) => dispatch_request(req, supervisor, client.as_ref()),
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

struct SendPipeHandle(HANDLE);
unsafe impl Send for SendPipeHandle {}

unsafe fn create_pipe_instance(
    sd: &OwnedSecurityDescriptor,
    pipe_name: &[u16],
    first_instance: bool,
) -> Result<HANDLE, String> {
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
        PIPE_UNLIMITED_INSTANCES,
        MAX_IPC_FRAME_BYTES as u32,
        MAX_IPC_FRAME_BYTES as u32,
        0,
        &sa,
    );
    if pipe == INVALID_HANDLE_VALUE {
        return Err(format!("CreateNamedPipeW failed: Win32 {}", GetLastError()));
    }
    Ok(pipe)
}

pub fn run_pipe_server(
    stop_flag: Arc<AtomicBool>,
    supervisor: Arc<TunnelSupervisor>,
) -> Result<(), String> {
    run_pipe_server_named(PIPE_NAME, stop_flag, supervisor)
}

pub fn run_pipe_server_named(
    name: &str,
    stop_flag: Arc<AtomicBool>,
    supervisor: Arc<TunnelSupervisor>,
) -> Result<(), String> {
    let sd = build_pipe_security_descriptor()?;
    let pipe_name = to_wstr(name);
    let mut current_pipe = unsafe { create_pipe_instance(&sd, &pipe_name, true)? };

    while !stop_flag.load(Ordering::SeqCst) {
        unsafe {
            let connected = ConnectNamedPipe(current_pipe, std::ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED;
            if stop_flag.load(Ordering::SeqCst) {
                CloseHandle(current_pipe);
                break;
            }
            // Pre-create next listening pipe instance before spawning worker so
            // back-to-back clients never hit ERROR_FILE_NOT_FOUND between handoffs.
            let next_pipe = create_pipe_instance(&sd, &pipe_name, false);
            if connected {
                let sup_bg = Arc::clone(&supervisor);
                let send_pipe = SendPipeHandle(current_pipe);
                thread::spawn(move || {
                    let h = send_pipe;
                    handle_client_session(h.0, &sup_bg);
                    DisconnectNamedPipe(h.0);
                    CloseHandle(h.0);
                });
            } else {
                CloseHandle(current_pipe);
            }
            current_pipe = next_pipe?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use honeyshield_shared::SensitiveString;

    #[test]
    fn pipe_sddl_parses_into_valid_security_descriptor() {
        let sd = build_pipe_security_descriptor().expect("SDDL should parse on Windows");
        assert!(!sd.ptr.is_null());
    }

    #[test]
    fn whitelisted_commands_dispatch_to_supervisor() {
        let sup = TunnelSupervisor::start();
        let console_sid = vec![1, 2, 3, 4];
        let client = ClientIdentity {
            pid: 4242,
            session_id: 1,
            authenticated: true,
            is_admin: false,
            user_sid: console_sid.clone(),
        };
        let ctx = AuthorizationContext {
            active_sessions: vec![ActiveSessionOwner {
                session_id: 1,
                user_sid: Some(console_sid),
            }],
            enforce_session_sid: true,
        };

        let pong = dispatch_request_with_auth(IpcRequest::Ping, &sup, Some(&client), &ctx);
        assert!(matches!(pong, IpcResponse::Pong { .. }));

        let bad_connect = dispatch_request_with_auth(
            IpcRequest::Connect {
                profile_id: "../bad".into(),
                profile_name: "ok".into(),
                config_text: SensitiveString::new("x".into()),
            },
            &sup,
            Some(&client),
            &ctx,
        );
        assert!(matches!(
            bad_connect,
            IpcResponse::Error {
                code: IpcErrorCode::ValidationError,
                ..
            }
        ));

        let status = dispatch_request_with_auth(IpcRequest::GetStatus, &sup, Some(&client), &ctx);
        assert!(matches!(status, IpcResponse::Status(_)));
        let _ = sup.send(SupervisorCmd::Shutdown);
    }

    #[test]
    fn state_changing_commands_enforce_admin_or_active_interactive_owner() {
        let sup = TunnelSupervisor::start();
        let console_sid = vec![1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1];
        let rdp_sid = vec![1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 2];
        let other_sid = vec![1, 5, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0, 3];
        let ctx = AuthorizationContext {
            // Session 1 = active console, Session 2 = active RDP; disconnected session 3 excluded.
            active_sessions: vec![
                ActiveSessionOwner {
                    session_id: 1,
                    user_sid: Some(console_sid.clone()),
                },
                ActiveSessionOwner {
                    session_id: 2,
                    user_sid: Some(rdp_sid.clone()),
                },
            ],
            enforce_session_sid: true,
        };

        // 1. Standard user in disconnected / inactive session (session 3) -> read-only ok, mutations denied.
        let disconnected_std = ClientIdentity {
            pid: 5001,
            session_id: 3,
            authenticated: true,
            is_admin: false,
            user_sid: console_sid.clone(),
        };
        assert!(matches!(
            dispatch_request_with_auth(IpcRequest::Ping, &sup, Some(&disconnected_std), &ctx),
            IpcResponse::Pong { .. }
        ));
        assert!(matches!(
            dispatch_request_with_auth(IpcRequest::GetStatus, &sup, Some(&disconnected_std), &ctx),
            IpcResponse::Status(_)
        ));
        assert!(matches!(
            dispatch_request_with_auth(
                IpcRequest::GetProtectionPolicy,
                &sup,
                Some(&disconnected_std),
                &ctx
            ),
            IpcResponse::ProtectionPolicy(_)
        ));
        assert!(matches!(
            dispatch_request_with_auth(IpcRequest::GetLogs, &sup, Some(&disconnected_std), &ctx),
            IpcResponse::Logs(_)
        ));
        for mutating in [
            IpcRequest::SetKillSwitch {
                mode: honeyshield_shared::KillSwitchMode::Dynamic,
            },
            IpcRequest::EmergencyRestore,
            IpcRequest::Disconnect,
            IpcRequest::ClearLogs,
            IpcRequest::SetProtectionPolicy {
                policy: Default::default(),
            },
            IpcRequest::SetDnsFilterPolicy {
                policy: Default::default(),
            },
        ] {
            let r = dispatch_request_with_auth(mutating, &sup, Some(&disconnected_std), &ctx);
            assert!(
                matches!(
                    r,
                    IpcResponse::Error {
                        code: IpcErrorCode::UnauthorizedClient,
                        ..
                    }
                ),
                "expected UnauthorizedClient for disconnected/non-active session user, got {r:?}"
            );
        }

        // 2. Different user SID in an active session (e.g. non-owner in session 1 or session 2) -> mutation denied.
        let wrong_user_same_session = ClientIdentity {
            pid: 5002,
            session_id: 1,
            authenticated: true,
            is_admin: false,
            user_sid: other_sid,
        };
        assert!(matches!(
            dispatch_request_with_auth(
                IpcRequest::EmergencyRestore,
                &sup,
                Some(&wrong_user_same_session),
                &ctx
            ),
            IpcResponse::Error {
                code: IpcErrorCode::UnauthorizedClient,
                ..
            }
        ));

        // 3. Console session owner (standard non-admin UI) -> allowed!
        let active_console_owner = ClientIdentity {
            pid: 5003,
            session_id: 1,
            authenticated: true,
            is_admin: false,
            user_sid: console_sid.clone(),
        };
        assert!(authorize_request(
            &IpcRequest::SetKillSwitch {
                mode: honeyshield_shared::KillSwitchMode::Dynamic
            },
            Some(&active_console_owner),
            &ctx
        )
        .is_ok());

        // 4. Active RDP session owner (non-admin in WTSActive session 2 with matching SID) -> allowed!
        let active_rdp_owner = ClientIdentity {
            pid: 5005,
            session_id: 2,
            authenticated: true,
            is_admin: false,
            user_sid: rdp_sid.clone(),
        };
        assert!(authorize_request(
            &IpcRequest::SetKillSwitch {
                mode: honeyshield_shared::KillSwitchMode::Dynamic
            },
            Some(&active_rdp_owner),
            &ctx
        )
        .is_ok());

        // RDP user cannot impersonate ownership if client claims wrong session ID (session 1 != session 2).
        let mismatched_sess_rdp = ClientIdentity {
            pid: 5006,
            session_id: 1,
            authenticated: true,
            is_admin: false,
            user_sid: rdp_sid,
        };
        assert!(
            authorize_request(&IpcRequest::Disconnect, Some(&mismatched_sess_rdp), &ctx).is_err()
        );

        // 5. Elevated Administrator even in Session 0 -> allowed!
        let remote_admin = ClientIdentity {
            pid: 5004,
            session_id: 0,
            authenticated: true,
            is_admin: true,
            user_sid: console_sid,
        };
        assert!(
            authorize_request(&IpcRequest::EmergencyRestore, Some(&remote_admin), &ctx).is_ok()
        );

        // 6. Strict LocalSystem mode with unknown session user SID rejects non-admin client.
        let unknown_console_ctx = AuthorizationContext {
            active_sessions: vec![ActiveSessionOwner {
                session_id: 1,
                user_sid: None,
            }],
            enforce_session_sid: true,
        };
        assert!(authorize_request(
            &IpcRequest::Disconnect,
            Some(&active_console_owner),
            &unknown_console_ctx
        )
        .is_err());

        let _ = sup.send(SupervisorCmd::Shutdown);
    }

    #[test]
    fn loopback_single_session_authenticates_after_first_read() {
        use std::io::{Read, Write};
        use std::os::windows::fs::OpenOptionsExt;

        let pipe_path = format!(r"\\.\pipe\HoneyShieldUnitLoop_{}", std::process::id());
        let sd = build_pipe_security_descriptor().expect("sddl");
        let pipe_w = to_wstr(&pipe_path);
        let pipe =
            unsafe { create_pipe_instance(&sd, &pipe_w, true).expect("first instance succeeds") };
        let sup = Arc::new(TunnelSupervisor::start());
        let sup_srv = Arc::clone(&sup);
        let send_pipe = SendPipeHandle(pipe);
        let srv = thread::spawn(move || unsafe {
            let h = send_pipe;
            let conn = ConnectNamedPipe(h.0, std::ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED;
            assert!(conn);
            handle_client_session(h.0, &sup_srv);
            DisconnectNamedPipe(h.0);
            CloseHandle(h.0);
        });

        let req_bytes = encode_frame(&IpcRequest::Ping).expect("encode ping");
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0)
            .open(&pipe_path)
            .expect("open pipe client");
        f.write_all(&req_bytes).expect("write ping");
        f.flush().expect("flush");
        let mut hdr = [0u8; 4];
        f.read_exact(&mut hdr).expect("read resp hdr");
        let len = u32::from_le_bytes(hdr) as usize;
        let mut resp_frame = vec![0u8; 4 + len];
        resp_frame[..4].copy_from_slice(&hdr);
        f.read_exact(&mut resp_frame[4..]).expect("read resp body");
        let resp = decode_frame::<IpcResponse>(&resp_frame).expect("decode pong");
        assert!(matches!(resp, IpcResponse::Pong { .. }));
        drop(f);
        srv.join().expect("server thread");
        let _ = sup.send(SupervisorCmd::Shutdown);
    }
}

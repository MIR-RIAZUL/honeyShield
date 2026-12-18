#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod diagnostics;
mod pipe_client;
mod win_helpers;

use std::time::{SystemTime, UNIX_EPOCH};

use diagnostics::{run_full_leak_diagnostics, run_hidden_curl, LeakDiagnosticsReport};
use honeyshield_core::config::{GeneratedKeypair, ManualConfigInput};
use honeyshield_core::{
    build_config_text, generate_keypair_base64, parse_config_summary, probe_icmp_host,
    rank_smart_connect, ConfigSummary, ConfigValidationError, ProfileMetadata, ProfileStore,
    SmartConnectCandidate, SmartConnectScore,
};
use honeyshield_shared::{
    ConnectionState, DiagnosticsSnapshot, EmergencyRestoreReport, IpcErrorCode, IpcRequest,
    IpcResponse, PingProbeResult, ProtectionPolicy, SensitiveString, ServiceLogEntry,
    ServiceStatusSnapshot,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiServiceProbe {
    service_reachable: bool,
    status: Option<ServiceStatusSnapshot>,
    diagnostics: Option<DiagnosticsSnapshot>,
    logs: Vec<ServiceLogEntry>,
    error: Option<String>,
    os: String,
    arch: String,
    app_version: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmartConnectOutcome {
    chosen: SmartConnectScore,
    ranked: Vec<SmartConnectScore>,
    profiles: Vec<ProfileMetadata>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicIpResult {
    ip: String,
    checked_unix: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tauri::command]
fn probe_service() -> UiServiceProbe {
    let status = match pipe_client::send_ipc_request(&IpcRequest::GetStatus) {
        Ok(IpcResponse::Status(s)) => Some(*s),
        Ok(_) => None,
        Err(err) => {
            return UiServiceProbe {
                service_reachable: false,
                status: None,
                diagnostics: None,
                logs: Vec::new(),
                error: Some(err),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                app_version: env!("CARGO_PKG_VERSION").to_string(),
            };
        }
    };

    // Update last_success_unix when service reports an active verified handshake.
    if let Some(ref st) = status {
        if st.state == ConnectionState::Connected {
            if let Some(ref pid) = st.active_profile_id {
                if let Ok(store) = ProfileStore::default_user_store() {
                    let _ = store.record_connection_result(pid, true);
                }
            }
        }
    }

    let diagnostics = match pipe_client::send_ipc_request(&IpcRequest::Diagnostics) {
        Ok(IpcResponse::Diagnostics(d)) => Some(d),
        _ => None,
    };
    let logs = match pipe_client::send_ipc_request(&IpcRequest::GetLogs) {
        Ok(IpcResponse::Logs(l)) => l,
        _ => Vec::new(),
    };

    UiServiceProbe {
        service_reachable: true,
        status,
        diagnostics,
        logs,
        error: None,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[tauri::command]
fn ensure_service_running() -> Result<(), String> {
    win_helpers::elevate_ensure_service_running()
}

#[tauri::command]
fn validate_config_preview(raw_config: String) -> Result<ConfigSummary, ConfigValidationError> {
    parse_config_summary(&raw_config)
}

#[tauri::command]
fn generate_wireguard_keypair() -> Result<GeneratedKeypair, String> {
    generate_keypair_base64()
}

#[tauri::command]
fn list_profiles() -> Result<Vec<ProfileMetadata>, String> {
    ProfileStore::default_user_store()?.list()
}

#[tauri::command]
fn import_profile(name: String, raw_config: String) -> Result<ProfileMetadata, String> {
    ProfileStore::default_user_store()?.import_profile(&name, &raw_config)
}

#[tauri::command]
fn import_manual_profile(
    name: String,
    input: ManualConfigInput,
) -> Result<ProfileMetadata, String> {
    let conf = build_config_text(&input).map_err(|e| e.to_string())?;
    ProfileStore::default_user_store()?.import_profile(&name, &conf)
}

#[tauri::command]
fn rename_profile(id: String, new_name: String) -> Result<ProfileMetadata, String> {
    ProfileStore::default_user_store()?.rename(&id, &new_name)
}

#[tauri::command]
fn set_profile_favorite(id: String, favorite: bool) -> Result<ProfileMetadata, String> {
    ProfileStore::default_user_store()?.set_favorite(&id, favorite)
}

#[tauri::command]
fn delete_profile(id: String) -> Result<(), String> {
    ProfileStore::default_user_store()?.delete(&id)
}

#[tauri::command]
fn export_profile_confirmed(id: String, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Export requires explicit confirmation.".to_string());
    }
    let store = ProfileStore::default_user_store()?;
    let meta = store.get_meta(&id)?;
    let Some(dest) = win_helpers::pick_export_conf_path(&meta.name) else {
        return Err("Export cancelled.".to_string());
    };
    let decrypted = store.load_decrypted_config(&id)?;
    std::fs::write(&dest, decrypted.as_bytes())
        .map_err(|e| format!("Failed writing exported file: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
async fn probe_profile(id: String) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = ProfileStore::default_user_store()?;
        let (host, _port) = store.extract_primary_endpoint(&id)?;
        let res: PingProbeResult = probe_icmp_host(&host, 4, 900);
        store.record_probe(&id, res.avg_ms, res.jitter_ms, res.loss_pct)
    })
    .await
    .map_err(|e| format!("Probe task failed: {e}"))?
}

#[tauri::command]
fn connect_profile(id: String) -> Result<String, String> {
    let store = ProfileStore::default_user_store()?;
    let meta = store.get_meta(&id)?;
    let decrypted = store.load_decrypted_config(&id)?;
    let req = IpcRequest::Connect {
        profile_id: meta.id.clone(),
        profile_name: meta.name.clone(),
        config_text: SensitiveString::new((*decrypted).clone()),
    };
    drop(decrypted);

    match pipe_client::send_ipc_request(&req)? {
        IpcResponse::Ack { message } => {
            let _ = store.record_connection_result(&id, false);
            Ok(message)
        }
        IpcResponse::Error {
            code: IpcErrorCode::UnauthorizedClient,
            message,
        } => Err(format!("Permission denied: {message}")),
        IpcResponse::Error { message, .. } => Err(message),
        _ => Err("Unexpected response from HoneyShieldService.".to_string()),
    }
}

#[tauri::command]
fn disconnect_tunnel() -> Result<String, String> {
    match pipe_client::send_ipc_request(&IpcRequest::Disconnect)? {
        IpcResponse::Ack { message } => Ok(message),
        IpcResponse::Error { message, .. } => Err(message),
        _ => Err("Unexpected response from HoneyShieldService.".to_string()),
    }
}

#[tauri::command]
async fn smart_connect() -> Result<SmartConnectOutcome, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = ProfileStore::default_user_store()?;
        let mut profiles = store.list()?;
        if profiles.is_empty() {
            return Err("No saved VPN profiles to connect.".to_string());
        }

        for p in &mut profiles {
            if let Ok((host, _)) = store.extract_primary_endpoint(&p.id) {
                let res = probe_icmp_host(&host, 3, 750);
                if let Ok(updated) =
                    store.record_probe(&p.id, res.avg_ms, res.jitter_ms, res.loss_pct)
                {
                    *p = updated;
                }
            }
        }

        let candidates: Vec<SmartConnectCandidate> = profiles
            .iter()
            .map(|p| SmartConnectCandidate {
                id: p.id.clone(),
                name: p.name.clone(),
                ping_ms: p.last_ping_ms,
                jitter_ms: p.last_jitter_ms,
                loss_pct: p.last_loss_pct,
                last_success_unix: p.last_success_unix,
                favorite: p.favorite,
            })
            .collect();

        let ranked = rank_smart_connect(&candidates, now_unix());
        let chosen = ranked
            .first()
            .cloned()
            .ok_or_else(|| "No Smart Connect candidates available.".to_string())?;

        connect_profile(chosen.id.clone())?;
        Ok(SmartConnectOutcome {
            chosen,
            ranked,
            profiles,
        })
    })
    .await
    .map_err(|e| format!("Smart Connect task failed: {e}"))?
}

#[tauri::command]
async fn check_public_ip() -> Result<PublicIpResult, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let ip = run_hidden_curl(&["-s", "--max-time", "6", "https://api.ipify.org"])
            .map_err(|e| format!("Public IP lookup failed ({e}). Check network connectivity."))?;
        Ok(PublicIpResult {
            ip,
            checked_unix: now_unix(),
        })
    })
    .await
    .map_err(|e| format!("Public IP task failed: {e}"))?
}

#[tauri::command]
fn get_protection_policy() -> Result<ProtectionPolicy, String> {
    match pipe_client::send_ipc_request(&IpcRequest::GetProtectionPolicy)? {
        IpcResponse::ProtectionPolicy(p) => Ok(p),
        IpcResponse::Error { message, .. } => Err(message),
        _ => Err("Unexpected response from HoneyShieldService.".to_string()),
    }
}

#[tauri::command]
fn set_protection_policy(policy: ProtectionPolicy) -> Result<ProtectionPolicy, String> {
    match pipe_client::send_ipc_request(&IpcRequest::SetProtectionPolicy { policy })? {
        IpcResponse::ProtectionPolicy(p) => Ok(p),
        IpcResponse::Error { message, .. } => Err(message),
        _ => Err("Unexpected response from HoneyShieldService.".to_string()),
    }
}

#[tauri::command]
async fn emergency_restore() -> Result<EmergencyRestoreReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(IpcResponse::EmergencyRestore(rep)) =
            pipe_client::send_ipc_request(&IpcRequest::EmergencyRestore)
        {
            return Ok(rep);
        }
        // Fallback when HoneyShieldService is stopped/offline: run UAC-elevated cleanup binary.
        win_helpers::elevate_service_command("emergency-restore")?;
        Ok(EmergencyRestoreReport {
            filters_removed: 0,
            sublayer_removed: true,
            provider_removed: true,
            tunnel_disconnected: true,
            kill_switch_cleared: true,
            boot_start_reverted: true,
            dns_flushed: true,
            note: "Emergency restore executed via elevated HoneyShieldService recovery command."
                .to_string(),
        })
    })
    .await
    .map_err(|e| format!("Emergency restore task failed: {e}"))?
}

#[tauri::command]
async fn run_leak_diagnostics() -> Result<LeakDiagnosticsReport, String> {
    tauri::async_runtime::spawn_blocking(run_full_leak_diagnostics)
        .await
        .map_err(|e| format!("Leak diagnostics task failed: {e}"))
}

#[tauri::command]
fn export_redacted_diagnostics(redacted_json: String) -> Result<String, String> {
    let Some(dest) =
        win_helpers::pick_save_file_path("honeyshield-diagnostics-redacted", "json", "JSON Report")
    else {
        return Err("Export cancelled.".to_string());
    };
    std::fs::write(&dest, redacted_json.as_bytes())
        .map_err(|e| format!("Failed writing diagnostic report: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            probe_service,
            ensure_service_running,
            validate_config_preview,
            generate_wireguard_keypair,
            list_profiles,
            import_profile,
            import_manual_profile,
            rename_profile,
            set_profile_favorite,
            delete_profile,
            export_profile_confirmed,
            probe_profile,
            connect_profile,
            disconnect_tunnel,
            smart_connect,
            check_public_ip,
            get_protection_policy,
            set_protection_policy,
            emergency_restore,
            run_leak_diagnostics,
            export_redacted_diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running HoneyShield VPN application");
}

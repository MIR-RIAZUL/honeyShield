#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod diagnostics;
mod pipe_client;
mod tray;
mod win_helpers;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use diagnostics::{run_full_leak_diagnostics, run_hidden_curl, LeakDiagnosticsReport};
use honeyshield_core::config::{GeneratedKeypair, ManualConfigInput};
use honeyshield_core::{
    apply_game_split_preset_with_apps, apply_tunnel_overrides, build_config_text,
    detect_split_conflicts, discover_installed_apps, export_usage_csv, generate_keypair_base64,
    load_blocklist_source, parse_config_summary, preset_bundle, probe_icmp_host, probe_path_mtu,
    probe_wifi_state, rank_smart_connect, read_process_working_set_kb, BuiltInBlocklistFeed,
    ConfigSummary, ConfigValidationError, DnsFilterDecision, DnsFilterMatcher, DnsFilterStore,
    InstalledAppInfo, MtuProbeResult, ProfileIntegrityReport, ProfileMetadata,
    ProfileMetadataPatch, ProfileStore, SecurityPresetId, SecurityProfileBundle,
    SmartConnectCandidate, SmartConnectScore, SplitConflictWarning, SplitTunnelStore,
    StabilityEventKind, UsageStatsSnapshot, UsageStatsStore, WifiNetworkSnapshot, WifiPolicy,
    WifiPolicyStore, BUILT_IN_FEEDS,
};
use honeyshield_shared::{
    ConnectionState, CustomBlocklistSource, DiagnosticsSnapshot, DnsBlocklistChunkEntry,
    DnsFilterCategory, DnsFilterPolicy, DnsFilterSnapshot, DnsFilterTestResult,
    EmergencyRestoreReport, IpcErrorCode, IpcRequest, IpcResponse, PingProbeResult,
    ProtectionPolicy, SensitiveString, ServiceLogEntry, ServiceStatusSnapshot, SplitTunnelPolicy,
};
use serde::Serialize;
use tauri::{AppHandle, Manager, State, WindowEvent};
use tray::{init_system_tray, refresh_tray_visuals, TraySharedState};

static APP_START: OnceLock<Instant> = OnceLock::new();
static STARTUP_READY_MS: OnceLock<u64> = OnceLock::new();

struct AppRuntimeState {
    tray: Arc<Mutex<TraySharedState>>,
    stability_tracker: Mutex<StabilityTracker>,
}

#[derive(Default)]
struct StabilityTracker {
    prev_state: Option<ConnectionState>,
    prev_profile: Option<String>,
    session_start_unix: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiServiceProbe {
    service_reachable: bool,
    status: Option<ServiceStatusSnapshot>,
    diagnostics: Option<DiagnosticsSnapshot>,
    logs: Vec<ServiceLogEntry>,
    usage_stats: UsageStatsSnapshot,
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimePerformanceMetrics {
    startup_ms: Option<u64>,
    ui_working_set_kb: Option<u64>,
    service_working_set_kb: Option<u64>,
    launch_at_login: bool,
    tray_ready: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn update_stability_and_stats(
    tracker_mutex: &Mutex<StabilityTracker>,
    st: &ServiceStatusSnapshot,
) -> UsageStatsSnapshot {
    let stats_store = UsageStatsStore::default_user_store().ok();
    let now = now_unix();

    if let Ok(mut tr) = tracker_mutex.lock() {
        let profile_name = st
            .active_profile_name
            .clone()
            .or_else(|| tr.prev_profile.clone())
            .unwrap_or_else(|| "Tunnel".to_string());
        let prev = tr.prev_state;

        if prev != Some(st.state) {
            if let Some(ref store) = stats_store {
                let dur = tr.session_start_unix.map(|start| now.saturating_sub(start));
                match (prev, st.state) {
                    (Some(ConnectionState::Reconnecting), ConnectionState::Connected) => {
                        let _ = store.record_stability_event(
                            StabilityEventKind::Reconnected,
                            &profile_name,
                            "Tunnel handshake re-established automatically.",
                            None,
                        );
                    }
                    (_, ConnectionState::Connected) => {
                        tr.session_start_unix = st.connected_since_unix.or(Some(now));
                        tr.prev_profile = Some(profile_name.clone());
                        let _ = store.record_stability_event(
                            StabilityEventKind::Connected,
                            &profile_name,
                            "Handshake verified via WireGuardNT.",
                            None,
                        );
                    }
                    (Some(ConnectionState::Connected), ConnectionState::Reconnecting) => {
                        let _ = store.record_stability_event(
                            StabilityEventKind::Reconnecting,
                            &profile_name,
                            if st.phase_note.is_empty() {
                                "Network change or keepalive timeout; rebinding endpoint."
                            } else {
                                &st.phase_note
                            },
                            None,
                        );
                    }
                    (
                        Some(ConnectionState::Connected | ConnectionState::Reconnecting),
                        ConnectionState::Disconnected,
                    ) => {
                        let _ = store.record_stability_event(
                            StabilityEventKind::Disconnected,
                            &profile_name,
                            if st.note.is_empty() {
                                "Disconnected cleanly."
                            } else {
                                &st.note
                            },
                            dur,
                        );
                        tr.session_start_unix = None;
                    }
                    (_, ConnectionState::Error) => {
                        let kind = if prev == Some(ConnectionState::Connected) {
                            StabilityEventKind::Dropped
                        } else {
                            StabilityEventKind::Error
                        };
                        let _ = store.record_stability_event(
                            kind,
                            &profile_name,
                            if st.note.is_empty() {
                                "Tunnel error."
                            } else {
                                &st.note
                            },
                            dur,
                        );
                        tr.session_start_unix = None;
                    }
                    _ => {}
                }
            }
            tr.prev_state = Some(st.state);
        }
    }

    if let Some(ref store) = stats_store {
        if st.state == ConnectionState::Connected {
            let sess_key = format!(
                "{}:{}",
                st.active_profile_id.as_deref().unwrap_or("none"),
                st.connected_since_unix.unwrap_or(0)
            );
            if let Ok(updated) = store.record_active_sample(
                &sess_key,
                st.connected_since_unix,
                st.rx_bytes,
                st.tx_bytes,
                st.tunnel_ping_ms,
                st.tunnel_jitter_ms,
                st.tunnel_loss_pct,
            ) {
                return updated;
            }
        }
        return store.load();
    }

    UsageStatsSnapshot::default()
}

pub(crate) fn connect_profile_blocking(id: String) -> Result<String, String> {
    let store = ProfileStore::default_user_store()?;
    let meta = store.get_meta(&id)?;
    let decrypted = store.load_decrypted_config(&id)?;
    let effective = apply_tunnel_overrides(&decrypted, meta.mtu_override, meta.keepalive_override)
        .map_err(|e| e.to_string())?;
    drop(decrypted);

    let req = IpcRequest::Connect {
        profile_id: meta.id.clone(),
        profile_name: meta.name.clone(),
        config_text: SensitiveString::new((*effective).clone()),
    };
    drop(effective);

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

pub(crate) fn smart_connect_blocking() -> Result<SmartConnectOutcome, String> {
    let store = ProfileStore::default_user_store()?;
    let mut profiles = store.list()?;
    if profiles.is_empty() {
        return Err("No saved VPN profiles to connect.".to_string());
    }

    for p in &mut profiles {
        if let Ok((host, _)) = store.extract_primary_endpoint(&p.id) {
            let res = probe_icmp_host(&host, 3, 750);
            if let Ok(updated) = store.record_probe(&p.id, res.avg_ms, res.jitter_ms, res.loss_pct)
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

    connect_profile_blocking(chosen.id.clone())?;
    Ok(SmartConnectOutcome {
        chosen,
        ranked,
        profiles,
    })
}

#[tauri::command]
async fn probe_service(
    app: AppHandle,
    state: State<'_, AppRuntimeState>,
    include_diagnostics: Option<bool>,
    include_logs: Option<bool>,
) -> Result<UiServiceProbe, String> {
    let want_diag = include_diagnostics.unwrap_or(false);
    let want_logs = include_logs.unwrap_or(false);
    let tray_state = Arc::clone(&state.tray);

    let (status, diagnostics, logs, err_opt) = tauri::async_runtime::spawn_blocking(move || {
        let status = match pipe_client::send_ipc_request(&IpcRequest::GetStatus) {
            Ok(IpcResponse::Status(s)) => Some(*s),
            Ok(_) => None,
            Err(err) => return (None, None, Vec::new(), Some(err)),
        };

        if let Some(ref st) = status {
            if st.state == ConnectionState::Connected {
                if let Some(ref pid) = st.active_profile_id {
                    if let Ok(store) = ProfileStore::default_user_store() {
                        let _ = store.record_connection_result(pid, true);
                    }
                }
            }
        }

        let diagnostics = if want_diag {
            match pipe_client::send_ipc_request(&IpcRequest::Diagnostics) {
                Ok(IpcResponse::Diagnostics(d)) => Some(d),
                _ => None,
            }
        } else {
            None
        };

        let logs = if want_logs {
            match pipe_client::send_ipc_request(&IpcRequest::GetLogs) {
                Ok(IpcResponse::Logs(l)) => l,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        (status, diagnostics, logs, None)
    })
    .await
    .map_err(|e| format!("Probe task failed: {e}"))?;

    if let Some(err) = err_opt {
        refresh_tray_visuals(&app, None, &tray_state);
        let usage_stats = UsageStatsStore::default_user_store()
            .map(|s| s.load())
            .unwrap_or_default();
        return Ok(UiServiceProbe {
            service_reachable: false,
            status: None,
            diagnostics: None,
            logs: Vec::new(),
            usage_stats,
            error: Some(err),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        });
    }

    let usage_stats = match status {
        Some(ref st) => update_stability_and_stats(&state.stability_tracker, st),
        None => UsageStatsStore::default_user_store()
            .map(|s| s.load())
            .unwrap_or_default(),
    };
    refresh_tray_visuals(&app, status.as_ref(), &tray_state);

    Ok(UiServiceProbe {
        service_reachable: true,
        status,
        diagnostics,
        logs,
        usage_stats,
        error: None,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

#[tauri::command]
async fn ensure_service_running() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(win_helpers::elevate_ensure_service_running)
        .await
        .map_err(|e| format!("Service launch failed: {e}"))?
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
async fn list_profiles() -> Result<Vec<ProfileMetadata>, String> {
    tauri::async_runtime::spawn_blocking(|| ProfileStore::default_user_store()?.list())
        .await
        .map_err(|e| format!("List profiles task failed: {e}"))?
}

#[tauri::command]
async fn import_profile(name: String, raw_config: String) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ProfileStore::default_user_store()?.import_profile(&name, &raw_config)
    })
    .await
    .map_err(|e| format!("Import task failed: {e}"))?
}

#[tauri::command]
async fn import_manual_profile(
    name: String,
    input: ManualConfigInput,
) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let conf = build_config_text(&input).map_err(|e| e.to_string())?;
        ProfileStore::default_user_store()?.import_profile(&name, &conf)
    })
    .await
    .map_err(|e| format!("Manual import task failed: {e}"))?
}

#[tauri::command]
async fn rename_profile(id: String, new_name: String) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ProfileStore::default_user_store()?.rename(&id, &new_name)
    })
    .await
    .map_err(|e| format!("Rename task failed: {e}"))?
}

#[tauri::command]
async fn update_profile_metadata(
    id: String,
    patch: ProfileMetadataPatch,
) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ProfileStore::default_user_store()?.update_metadata(&id, patch)
    })
    .await
    .map_err(|e| format!("Update metadata task failed: {e}"))?
}

#[tauri::command]
async fn set_profile_favorite(id: String, favorite: bool) -> Result<ProfileMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ProfileStore::default_user_store()?.set_favorite(&id, favorite)
    })
    .await
    .map_err(|e| format!("Favorite update failed: {e}"))?
}

#[tauri::command]
async fn delete_profile(id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || ProfileStore::default_user_store()?.delete(&id))
        .await
        .map_err(|e| format!("Delete task failed: {e}"))?
}

#[tauri::command]
async fn verify_all_profiles_integrity() -> Result<Vec<ProfileIntegrityReport>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        ProfileStore::default_user_store()?.verify_all_integrity()
    })
    .await
    .map_err(|e| format!("Integrity check task failed: {e}"))?
}

#[tauri::command]
async fn delete_all_profiles(confirmed: bool) -> Result<(), String> {
    if !confirmed {
        return Err("Deleting all profiles requires explicit confirmation.".to_string());
    }
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(IpcResponse::Status(st)) = pipe_client::send_ipc_request(&IpcRequest::GetStatus) {
            if st.state != ConnectionState::Disconnected {
                return Err(
                    "Disconnect the active VPN tunnel before deleting all stored profiles."
                        .to_string(),
                );
            }
        }
        ProfileStore::default_user_store()?.delete_all()
    })
    .await
    .map_err(|e| format!("Delete all task failed: {e}"))?
}

#[tauri::command]
async fn clear_service_logs() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| {
        let _ = pipe_client::send_ipc_request(&IpcRequest::ClearLogs);
        Ok(())
    })
    .await
    .map_err(|e| format!("Clear logs failed: {e}"))?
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
        let res: PingProbeResult = probe_icmp_host(&host, 5, 1200);
        store.record_probe(&id, res.avg_ms, res.jitter_ms, res.loss_pct)
    })
    .await
    .map_err(|e| format!("Probe task failed: {e}"))?
}

#[tauri::command]
async fn auto_probe_mtu(profile_id: Option<String>) -> Result<MtuProbeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let host = if let Some(pid) = profile_id {
            let store = ProfileStore::default_user_store()?;
            store
                .extract_primary_endpoint(&pid)
                .map(|(h, _)| h)
                .unwrap_or_else(|_| "1.1.1.1".to_string())
        } else {
            "1.1.1.1".to_string()
        };
        Ok(probe_path_mtu(&host, 850))
    })
    .await
    .map_err(|e| format!("MTU probe task failed: {e}"))?
}

#[tauri::command]
async fn connect_profile(id: String, state: State<'_, AppRuntimeState>) -> Result<String, String> {
    if let Ok(mut g) = state.tray.lock() {
        g.last_profile_id = Some(id.clone());
    }
    tauri::async_runtime::spawn_blocking(move || connect_profile_blocking(id))
        .await
        .map_err(|e| format!("Connect task failed: {e}"))?
}

#[tauri::command]
async fn disconnect_tunnel() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match pipe_client::send_ipc_request(&IpcRequest::Disconnect)? {
            IpcResponse::Ack { message } => Ok(message),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected response from HoneyShieldService.".to_string()),
        }
    })
    .await
    .map_err(|e| format!("Disconnect task failed: {e}"))?
}

#[tauri::command]
async fn smart_connect(state: State<'_, AppRuntimeState>) -> Result<SmartConnectOutcome, String> {
    let outcome = tauri::async_runtime::spawn_blocking(smart_connect_blocking)
        .await
        .map_err(|e| format!("Smart Connect task failed: {e}"))??;
    if let Ok(mut g) = state.tray.lock() {
        g.last_profile_id = Some(outcome.chosen.id.clone());
    }
    Ok(outcome)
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
async fn get_protection_policy() -> Result<ProtectionPolicy, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match pipe_client::send_ipc_request(&IpcRequest::GetProtectionPolicy)? {
            IpcResponse::ProtectionPolicy(p) => Ok(p),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected response from HoneyShieldService.".to_string()),
        }
    })
    .await
    .map_err(|e| format!("Policy fetch task failed: {e}"))?
}

#[tauri::command]
async fn set_protection_policy(policy: ProtectionPolicy) -> Result<ProtectionPolicy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match pipe_client::send_ipc_request(&IpcRequest::SetProtectionPolicy { policy })? {
            IpcResponse::ProtectionPolicy(p) => Ok(p),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected response from HoneyShieldService.".to_string()),
        }
    })
    .await
    .map_err(|e| format!("Policy apply task failed: {e}"))?
}

#[tauri::command]
async fn apply_security_preset(preset: SecurityPresetId) -> Result<SecurityProfileBundle, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let bundle = preset_bundle(preset);
        let applied_policy =
            match pipe_client::send_ipc_request(&IpcRequest::SetProtectionPolicy {
                policy: bundle.policy.clone(),
            })? {
                IpcResponse::ProtectionPolicy(p) => p,
                IpcResponse::Error { message, .. } => return Err(message),
                _ => return Err("Unexpected response from HoneyShieldService.".to_string()),
            };
        let wifi_store = WifiPolicyStore::default_user_store()?;
        let mut wifi_pol = wifi_store.load();
        wifi_pol.auto_connect_unknown = bundle.auto_connect_unknown_wifi;
        wifi_pol.auto_connect_unsecured = bundle.auto_connect_unsecured_wifi;
        let saved_wifi = wifi_store.save(&wifi_pol)?;
        Ok(SecurityProfileBundle {
            id: bundle.id,
            policy: applied_policy,
            auto_connect_unknown_wifi: saved_wifi.auto_connect_unknown,
            auto_connect_unsecured_wifi: saved_wifi.auto_connect_unsecured,
        })
    })
    .await
    .map_err(|e| format!("Security preset task failed: {e}"))?
}

#[tauri::command]
async fn emergency_restore() -> Result<EmergencyRestoreReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(IpcResponse::EmergencyRestore(rep)) =
            pipe_client::send_ipc_request(&IpcRequest::EmergencyRestore)
        {
            return Ok(rep);
        }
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

#[tauri::command]
async fn get_usage_stats() -> Result<UsageStatsSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| Ok(UsageStatsStore::default_user_store()?.load()))
        .await
        .map_err(|e| format!("Usage stats load failed: {e}"))?
}

#[tauri::command]
async fn clear_usage_stats() -> Result<UsageStatsSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| UsageStatsStore::default_user_store()?.clear())
        .await
        .map_err(|e| format!("Usage stats reset failed: {e}"))?
}

#[tauri::command]
fn export_usage_csv_file(session_rx: u64, session_tx: u64) -> Result<String, String> {
    let stats = UsageStatsStore::default_user_store()?.load();
    let csv = export_usage_csv(&stats, session_rx, session_tx);
    let Some(dest) =
        win_helpers::pick_save_file_path("honeyshield-statistics-redacted", "csv", "CSV Report")
    else {
        return Err("Export cancelled.".to_string());
    };
    std::fs::write(&dest, csv.as_bytes()).map_err(|e| format!("Failed writing CSV export: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
async fn get_wifi_status() -> Result<WifiNetworkSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let pol = WifiPolicyStore::default_user_store()
            .map(|s| s.load())
            .unwrap_or_default();
        Ok(probe_wifi_state(&pol))
    })
    .await
    .map_err(|e| format!("Wi-Fi probe task failed: {e}"))?
}

#[tauri::command]
async fn get_wifi_policy() -> Result<WifiPolicy, String> {
    tauri::async_runtime::spawn_blocking(|| Ok(WifiPolicyStore::default_user_store()?.load()))
        .await
        .map_err(|e| format!("Wi-Fi policy load failed: {e}"))?
}

#[tauri::command]
async fn set_wifi_policy(policy: WifiPolicy) -> Result<WifiPolicy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        WifiPolicyStore::default_user_store()?.save(&policy)
    })
    .await
    .map_err(|e| format!("Wi-Fi policy save failed: {e}"))?
}

#[tauri::command]
async fn trust_wifi_ssid(ssid: String) -> Result<WifiPolicy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        WifiPolicyStore::default_user_store()?.add_trusted_ssid(&ssid)
    })
    .await
    .map_err(|e| format!("Trust Wi-Fi failed: {e}"))?
}

#[tauri::command]
async fn remove_trusted_ssid(ssid: String) -> Result<WifiPolicy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        WifiPolicyStore::default_user_store()?.remove_trusted_ssid(&ssid)
    })
    .await
    .map_err(|e| format!("Remove Wi-Fi failed: {e}"))?
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GamePresetOutcome {
    policy: SplitTunnelPolicy,
    added_notes: Vec<String>,
}

fn push_dns_chunks_to_service(
    entries: &[DnsBlocklistChunkEntry],
) -> Result<DnsFilterSnapshot, String> {
    if entries.is_empty() {
        return match pipe_client::send_ipc_request(&IpcRequest::UploadDnsBlocklistChunk {
            reset: true,
            commit: true,
            entries: Vec::new(),
        })? {
            IpcResponse::DnsFilterState(s) => Ok(*s),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected DNS chunk response.".into()),
        };
    }

    let total_chunks = entries.chunks(300).count();
    let mut last_snap = None;
    for (idx, chunk) in entries.chunks(300).enumerate() {
        let reset = idx == 0;
        let commit = idx + 1 == total_chunks;
        match pipe_client::send_ipc_request(&IpcRequest::UploadDnsBlocklistChunk {
            reset,
            commit,
            entries: chunk.to_vec(),
        })? {
            IpcResponse::DnsFilterState(s) => last_snap = Some(*s),
            IpcResponse::Error { message, .. } => return Err(message),
            _ => return Err("Unexpected DNS chunk response.".into()),
        }
    }
    last_snap.ok_or_else(|| "Missing DNS snapshot after upload.".to_string())
}

#[tauri::command]
async fn get_split_tunnel_policy() -> Result<SplitTunnelPolicy, String> {
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(IpcResponse::SplitTunnelPolicy(p)) =
            pipe_client::send_ipc_request(&IpcRequest::GetSplitTunnelPolicy)
        {
            return Ok(p);
        }
        Ok(SplitTunnelStore::default_user_store()?.load())
    })
    .await
    .map_err(|e| format!("Split tunnel policy load failed: {e}"))?
}

#[tauri::command]
async fn set_split_tunnel_policy(policy: SplitTunnelPolicy) -> Result<SplitTunnelPolicy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = SplitTunnelStore::default_user_store()?;
        store.save(&policy)?;
        if let Ok(resp) = pipe_client::send_ipc_request(&IpcRequest::SetSplitTunnelPolicy {
            policy: policy.clone(),
        }) {
            match resp {
                IpcResponse::SplitTunnelPolicy(p) => return Ok(p),
                IpcResponse::Error { message, .. } => return Err(message),
                _ => {}
            }
        }
        Ok(policy)
    })
    .await
    .map_err(|e| format!("Split tunnel policy save failed: {e}"))?
}

#[tauri::command]
async fn apply_game_split_preset_cmd() -> Result<GamePresetOutcome, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let store = SplitTunnelStore::default_user_store()?;
        let mut pol = match pipe_client::send_ipc_request(&IpcRequest::GetSplitTunnelPolicy) {
            Ok(IpcResponse::SplitTunnelPolicy(p)) => p,
            _ => store.load(),
        };
        let installed = discover_installed_apps();
        let added_notes = apply_game_split_preset_with_apps(&mut pol, &installed);
        store.save(&pol)?;
        if let Ok(IpcResponse::SplitTunnelPolicy(saved)) =
            pipe_client::send_ipc_request(&IpcRequest::SetSplitTunnelPolicy {
                policy: pol.clone(),
            })
        {
            pol = saved;
        }
        Ok(GamePresetOutcome {
            policy: pol,
            added_notes,
        })
    })
    .await
    .map_err(|e| format!("Game preset failed: {e}"))?
}

#[tauri::command]
async fn list_installed_apps() -> Result<Vec<InstalledAppInfo>, String> {
    tauri::async_runtime::spawn_blocking(discover_installed_apps)
        .await
        .map_err(|e| format!("App discovery failed: {e}"))
}

#[tauri::command]
fn check_split_conflicts(
    split: SplitTunnelPolicy,
    protection: ProtectionPolicy,
) -> Vec<SplitConflictWarning> {
    detect_split_conflicts(&split, &protection)
}

#[tauri::command]
fn pick_split_exe_file() -> Option<String> {
    win_helpers::pick_open_file_path("*.exe", "Windows Application")
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn pick_blocklist_file() -> Option<String> {
    win_helpers::pick_open_file_path("*.txt;*.hosts;*.list", "DNS Blocklist")
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn get_builtin_dns_feeds() -> Vec<BuiltInBlocklistFeed> {
    BUILT_IN_FEEDS.to_vec()
}

#[tauri::command]
async fn get_dns_filter_state() -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(IpcResponse::DnsFilterState(s)) =
            pipe_client::send_ipc_request(&IpcRequest::GetDnsFilterState)
        {
            return Ok(*s);
        }
        let store = DnsFilterStore::default_user_store()?;
        let cached = store.load();
        let entries = DnsFilterStore::flatten_entries(&cached);
        let matcher = DnsFilterMatcher::build(&cached.policy, &entries);
        Ok(DnsFilterSnapshot {
            loaded_rule_count: matcher.total_rules_loaded(),
            policy: cached.policy,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| format!("DNS filter load failed: {e}"))?
}

#[tauri::command]
async fn set_dns_filter_policy(policy: DnsFilterPolicy) -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = DnsFilterStore::default_user_store()?;
        let mut cached = store.load();
        cached.policy = policy.clone();
        store.save(&cached)?;
        let entries = DnsFilterStore::flatten_entries(&cached);

        if let Ok(resp) = pipe_client::send_ipc_request(&IpcRequest::SetDnsFilterPolicy {
            policy: policy.clone(),
        }) {
            match resp {
                IpcResponse::DnsFilterState(s) => {
                    let _ = push_dns_chunks_to_service(&entries);
                    if let Ok(IpcResponse::DnsFilterState(latest)) =
                        pipe_client::send_ipc_request(&IpcRequest::GetDnsFilterState)
                    {
                        return Ok(*latest);
                    }
                    return Ok(*s);
                }
                IpcResponse::Error { message, .. } => return Err(message),
                _ => {}
            }
        }
        let matcher = DnsFilterMatcher::build(&policy, &entries);
        Ok(DnsFilterSnapshot {
            loaded_rule_count: matcher.total_rules_loaded(),
            policy,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| format!("DNS filter update failed: {e}"))?
}

#[tauri::command]
async fn refresh_builtin_dns_feeds() -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let store = DnsFilterStore::default_user_store()?;
        let mut cached = store.load();
        for feed in BUILT_IN_FEEDS {
            if let Ok(domains) = load_blocklist_source(feed.url) {
                if !domains.is_empty() {
                    cached.feed_domains.insert(feed.id.to_string(), domains);
                }
            }
        }
        store.save(&cached)?;
        let entries = DnsFilterStore::flatten_entries(&cached);
        if pipe_client::send_ipc_request(&IpcRequest::GetDnsFilterState).is_ok() {
            return push_dns_chunks_to_service(&entries);
        }
        let matcher = DnsFilterMatcher::build(&cached.policy, &entries);
        Ok(DnsFilterSnapshot {
            loaded_rule_count: matcher.total_rules_loaded(),
            policy: cached.policy,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| format!("Open blocklist update failed: {e}"))?
}

#[tauri::command]
async fn import_custom_blocklist_source(
    name: String,
    source: String,
    category: DnsFilterCategory,
) -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let domains = load_blocklist_source(&source)?;
        if domains.is_empty() {
            return Err("No valid domain entries were found in the supplied blocklist.".into());
        }
        let store = DnsFilterStore::default_user_store()?;
        let mut cached = store.load();
        let src_id = format!("custom-{}", now_unix());
        cached.feed_domains.insert(src_id.clone(), domains.clone());
        cached.policy.custom_sources.push(CustomBlocklistSource {
            id: src_id,
            name: if name.trim().is_empty() {
                source.trim().to_string()
            } else {
                name.trim().to_string()
            },
            source: source.trim().to_string(),
            category,
            enabled: true,
            domain_count: domains.len() as u32,
            last_updated_unix: Some(now_unix()),
            last_error: None,
        });
        store.save(&cached)?;
        let entries = DnsFilterStore::flatten_entries(&cached);
        if let Ok(IpcResponse::DnsFilterState(_)) =
            pipe_client::send_ipc_request(&IpcRequest::SetDnsFilterPolicy {
                policy: cached.policy.clone(),
            })
        {
            return push_dns_chunks_to_service(&entries);
        }
        let matcher = DnsFilterMatcher::build(&cached.policy, &entries);
        Ok(DnsFilterSnapshot {
            loaded_rule_count: matcher.total_rules_loaded(),
            policy: cached.policy,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| format!("Custom blocklist import failed: {e}"))?
}

#[tauri::command]
async fn clear_dns_filter_log() -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match pipe_client::send_ipc_request(&IpcRequest::ClearDnsFilterLog)? {
            IpcResponse::DnsFilterState(s) => Ok(*s),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected DNS log clear response.".into()),
        }
    })
    .await
    .map_err(|e| format!("DNS log clear failed: {e}"))?
}

#[tauri::command]
async fn reset_dns_filter_stats() -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match pipe_client::send_ipc_request(&IpcRequest::ResetDnsFilterStats)? {
            IpcResponse::DnsFilterState(s) => Ok(*s),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected DNS stats reset response.".into()),
        }
    })
    .await
    .map_err(|e| format!("DNS stats reset failed: {e}"))?
}

#[tauri::command]
async fn reset_dns_fail_open() -> Result<DnsFilterSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match pipe_client::send_ipc_request(&IpcRequest::ResetDnsFailOpen)? {
            IpcResponse::DnsFilterState(s) => Ok(*s),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Err("Unexpected fail-open reset response.".into()),
        }
    })
    .await
    .map_err(|e| format!("DNS fail-open reset failed: {e}"))?
}

#[tauri::command]
async fn test_dns_filter(domain: String) -> Result<DnsFilterTestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if let Ok(IpcResponse::DnsFilterTest(r)) =
            pipe_client::send_ipc_request(&IpcRequest::TestDnsFilter {
                domain: domain.clone(),
            })
        {
            return Ok(r);
        }
        let store = DnsFilterStore::default_user_store()?;
        let cached = store.load();
        let entries = DnsFilterStore::flatten_entries(&cached);
        let matcher = DnsFilterMatcher::build(&cached.policy, &entries);
        Ok(match matcher.evaluate(&domain) {
            DnsFilterDecision::AllowedByAllowlist { matched_rule } => DnsFilterTestResult {
                domain,
                decision: "allowed_allowlist".into(),
                category: None,
                matched_rule: Some(matched_rule.clone()),
                detail: format!("Allowed by allowlist rule '{matched_rule}'."),
            },
            DnsFilterDecision::Blocked {
                category,
                matched_rule,
            } => DnsFilterTestResult {
                domain,
                decision: "blocked".into(),
                category: Some(category),
                matched_rule: Some(matched_rule.clone()),
                detail: format!("Blocked ({category:?}) by '{matched_rule}'."),
            },
            DnsFilterDecision::PausedPassThrough => DnsFilterTestResult {
                domain,
                decision: "paused".into(),
                category: None,
                matched_rule: None,
                detail: "Filtering paused.".into(),
            },
            DnsFilterDecision::DisabledPassThrough => DnsFilterTestResult {
                domain,
                decision: "disabled".into(),
                category: None,
                matched_rule: None,
                detail: "DNS filtering is off.".into(),
            },
            DnsFilterDecision::PassThrough => DnsFilterTestResult {
                domain,
                decision: "allowed".into(),
                category: None,
                matched_rule: None,
                detail: "No blocklist match.".into(),
            },
        })
    })
    .await
    .map_err(|e| format!("DNS filter test failed: {e}"))?
}

#[tauri::command]
fn get_startup_enabled() -> bool {
    win_helpers::get_launch_at_login()
}

#[tauri::command]
fn set_startup_enabled(enabled: bool) -> Result<bool, String> {
    win_helpers::set_launch_at_login(enabled)
}

#[tauri::command]
fn set_minimize_to_tray(enabled: bool, state: State<'_, AppRuntimeState>) {
    if let Ok(mut g) = state.tray.lock() {
        g.minimize_to_tray = enabled;
    }
}

#[tauri::command]
fn set_selected_profile_for_tray(id: String, state: State<'_, AppRuntimeState>) {
    if let Ok(mut g) = state.tray.lock() {
        g.last_profile_id = if id.trim().is_empty() { None } else { Some(id) };
    }
}

#[tauri::command]
fn mark_ui_ready() -> u64 {
    *STARTUP_READY_MS.get_or_init(|| {
        APP_START
            .get()
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0)
    })
}

#[tauri::command]
async fn get_runtime_metrics(
    service_pid: Option<u32>,
) -> Result<RuntimePerformanceMetrics, String> {
    tauri::async_runtime::spawn_blocking(move || RuntimePerformanceMetrics {
        startup_ms: STARTUP_READY_MS.get().copied(),
        ui_working_set_kb: read_process_working_set_kb(None),
        service_working_set_kb: service_pid.and_then(|p| read_process_working_set_kb(Some(p))),
        launch_at_login: win_helpers::get_launch_at_login(),
        tray_ready: true,
    })
    .await
    .map_err(|e| format!("Runtime metrics task failed: {e}"))
}

fn main() {
    let _ = APP_START.set(Instant::now());
    let start_minimized = std::env::args().any(|a| a == "--minimized");

    let seeded_profile_id = ProfileStore::default_user_store()
        .ok()
        .and_then(|store| store.list().ok())
        .and_then(|mut list| {
            list.sort_by_key(|p| std::cmp::Reverse(p.last_connected_unix.unwrap_or(0)));
            list.into_iter().next().map(|p| p.id)
        });

    let shared_tray = Arc::new(Mutex::new(TraySharedState {
        last_profile_id: seeded_profile_id,
        last_state: None,
        minimize_to_tray: true,
    }));

    tauri::Builder::default()
        .manage(AppRuntimeState {
            tray: Arc::clone(&shared_tray),
            stability_tracker: Mutex::new(StabilityTracker::default()),
        })
        .setup(move |app| {
            let handle = app.handle();
            if win_helpers::get_launch_at_login() {
                let _ = win_helpers::set_launch_at_login(true);
            }
            init_system_tray(handle, Arc::clone(&shared_tray))?;
            let app_c = handle.clone();
            let shared_c = Arc::clone(&shared_tray);
            std::thread::spawn(move || {
                if let Ok(IpcResponse::Status(st)) =
                    pipe_client::send_ipc_request(&IpcRequest::GetStatus)
                {
                    refresh_tray_visuals(&app_c, Some(&st), &shared_c);
                }
            });
            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.app_handle().state::<AppRuntimeState>();
                let min_to_tray = state
                    .tray
                    .lock()
                    .map(|g| g.minimize_to_tray)
                    .unwrap_or(false);
                if min_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            probe_service,
            ensure_service_running,
            validate_config_preview,
            generate_wireguard_keypair,
            list_profiles,
            import_profile,
            import_manual_profile,
            rename_profile,
            update_profile_metadata,
            set_profile_favorite,
            delete_profile,
            verify_all_profiles_integrity,
            delete_all_profiles,
            clear_service_logs,
            export_profile_confirmed,
            probe_profile,
            auto_probe_mtu,
            connect_profile,
            disconnect_tunnel,
            smart_connect,
            check_public_ip,
            get_protection_policy,
            set_protection_policy,
            apply_security_preset,
            emergency_restore,
            run_leak_diagnostics,
            export_redacted_diagnostics,
            get_usage_stats,
            clear_usage_stats,
            export_usage_csv_file,
            get_wifi_status,
            get_wifi_policy,
            set_wifi_policy,
            trust_wifi_ssid,
            remove_trusted_ssid,
            get_split_tunnel_policy,
            set_split_tunnel_policy,
            apply_game_split_preset_cmd,
            list_installed_apps,
            check_split_conflicts,
            pick_split_exe_file,
            pick_blocklist_file,
            get_builtin_dns_feeds,
            get_dns_filter_state,
            set_dns_filter_policy,
            refresh_builtin_dns_feeds,
            import_custom_blocklist_source,
            clear_dns_filter_log,
            reset_dns_filter_stats,
            reset_dns_fail_open,
            test_dns_filter,
            get_startup_enabled,
            set_startup_enabled,
            set_minimize_to_tray,
            set_selected_profile_for_tray,
            mark_ui_ready,
            get_runtime_metrics
        ])
        .run(tauri::generate_context!())
        .expect("error while running HoneyShield VPN application");
}

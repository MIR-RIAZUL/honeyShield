#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod pipe_client;

use honeyshield_core::{parse_config_summary, ConfigSummary};
use honeyshield_shared::{DiagnosticsSnapshot, IpcRequest, IpcResponse, ServiceStatusSnapshot};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiServiceProbe {
    service_reachable: bool,
    status: Option<ServiceStatusSnapshot>,
    diagnostics: Option<DiagnosticsSnapshot>,
    error: Option<String>,
    os: String,
    arch: String,
    app_version: String,
}

#[tauri::command]
fn probe_service() -> UiServiceProbe {
    let status = match pipe_client::send_ipc_request(&IpcRequest::GetStatus) {
        Ok(IpcResponse::Status(s)) => Some(s),
        Ok(_) => None,
        Err(err) => {
            return UiServiceProbe {
                service_reachable: false,
                status: None,
                diagnostics: None,
                error: Some(err),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                app_version: env!("CARGO_PKG_VERSION").to_string(),
            };
        }
    };

    let diagnostics = match pipe_client::send_ipc_request(&IpcRequest::Diagnostics) {
        Ok(IpcResponse::Diagnostics(d)) => Some(d),
        _ => None,
    };

    UiServiceProbe {
        service_reachable: true,
        status,
        diagnostics,
        error: None,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[tauri::command]
fn validate_config_preview(raw_config: String) -> Result<ConfigSummary, String> {
    parse_config_summary(&raw_config).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            probe_service,
            validate_config_preview
        ])
        .run(tauri::generate_context!())
        .expect("error while running HoneyShield VPN application");
}

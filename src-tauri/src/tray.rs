use std::sync::{Arc, Mutex};

use honeyshield_core::{preset_bundle, SecurityPresetId, WifiPolicyStore};
use honeyshield_shared::{ConnectionState, IpcRequest, IpcResponse, ServiceStatusSnapshot};
use tauri::image::Image;
use tauri::menu::{Menu, MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use crate::{connect_profile_blocking, pipe_client, smart_connect_blocking, win_helpers};

pub const TRAY_ID: &str = "honeyshield-tray";

#[derive(Debug, Default, Clone)]
pub struct TraySharedState {
    pub last_profile_id: Option<String>,
    pub last_state: Option<ConnectionState>,
    pub minimize_to_tray: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IconTone {
    Idle,
    Protected,
    Busy,
    Connected,
    Error,
}

fn tone_for_status(st: Option<&ServiceStatusSnapshot>) -> IconTone {
    let Some(s) = st else {
        return IconTone::Idle;
    };
    match s.state {
        ConnectionState::Connected => IconTone::Connected,
        ConnectionState::Connecting | ConnectionState::Reconnecting => IconTone::Busy,
        ConnectionState::Error => IconTone::Error,
        ConnectionState::Disconnected => {
            if s.firewall_armed {
                IconTone::Protected
            } else {
                IconTone::Idle
            }
        }
    }
}

/// Renders a crisp 32x32 RGBA status shield icon in RAM so tray colors always match tunnel state.
fn build_status_icon(tone: IconTone) -> Image<'static> {
    let (r, g, b) = match tone {
        IconTone::Connected => (22u8, 163u8, 74u8), // Emerald green
        IconTone::Busy => (217u8, 119u8, 6u8),      // Warm amber
        IconTone::Protected => (180u8, 83u8, 9u8),  // Shield amber/ochre
        IconTone::Error => (220u8, 38u8, 38u8),     // Alert red
        IconTone::Idle => (71u8, 85u8, 105u8),      // Neutral ink slate
    };
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let nx = (x as f32 + 0.5) / size as f32 * 2.0 - 1.0;
            let ny = (y as f32 + 0.5) / size as f32 * 2.0 - 1.0;

            // Clean hexagonal/shield badge silhouette with white inner checkmark/dot
            let inside_shield = if ny < -0.75 || ny > 0.85 {
                false
            } else if ny <= 0.15 {
                nx.abs() <= 0.78
            } else {
                let t = (ny - 0.15) / 0.70;
                nx.abs() <= 0.78 * (1.0 - t * 0.82)
            };

            if inside_shield {
                let border = (ny <= 0.15 && nx.abs() > 0.64)
                    || ny < -0.62
                    || (ny > 0.15 && {
                        let t = (ny - 0.15) / 0.70;
                        nx.abs() > 0.78 * (1.0 - t * 0.82) - 0.13
                    });
                if border {
                    rgba[idx] = r.saturating_sub(24);
                    rgba[idx + 1] = g.saturating_sub(24);
                    rgba[idx + 2] = b.saturating_sub(24);
                    rgba[idx + 3] = 255;
                } else {
                    let center_dist = (nx * nx + ny * ny).sqrt();
                    if center_dist < 0.24 {
                        rgba[idx] = 250;
                        rgba[idx + 1] = 247;
                        rgba[idx + 2] = 240;
                        rgba[idx + 3] = 255;
                    } else {
                        rgba[idx] = r;
                        rgba[idx + 1] = g;
                        rgba[idx + 2] = b;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
    }
    Image::new_owned(rgba, size as u32, size as u32)
}

fn format_bps(bps: u64) -> String {
    let mbps = (bps as f64 * 8.0) / 1_000_000.0;
    if mbps >= 0.1 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{:.0} Kbps", (bps as f64 * 8.0) / 1_000.0)
    }
}

pub fn format_tray_tooltip(st: Option<&ServiceStatusSnapshot>) -> String {
    let Some(s) = st else {
        return "HoneyShield VPN — Service Offline".to_string();
    };
    match s.state {
        ConnectionState::Connected => {
            let name = s.active_profile_name.as_deref().unwrap_or("Active Tunnel");
            format!(
                "HoneyShield VPN — Connected: {name}\n↓ {}  ↑ {} · Kill Switch: {:?}",
                format_bps(s.rx_bps),
                format_bps(s.tx_bps),
                s.kill_switch
            )
        }
        ConnectionState::Connecting => "HoneyShield VPN — Connecting…".to_string(),
        ConnectionState::Reconnecting => "HoneyShield VPN — Reconnecting…".to_string(),
        ConnectionState::Error => {
            format!("HoneyShield VPN — Error ({:?})", s.error_code)
        }
        ConnectionState::Disconnected => {
            if s.firewall_armed {
                format!(
                    "HoneyShield VPN — Disconnected (Kill Switch Armed: {:?})",
                    s.kill_switch
                )
            } else {
                "HoneyShield VPN — Disconnected".to_string()
            }
        }
    }
}

fn build_tray_menu(
    app: &AppHandle,
    st: Option<&ServiceStatusSnapshot>,
    has_selected: bool,
) -> tauri::Result<Menu<tauri::Wry>> {
    let (status_line, speed_line, can_connect, can_disconnect) = match st {
        Some(s) if s.state == ConnectionState::Connected => {
            let name = s.active_profile_name.as_deref().unwrap_or("Tunnel");
            (
                format!("Connected · {name}"),
                format!("↓ {}   ↑ {}", format_bps(s.rx_bps), format_bps(s.tx_bps)),
                false,
                true,
            )
        }
        Some(s)
            if matches!(
                s.state,
                ConnectionState::Connecting | ConnectionState::Reconnecting
            ) =>
        {
            (
                format!("{:?}…", s.state),
                format!("Kill Switch: {:?}", s.kill_switch),
                false,
                true,
            )
        }
        Some(s) => (
            if s.firewall_armed {
                format!("Disconnected · WFP Armed ({:?})", s.kill_switch)
            } else {
                "Disconnected".to_string()
            },
            "Traffic direct (tunnel idle)".to_string(),
            true,
            false,
        ),
        None => (
            "Service Offline".to_string(),
            "Click Open HoneyShield to start service".to_string(),
            false,
            false,
        ),
    };

    let item_status = MenuItemBuilder::with_id("tray_status", status_line)
        .enabled(false)
        .build(app)?;
    let item_speed = MenuItemBuilder::with_id("tray_speed", speed_line)
        .enabled(false)
        .build(app)?;
    let item_quick =
        MenuItemBuilder::with_id("tray_quick_connect", "Quick Connect (Smart Connect)")
            .enabled(can_connect && st.is_some())
            .build(app)?;
    let item_conn = MenuItemBuilder::with_id("tray_connect_sel", "Connect Last Selected")
        .enabled(can_connect && has_selected && st.is_some())
        .build(app)?;
    let item_disc = MenuItemBuilder::with_id("tray_disconnect", "Disconnect")
        .enabled(can_disconnect)
        .build(app)?;
    let item_everyday = MenuItemBuilder::with_id("tray_preset_everyday", "Profile: Everyday")
        .enabled(st.is_some())
        .build(app)?;
    let item_travel =
        MenuItemBuilder::with_id("tray_preset_travel", "Profile: Travel / Public Wi-Fi")
            .enabled(st.is_some())
            .build(app)?;
    let item_lockdown =
        MenuItemBuilder::with_id("tray_preset_lockdown", "Profile: Emergency Lockdown")
            .enabled(st.is_some())
            .build(app)?;
    let item_restore =
        MenuItemBuilder::with_id("tray_emergency_restore", "Emergency Restore Internet")
            .build(app)?;
    let item_start_svc =
        MenuItemBuilder::with_id("tray_start_service", "Start Service (UAC Elevation)")
            .build(app)?;
    let item_show = MenuItemBuilder::with_id("tray_show", "Open HoneyShield").build(app)?;
    let item_quit = MenuItemBuilder::with_id("tray_quit", "Quit HoneyShield UI").build(app)?;

    let mut builder = MenuBuilder::new(app)
        .item(&item_status)
        .item(&item_speed)
        .separator();
    if st.is_none() {
        builder = builder.item(&item_start_svc).separator();
    }
    builder
        .item(&item_quick)
        .item(&item_conn)
        .item(&item_disc)
        .separator()
        .item(&item_everyday)
        .item(&item_travel)
        .item(&item_lockdown)
        .separator()
        .item(&item_restore)
        .item(&item_show)
        .item(&item_quit)
        .build()
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

pub fn refresh_tray_visuals(
    app: &AppHandle,
    st: Option<&ServiceStatusSnapshot>,
    shared: &Arc<Mutex<TraySharedState>>,
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let has_selected = shared
        .lock()
        .ok()
        .and_then(|g| g.last_profile_id.clone())
        .is_some();

    let tone = tone_for_status(st);
    let _ = tray.set_icon(Some(build_status_icon(tone)));
    let _ = tray.set_tooltip(Some(format_tray_tooltip(st)));

    let is_busy_or_state_changed = {
        let next_state = st.map(|s| s.state);
        if let Ok(mut g) = shared.lock() {
            let changed = g.last_state != next_state;
            g.last_state = next_state;
            changed || matches!(next_state, Some(ConnectionState::Connected))
        } else {
            true
        }
    };
    if is_busy_or_state_changed {
        if let Ok(menu) = build_tray_menu(app, st, has_selected) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

fn apply_preset_from_tray(preset: SecurityPresetId) {
    let bundle = preset_bundle(preset);
    let _ = pipe_client::send_ipc_request(&IpcRequest::SetProtectionPolicy {
        policy: bundle.policy,
    });
    if let Ok(store) = WifiPolicyStore::default_user_store() {
        let mut pol = store.load();
        pol.auto_connect_unknown = bundle.auto_connect_unknown_wifi;
        pol.auto_connect_unsecured = bundle.auto_connect_unsecured_wifi;
        let _ = store.save(&pol);
    }
}

pub fn init_system_tray(app: &AppHandle, shared: Arc<Mutex<TraySharedState>>) -> tauri::Result<()> {
    let initial_menu = build_tray_menu(app, None, false)?;
    let shared_menu = Arc::clone(&shared);

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(build_status_icon(IconTone::Idle))
        .tooltip("HoneyShield VPN — Initializing…")
        .menu(&initial_menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(move |app, event| {
            let id = event.id().as_ref().to_string();
            let app_c = app.clone();
            let shared_c = Arc::clone(&shared_menu);
            match id.as_str() {
                "tray_show" => show_main_window(app),
                "tray_quit" => app.exit(0),
                "tray_start_service" => {
                    std::thread::spawn(move || {
                        let _ = win_helpers::elevate_ensure_service_running();
                        let _ = app_c.emit("tray-refresh-needed", ());
                        if let Ok(IpcResponse::Status(st)) =
                            pipe_client::send_ipc_request(&IpcRequest::GetStatus)
                        {
                            refresh_tray_visuals(&app_c, Some(&st), &shared_c);
                        }
                    });
                }
                "tray_quick_connect" => {
                    std::thread::spawn(move || {
                        let _ = smart_connect_blocking();
                        let _ = app_c.emit("tray-refresh-needed", ());
                        if let Ok(IpcResponse::Status(st)) =
                            pipe_client::send_ipc_request(&IpcRequest::GetStatus)
                        {
                            refresh_tray_visuals(&app_c, Some(&st), &shared_c);
                        }
                    });
                }
                "tray_connect_sel" => {
                    let target = shared_menu
                        .lock()
                        .ok()
                        .and_then(|g| g.last_profile_id.clone());
                    if let Some(pid) = target {
                        std::thread::spawn(move || {
                            let _ = connect_profile_blocking(pid);
                            let _ = app_c.emit("tray-refresh-needed", ());
                        });
                    }
                }
                "tray_disconnect" => {
                    std::thread::spawn(move || {
                        let _ = pipe_client::send_ipc_request(&IpcRequest::Disconnect);
                        let _ = app_c.emit("tray-refresh-needed", ());
                        if let Ok(IpcResponse::Status(st)) =
                            pipe_client::send_ipc_request(&IpcRequest::GetStatus)
                        {
                            refresh_tray_visuals(&app_c, Some(&st), &shared_c);
                        }
                    });
                }
                "tray_preset_everyday" => {
                    std::thread::spawn(move || {
                        apply_preset_from_tray(SecurityPresetId::Everyday);
                        let _ = app_c.emit("tray-refresh-needed", ());
                    });
                }
                "tray_preset_travel" => {
                    std::thread::spawn(move || {
                        apply_preset_from_tray(SecurityPresetId::Travel);
                        let _ = app_c.emit("tray-refresh-needed", ());
                    });
                }
                "tray_preset_lockdown" => {
                    std::thread::spawn(move || {
                        apply_preset_from_tray(SecurityPresetId::Lockdown);
                        let _ = app_c.emit("tray-refresh-needed", ());
                    });
                }
                "tray_emergency_restore" => {
                    std::thread::spawn(move || {
                        if pipe_client::send_ipc_request(&IpcRequest::EmergencyRestore).is_err() {
                            let _ = win_helpers::elevate_service_command("emergency-restore");
                        }
                        let _ = app_c.emit("tray-refresh-needed", ());
                    });
                }
                _ => {}
            }
        })
        .build(app)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use honeyshield_shared::KillSwitchMode;

    #[test]
    fn tray_tooltip_reflects_speed_and_kill_switch_without_secrets() {
        assert_eq!(
            format_tray_tooltip(None),
            "HoneyShield VPN — Service Offline"
        );
        let mut st = ServiceStatusSnapshot {
            state: ConnectionState::Connected,
            active_profile_name: Some("US Free".into()),
            rx_bps: 2_500_000,
            tx_bps: 500_000,
            kill_switch: KillSwitchMode::Dynamic,
            ..Default::default()
        };
        let tip = format_tray_tooltip(Some(&st));
        assert!(tip.contains("US Free"));
        assert!(tip.contains("20.0 Mbps"));
        assert!(tip.contains("Dynamic"));

        st.state = ConnectionState::Disconnected;
        st.firewall_armed = true;
        let locked_tip = format_tray_tooltip(Some(&st));
        assert!(locked_tip.contains("Kill Switch Armed"));
    }
}

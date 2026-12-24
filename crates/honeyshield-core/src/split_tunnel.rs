use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use honeyshield_shared::{
    AppSplitRule, KillSwitchMode, ProtectionPolicy, RouteSplitRule, SplitAppMode, SplitRouteAction,
    SplitTunnelPolicy,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppInfo {
    pub display_name: String,
    pub exe_path: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitConflictWarning {
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTargetKind {
    Ipv4Host,
    Ipv6Host,
    Ipv4Cidr,
    Ipv6Cidr,
    Domain,
}

/// Validates and classifies a custom routing rule target (`IP`, `CIDR`, or `Domain`).
pub fn classify_route_target(raw: &str) -> Result<RouteTargetKind, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Target must not be empty or exceed 253 characters.".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IP address in CIDR '{trimmed}'."))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("Invalid prefix length in CIDR '{trimmed}'."))?;
        match ip {
            IpAddr::V4(_) if prefix <= 32 => Ok(RouteTargetKind::Ipv4Cidr),
            IpAddr::V6(_) if prefix <= 128 => Ok(RouteTargetKind::Ipv6Cidr),
            _ => Err(format!("Prefix length out of bounds in '{trimmed}'.")),
        }
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(_) => Ok(RouteTargetKind::Ipv4Host),
            IpAddr::V6(_) => Ok(RouteTargetKind::Ipv6Host),
        }
    } else {
        let dom = crate::dns_filter::normalize_domain(trimmed)
            .ok_or_else(|| format!("Invalid domain, IP, or CIDR target '{trimmed}'."))?;
        let _ = dom;
        Ok(RouteTargetKind::Domain)
    }
}

/// Inspects active Split Tunnel & Protection policies for conflicts or edge-case warnings.
pub fn detect_split_conflicts(
    split: &SplitTunnelPolicy,
    protection: &ProtectionPolicy,
) -> Vec<SplitConflictWarning> {
    let mut warnings = Vec::new();
    if !split.enabled {
        return warnings;
    }

    let has_direct_routes = split
        .route_rules
        .iter()
        .any(|r| r.enabled && r.action == SplitRouteAction::Direct);
    let has_bypass_apps =
        split.app_mode == SplitAppMode::ExcludeApps && split.app_rules.iter().any(|a| a.enabled);

    if protection.kill_switch == KillSwitchMode::StrictBoot
        && (has_direct_routes || has_bypass_apps || split.proxy_enabled)
    {
        warnings.push(SplitConflictWarning {
            severity: "warn".into(),
            message: "Strict Boot Kill Switch overrides Direct bypass rules and keeps non-tunnel traffic fail-closed.".into(),
        });
    } else if protection.kill_switch == KillSwitchMode::Dynamic
        && (has_direct_routes || has_bypass_apps)
        && !split.allow_bypass_under_kill_switch
    {
        warnings.push(SplitConflictWarning {
            severity: "warn".into(),
            message: "Dynamic Kill Switch blocks Direct bypass routes unless 'Allow split bypass under Dynamic Kill Switch' is enabled.".into(),
        });
    } else if protection.kill_switch == KillSwitchMode::Dynamic
        && split.allow_bypass_under_kill_switch
    {
        warnings.push(SplitConflictWarning {
            severity: "info".into(),
            message: "Split bypass permissions carve explicit direct exceptions out of Dynamic Kill Switch while tunnel is connected.".into(),
        });
    }

    if (split.app_mode != SplitAppMode::Disabled)
        && !split.proxy_enabled
        && split.app_mode == SplitAppMode::ExcludeApps
    {
        warnings.push(SplitConflictWarning {
            severity: "warn".into(),
            message: "Exclude-Apps mode requires the local SOCKS5/HTTP Split Proxy listener or explicit Direct Domain/IP rules on Windows (no WDK kernel callout driver in v1).".into(),
        });
    }

    let mut seen_targets: HashMapEntryList = Vec::new();
    for rule in split.route_rules.iter().filter(|r| r.enabled) {
        let norm = rule.target.trim().to_ascii_lowercase();
        if let Err(e) = classify_route_target(&norm) {
            warnings.push(SplitConflictWarning {
                severity: "warn".into(),
                message: e,
            });
            continue;
        }
        if let Ok(kind) = classify_route_target(&norm) {
            if matches!(kind, RouteTargetKind::Ipv6Host | RouteTargetKind::Ipv6Cidr)
                && rule.action == SplitRouteAction::Direct
                && protection.ipv6_mode == honeyshield_shared::Ipv6Mode::BlockAll
            {
                warnings.push(SplitConflictWarning {
                    severity: "warn".into(),
                    message: format!(
                        "Direct IPv6 rule '{}' is blocked while IPv6 Protection is set to BlockAll.",
                        rule.target
                    ),
                });
            }
        }
        for (prev_target, prev_action) in &seen_targets {
            if prev_target == &norm && *prev_action != rule.action {
                warnings.push(SplitConflictWarning {
                    severity: "warn".into(),
                    message: format!(
                        "Conflicting Tunnel and Direct rules target '{}'.",
                        rule.target
                    ),
                });
            } else if prev_target == &norm {
                warnings.push(SplitConflictWarning {
                    severity: "info".into(),
                    message: format!("Duplicate routing rule for '{}'.", rule.target),
                });
            }
        }
        seen_targets.push((norm, rule.action));
    }

    for app in split.app_rules.iter().filter(|a| a.enabled) {
        if !Path::new(app.exe_path.trim()).exists() {
            warnings.push(SplitConflictWarning {
                severity: "info".into(),
                message: format!("Executable not found on disk: {}", app.exe_path),
            });
        }
    }

    warnings
}

type HashMapEntryList = Vec<(String, SplitRouteAction)>;

/// Applies HoneyShield's Game Latency Split Preset using a caller-supplied list of
/// installed applications (passing `discover_installed_apps()` in production or a mock
/// list in unit tests). Configures ExcludeApps + Split Proxy + sample community route.
pub fn apply_game_split_preset_with_apps(
    current: &mut SplitTunnelPolicy,
    installed: &[InstalledAppInfo],
) -> Vec<String> {
    current.enabled = true;
    current.app_mode = SplitAppMode::ExcludeApps;
    current.proxy_enabled = true;
    let mut added_notes = Vec::new();

    let game_keywords = [
        "steam",
        "epicgames",
        "riot",
        "valorant",
        "battle.net",
        "cs2",
        "dota2",
        "league of legends",
        "roblox",
        "ea desktop",
        "ubisoft",
    ];
    let mut existing: HashSet<String> = current
        .app_rules
        .iter()
        .map(|a| a.exe_path.to_ascii_lowercase())
        .collect();

    for app in installed {
        let lower_name = app.display_name.to_ascii_lowercase();
        let lower_exe = app.exe_path.to_ascii_lowercase();
        if game_keywords
            .iter()
            .any(|k| lower_name.contains(k) || lower_exe.contains(k))
            && existing.insert(lower_exe)
        {
            added_notes.push(app.display_name.clone());
            current.app_rules.push(AppSplitRule {
                exe_path: app.exe_path.clone(),
                display_name: app.display_name.clone(),
                enabled: true,
            });
        }
    }

    if added_notes.is_empty() {
        if let Some(curl_app) = installed
            .iter()
            .find(|a| a.exe_path.to_ascii_lowercase().ends_with("curl.exe"))
        {
            if existing.insert(curl_app.exe_path.to_ascii_lowercase()) {
                current.app_rules.push(AppSplitRule {
                    exe_path: curl_app.exe_path.clone(),
                    display_name: "curl (Diagnostic HTTP Tool)".into(),
                    enabled: true,
                });
                added_notes.push(
                    "No game launcher found; enabled Direct Proxy on curl/HTTP diagnostic tool"
                        .into(),
                );
            }
        }
    }

    let existing_routes: HashSet<String> = current
        .route_rules
        .iter()
        .map(|r| r.target.to_ascii_lowercase())
        .collect();
    if !existing_routes.contains("steamcommunity.com") {
        current.route_rules.push(RouteSplitRule {
            id: "preset-game-steam".into(),
            target: "steamcommunity.com".into(),
            action: SplitRouteAction::Direct,
            enabled: true,
            note: Some("Game preset (optional direct storefront/community route)".into()),
        });
    }

    added_notes
}

/// Applies HoneyShield's Game Latency Split Preset using live discovered Windows apps.
pub fn apply_game_split_preset(current: &mut SplitTunnelPolicy) -> Vec<String> {
    let installed = discover_installed_apps();
    apply_game_split_preset_with_apps(current, &installed)
}

#[cfg(windows)]
pub fn discover_installed_apps() -> Vec<InstalledAppInfo> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    fn to_w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn enum_app_paths(root: HKEY, source_label: &str, out: &mut Vec<InstalledAppInfo>) {
        let subkey = to_w(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return;
        }
        let mut idx: u32 = 0;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            idx += 1;
            if rc != ERROR_SUCCESS {
                break;
            }
            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if !child_name.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            let mut child_key: HKEY = std::ptr::null_mut();
            let cw = to_w(&child_name);
            if RegOpenKeyExW(hkey, cw.as_ptr(), 0, KEY_READ, &mut child_key) == ERROR_SUCCESS {
                let mut val_buf = [0u16; 520];
                let mut bytes_len = (val_buf.len() * 2) as u32;
                let mut ty: u32 = 0;
                if RegQueryValueExW(
                    child_key,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &mut ty,
                    val_buf.as_mut_ptr() as *mut u8,
                    &mut bytes_len,
                ) == ERROR_SUCCESS
                    && (ty == REG_SZ || ty == REG_EXPAND_SZ)
                {
                    let len_u16 = (bytes_len as usize / 2).min(val_buf.len());
                    let raw = String::from_utf16_lossy(&val_buf[..len_u16])
                        .trim_matches(|c| c == '\0' || c == '"' || c == ' ')
                        .to_string();
                    if raw.to_ascii_lowercase().ends_with(".exe") && Path::new(&raw).is_file() {
                        let label = child_name
                            .strip_suffix(".exe")
                            .or_else(|| child_name.strip_suffix(".EXE"))
                            .unwrap_or(&child_name)
                            .to_string();
                        out.push(InstalledAppInfo {
                            display_name: label,
                            exe_path: raw,
                            source: source_label.to_string(),
                        });
                    }
                }
                RegCloseKey(child_key);
            }
        }
        RegCloseKey(hkey);
    }

    let mut list = Vec::new();
    unsafe {
        enum_app_paths(HKEY_LOCAL_MACHINE, "Windows App Paths", &mut list);
        enum_app_paths(HKEY_CURRENT_USER, "User App Paths", &mut list);
    }

    let common_candidates = [
        (
            "Microsoft Edge",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ),
        (
            "Google Chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
        (
            "Mozilla Firefox",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
        ),
        (
            "Brave Browser",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        ),
        ("Steam", r"C:\Program Files (x86)\Steam\steam.exe"),
        (
            "Epic Games Launcher",
            r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win32\EpicGamesLauncher.exe",
        ),
        (
            "Battle.net",
            r"C:\Program Files (x86)\Battle.net\Battle.net Launcher.exe",
        ),
        (
            "Riot Client",
            r"C:\Riot Games\Riot Client\RiotClientServices.exe",
        ),
        ("curl CLI", r"C:\Windows\System32\curl.exe"),
    ];
    for (name, path) in common_candidates {
        if Path::new(path).is_file() {
            list.push(InstalledAppInfo {
                display_name: name.to_string(),
                exe_path: path.to_string(),
                source: "Standard Install Path".to_string(),
            });
        }
    }

    let mut seen = HashSet::new();
    list.retain(|item| seen.insert(item.exe_path.to_ascii_lowercase()));
    list.sort_by_key(|a| a.display_name.to_ascii_lowercase());
    list
}

#[cfg(not(windows))]
pub fn discover_installed_apps() -> Vec<InstalledAppInfo> {
    Vec::new()
}

pub struct SplitTunnelStore {
    path: PathBuf,
}

impl SplitTunnelStore {
    pub fn default_user_store() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA is unavailable".to_string())?;
        let dir = base.join("HoneyShield");
        fs::create_dir_all(&dir).map_err(|e| format!("Failed creating app dir: {e}"))?;
        Ok(Self {
            path: dir.join("split_tunnel.json"),
        })
    }

    pub fn load(&self) -> SplitTunnelPolicy {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, policy: &SplitTunnelPolicy) -> Result<(), String> {
        let json = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())?;
        fs::write(&self.path, json).map_err(|e| format!("Failed writing split policy: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honeyshield_shared::Ipv6Mode;

    #[test]
    fn validates_targets_and_detects_conflicts() {
        assert_eq!(
            classify_route_target("198.51.100.1").unwrap(),
            RouteTargetKind::Ipv4Host
        );
        assert_eq!(
            classify_route_target("203.0.113.0/24").unwrap(),
            RouteTargetKind::Ipv4Cidr
        );
        assert_eq!(
            classify_route_target("bank.example.com").unwrap(),
            RouteTargetKind::Domain
        );
        assert!(classify_route_target("10.0.0.0/33").is_err());

        let mut split = SplitTunnelPolicy {
            enabled: true,
            ..Default::default()
        };
        split.route_rules.push(RouteSplitRule {
            id: "1".into(),
            target: "bank.example.com".into(),
            action: SplitRouteAction::Direct,
            enabled: true,
            note: None,
        });
        split.route_rules.push(RouteSplitRule {
            id: "2".into(),
            target: "bank.example.com".into(),
            action: SplitRouteAction::Tunnel,
            enabled: true,
            note: None,
        });
        split.route_rules.push(RouteSplitRule {
            id: "3".into(),
            target: "2001:db8::/32".into(),
            action: SplitRouteAction::Direct,
            enabled: true,
            note: None,
        });

        let prot = ProtectionPolicy {
            kill_switch: KillSwitchMode::Dynamic,
            ipv6_mode: Ipv6Mode::BlockAll,
            ..Default::default()
        };
        let warnings = detect_split_conflicts(&split, &prot);
        assert!(warnings.iter().any(|w| w.message.contains("Conflicting")));
        assert!(warnings
            .iter()
            .any(|w| w.message.contains("Dynamic Kill Switch")));
        assert!(warnings.iter().any(|w| w.message.contains("IPv6")));
    }

    #[test]
    fn game_preset_sets_exclude_mode_and_adds_steam_route() {
        let mock_apps = vec![
            InstalledAppInfo {
                display_name: "Steam".into(),
                exe_path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                source: "Mock".into(),
            },
            InstalledAppInfo {
                display_name: "Notepad".into(),
                exe_path: r"C:\Windows\System32\notepad.exe".into(),
                source: "Mock".into(),
            },
        ];
        let mut p = SplitTunnelPolicy::default();
        let notes = apply_game_split_preset_with_apps(&mut p, &mock_apps);
        assert!(p.enabled);
        assert_eq!(p.app_mode, SplitAppMode::ExcludeApps);
        assert!(p.proxy_enabled);
        assert_eq!(notes, vec!["Steam".to_string()]);
        assert_eq!(p.app_rules.len(), 1);
        assert_eq!(p.app_rules[0].display_name, "Steam");
        assert!(p
            .route_rules
            .iter()
            .any(|r| r.target == "steamcommunity.com" && r.action == SplitRouteAction::Direct));

        // Works deterministically even on a machine with no games and no curl.exe.
        let mut empty_machine = SplitTunnelPolicy::default();
        let empty_notes = apply_game_split_preset_with_apps(&mut empty_machine, &[]);
        assert!(empty_machine.enabled);
        assert_eq!(empty_machine.app_mode, SplitAppMode::ExcludeApps);
        assert!(empty_machine.proxy_enabled);
        assert!(empty_notes.is_empty());
        assert!(empty_machine.app_rules.is_empty());
        assert!(empty_machine
            .route_rules
            .iter()
            .any(|r| r.target == "steamcommunity.com" && r.action == SplitRouteAction::Direct));
    }
}

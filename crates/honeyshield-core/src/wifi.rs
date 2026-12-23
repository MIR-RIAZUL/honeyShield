use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiTrustClassification {
    NoWifiAdapter,
    WifiDisconnected,
    Trusted,
    Unknown,
    Unsecured,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiPolicy {
    pub trusted_ssids: Vec<String>,
    pub auto_connect_unknown: bool,
    pub auto_connect_unsecured: bool,
    pub warn_unsecured: bool,
    pub notify_network_changes: bool,
}

impl Default for WifiPolicy {
    fn default() -> Self {
        Self {
            trusted_ssids: Vec::new(),
            auto_connect_unknown: false,
            auto_connect_unsecured: false,
            warn_unsecured: true,
            notify_network_changes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiNetworkSnapshot {
    pub has_wifi_adapter: bool,
    pub connected: bool,
    pub interface_name: Option<String>,
    pub ssid: Option<String>,
    pub security_label: String,
    pub is_unsecured: bool,
    pub is_trusted: bool,
    pub classification: WifiTrustClassification,
    pub should_auto_connect: bool,
    pub signal_quality: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct RawWifiReading {
    pub has_wifi_adapter: bool,
    pub connected: bool,
    pub interface_name: Option<String>,
    pub ssid: Option<String>,
    pub security_label: String,
    pub is_unsecured: bool,
    pub signal_quality: Option<u32>,
}

pub fn classify_wifi_snapshot(raw: RawWifiReading, policy: &WifiPolicy) -> WifiNetworkSnapshot {
    let RawWifiReading {
        has_wifi_adapter,
        connected,
        interface_name,
        ssid,
        security_label,
        is_unsecured,
        signal_quality,
    } = raw;
    if !has_wifi_adapter {
        return WifiNetworkSnapshot {
            has_wifi_adapter: false,
            connected: false,
            interface_name,
            ssid: None,
            security_label,
            is_unsecured: false,
            is_trusted: false,
            classification: WifiTrustClassification::NoWifiAdapter,
            should_auto_connect: false,
            signal_quality: None,
        };
    }

    if !connected {
        return WifiNetworkSnapshot {
            has_wifi_adapter: true,
            connected: false,
            interface_name,
            ssid: None,
            security_label,
            is_unsecured: false,
            is_trusted: false,
            classification: WifiTrustClassification::WifiDisconnected,
            should_auto_connect: false,
            signal_quality: None,
        };
    }

    let trusted = ssid
        .as_deref()
        .map(|s| {
            policy
                .trusted_ssids
                .iter()
                .any(|t| t.eq_ignore_ascii_case(s))
        })
        .unwrap_or(false);

    let classification = if is_unsecured {
        WifiTrustClassification::Unsecured
    } else if trusted {
        WifiTrustClassification::Trusted
    } else {
        WifiTrustClassification::Unknown
    };

    let should_auto_connect = match classification {
        WifiTrustClassification::Unsecured => {
            policy.auto_connect_unsecured || policy.auto_connect_unknown
        }
        WifiTrustClassification::Unknown => policy.auto_connect_unknown,
        _ => false,
    };

    WifiNetworkSnapshot {
        has_wifi_adapter: true,
        connected: true,
        interface_name,
        ssid,
        security_label,
        is_unsecured,
        is_trusted: trusted,
        classification,
        should_auto_connect,
        signal_quality,
    }
}

#[cfg(windows)]
pub fn probe_wifi_state(policy: &WifiPolicy) -> WifiNetworkSnapshot {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        DOT11_AUTH_ALGO_80211_OPEN, DOT11_AUTH_ALGO_80211_SHARED_KEY, DOT11_CIPHER_ALGO_NONE,
        DOT11_CIPHER_ALGO_WEP, DOT11_CIPHER_ALGO_WEP104, DOT11_CIPHER_ALGO_WEP40,
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
    };

    unsafe {
        let mut negotiated: u32 = 0;
        let mut client: HANDLE = std::ptr::null_mut();
        if WlanOpenHandle(2, std::ptr::null(), &mut negotiated, &mut client) != ERROR_SUCCESS {
            return classify_wifi_snapshot(
                RawWifiReading {
                    has_wifi_adapter: false,
                    connected: false,
                    interface_name: None,
                    ssid: None,
                    security_label: "WLAN service unavailable".to_string(),
                    is_unsecured: false,
                    signal_quality: None,
                },
                policy,
            );
        }

        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(client, std::ptr::null(), &mut list_ptr) != ERROR_SUCCESS
            || list_ptr.is_null()
        {
            WlanCloseHandle(client, std::ptr::null());
            return classify_wifi_snapshot(
                RawWifiReading {
                    has_wifi_adapter: false,
                    connected: false,
                    interface_name: None,
                    ssid: None,
                    security_label: "No Wi-Fi adapter detected".to_string(),
                    is_unsecured: false,
                    signal_quality: None,
                },
                policy,
            );
        }

        let count = (*list_ptr).dwNumberOfItems;
        if count == 0 {
            WlanFreeMemory(list_ptr.cast());
            WlanCloseHandle(client, std::ptr::null());
            return classify_wifi_snapshot(
                RawWifiReading {
                    has_wifi_adapter: false,
                    connected: false,
                    interface_name: None,
                    ssid: None,
                    security_label: "No Wi-Fi adapter installed (Ethernet / virtual only)"
                        .to_string(),
                    is_unsecured: false,
                    signal_quality: None,
                },
                policy,
            );
        }

        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count as usize);
        let mut fallback_if_name = None;

        for info in infos {
            let end = info
                .strInterfaceDescription
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.strInterfaceDescription.len());
            let if_desc = String::from_utf16_lossy(&info.strInterfaceDescription[..end]);
            if fallback_if_name.is_none() {
                fallback_if_name = Some(if_desc.clone());
            }
            if info.isState != wlan_interface_state_connected {
                continue;
            }

            let mut data_size: u32 = 0;
            let mut conn_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            if WlanQueryInterface(
                client,
                &info.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                std::ptr::null(),
                &mut data_size,
                &mut conn_ptr,
                std::ptr::null_mut(),
            ) == ERROR_SUCCESS
                && !conn_ptr.is_null()
            {
                let conn = &*(conn_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                let ssid_len = (conn.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                    .min(conn.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                let ssid = String::from_utf8_lossy(
                    &conn.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len],
                )
                .to_string();
                let sig = conn.wlanAssociationAttributes.wlanSignalQuality;

                let sec = &conn.wlanSecurityAttributes;
                let sec_disabled = sec.bSecurityEnabled == 0;
                let open_or_wep = matches!(
                    sec.dot11AuthAlgorithm,
                    DOT11_AUTH_ALGO_80211_OPEN | DOT11_AUTH_ALGO_80211_SHARED_KEY
                ) || matches!(
                    sec.dot11CipherAlgorithm,
                    DOT11_CIPHER_ALGO_NONE
                        | DOT11_CIPHER_ALGO_WEP
                        | DOT11_CIPHER_ALGO_WEP40
                        | DOT11_CIPHER_ALGO_WEP104
                );
                let unsecured = sec_disabled || open_or_wep;
                let label = if sec_disabled || sec.dot11AuthAlgorithm == DOT11_AUTH_ALGO_80211_OPEN
                {
                    "Open (Unsecured)".to_string()
                } else if open_or_wep {
                    "Legacy WEP / Weak Cipher".to_string()
                } else if sec.dot11AuthAlgorithm == 9 {
                    "WPA3-Personal".to_string()
                } else {
                    "WPA2 / WPA3 Encrypted".to_string()
                };

                WlanFreeMemory(conn_ptr);
                WlanFreeMemory(list_ptr.cast());
                WlanCloseHandle(client, std::ptr::null());

                return classify_wifi_snapshot(
                    RawWifiReading {
                        has_wifi_adapter: true,
                        connected: true,
                        interface_name: Some(if_desc),
                        ssid: Some(ssid),
                        security_label: label,
                        is_unsecured: unsecured,
                        signal_quality: Some(sig),
                    },
                    policy,
                );
            }
        }

        WlanFreeMemory(list_ptr.cast());
        WlanCloseHandle(client, std::ptr::null());
        classify_wifi_snapshot(
            RawWifiReading {
                has_wifi_adapter: true,
                connected: false,
                interface_name: fallback_if_name,
                ssid: None,
                security_label: "Wi-Fi disconnected".to_string(),
                is_unsecured: false,
                signal_quality: None,
            },
            policy,
        )
    }
}

#[cfg(not(windows))]
pub fn probe_wifi_state(policy: &WifiPolicy) -> WifiNetworkSnapshot {
    classify_wifi_snapshot(
        RawWifiReading {
            has_wifi_adapter: false,
            connected: false,
            interface_name: None,
            ssid: None,
            security_label: "Windows WLAN API unavailable on non-Windows host".to_string(),
            is_unsecured: false,
            signal_quality: None,
        },
        policy,
    )
}

pub struct WifiPolicyStore {
    path: PathBuf,
}

impl WifiPolicyStore {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating wifi policy dir: {e}"))?;
        }
        Ok(Self { path })
    }

    pub fn default_user_store() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA environment variable not set".to_string())?;
        Self::new(base.join("HoneyShield").join("wifi-policy.json"))
    }

    pub fn load(&self) -> WifiPolicy {
        match fs::read_to_string(&self.path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => WifiPolicy::default(),
        }
    }

    pub fn save(&self, policy: &WifiPolicy) -> Result<WifiPolicy, String> {
        let mut clean = policy.clone();
        clean.trusted_ssids = clean
            .trusted_ssids
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .collect();
        clean.trusted_ssids.sort();
        clean
            .trusted_ssids
            .dedup_by(|a, b| a.eq_ignore_ascii_case(b));

        let json = serde_json::to_string_pretty(&clean)
            .map_err(|e| format!("Failed serializing wifi policy: {e}"))?;
        atomic_write(&self.path, json.as_bytes())?;
        Ok(clean)
    }

    pub fn add_trusted_ssid(&self, ssid: &str) -> Result<WifiPolicy, String> {
        let trimmed = ssid.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err("SSID must be between 1 and 64 characters.".to_string());
        }
        let mut pol = self.load();
        if !pol
            .trusted_ssids
            .iter()
            .any(|s| s.eq_ignore_ascii_case(trimmed))
        {
            pol.trusted_ssids.push(trimmed.to_string());
        }
        self.save(&pol)
    }

    pub fn remove_trusted_ssid(&self, ssid: &str) -> Result<WifiPolicy, String> {
        let mut pol = self.load();
        pol.trusted_ssids
            .retain(|s| !s.eq_ignore_ascii_case(ssid.trim()));
        self.save(&pol)
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).map_err(|e| format!("Failed finalizing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_unsecured_unknown_and_trusted_wifi_accurately() {
        let pol = WifiPolicy {
            trusted_ssids: vec!["HomeFiber".to_string()],
            auto_connect_unknown: true,
            auto_connect_unsecured: true,
            warn_unsecured: true,
            notify_network_changes: true,
        };

        let trusted = classify_wifi_snapshot(
            RawWifiReading {
                has_wifi_adapter: true,
                connected: true,
                interface_name: Some("Wi-Fi".into()),
                ssid: Some("HomeFiber".into()),
                security_label: "WPA2 / WPA3 Encrypted".into(),
                is_unsecured: false,
                signal_quality: Some(90),
            },
            &pol,
        );
        assert_eq!(trusted.classification, WifiTrustClassification::Trusted);
        assert!(!trusted.should_auto_connect);

        let unknown = classify_wifi_snapshot(
            RawWifiReading {
                has_wifi_adapter: true,
                connected: true,
                interface_name: Some("Wi-Fi".into()),
                ssid: Some("HotelGuest".into()),
                security_label: "WPA2".into(),
                is_unsecured: false,
                signal_quality: Some(70),
            },
            &pol,
        );
        assert_eq!(unknown.classification, WifiTrustClassification::Unknown);
        assert!(unknown.should_auto_connect);

        let open = classify_wifi_snapshot(
            RawWifiReading {
                has_wifi_adapter: true,
                connected: true,
                interface_name: Some("Wi-Fi".into()),
                ssid: Some("AirportFree".into()),
                security_label: "Open (Unsecured)".into(),
                is_unsecured: true,
                signal_quality: Some(60),
            },
            &WifiPolicy::default(),
        );
        assert_eq!(open.classification, WifiTrustClassification::Unsecured);
        assert!(!open.should_auto_connect, "opt-in must default off");
    }
}

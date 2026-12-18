use std::fs;
use std::path::{Path, PathBuf};

use honeyshield_shared::{validate_protection_policy, ProtectionPolicy};

pub const DEFAULT_POLICY_PATH: &str = r"C:\ProgramData\HoneyShield\protection-policy.json";

/// Loads non-secret kill-switch/DNS/IPv6 preferences from disk, falling back to safe defaults.
pub fn load_policy_from_path(path: &Path) -> ProtectionPolicy {
    let Ok(raw) = fs::read_to_string(path) else {
        return ProtectionPolicy::default();
    };
    let Ok(parsed) = serde_json::from_str::<ProtectionPolicy>(&raw) else {
        return ProtectionPolicy::default();
    };
    if validate_protection_policy(&parsed).is_err() {
        return ProtectionPolicy::default();
    }
    parsed
}

pub fn save_policy_to_path(path: &Path, policy: &ProtectionPolicy) -> Result<(), String> {
    validate_protection_policy(policy).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating policy directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(policy)
        .map_err(|e| format!("Failed serializing protection policy: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json.as_bytes()).map_err(|e| format!("Failed writing temp policy: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed committing protection policy: {e}")
    })?;
    Ok(())
}

pub fn default_policy_path() -> PathBuf {
    PathBuf::from(DEFAULT_POLICY_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use honeyshield_shared::{DnsLeakMode, Ipv6Mode, KillSwitchMode};

    #[test]
    fn saves_and_loads_valid_policy_and_rejects_corrupt() {
        let dir = std::env::temp_dir().join(format!("hs_policy_test_{}", std::process::id()));
        let path = dir.join("protection-policy.json");

        let p = ProtectionPolicy {
            kill_switch: KillSwitchMode::StrictBoot,
            allow_lan: true,
            dns_mode: DnsLeakMode::CustomPlain,
            custom_dns: vec!["9.9.9.9".into()],
            doh_template: None,
            dot_hostname: None,
            ipv6_mode: Ipv6Mode::BlockAll,
        };
        save_policy_to_path(&path, &p).expect("save policy");
        let loaded = load_policy_from_path(&path);
        assert_eq!(loaded, p);

        fs::write(&path, b"{not valid json").expect("corrupt write");
        assert_eq!(load_policy_from_path(&path), ProtectionPolicy::default());
        let _ = fs::remove_dir_all(&dir);
    }
}

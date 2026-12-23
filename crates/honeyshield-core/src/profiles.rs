use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyshield_shared::{validate_profile_id, validate_profile_name};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    extract_config_location_hints, parse_config_strict, summarize_parsed_config, ConfigSummary,
};
use crate::dpapi::{protect_bytes, unprotect_bytes};

fn default_protocol() -> String {
    "wireguard_nt".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMetadata {
    pub id: String,
    pub name: String,
    pub favorite: bool,
    pub created_unix: u64,
    pub last_connected_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub last_ping_ms: Option<f64>,
    pub last_jitter_ms: Option<f64>,
    pub last_loss_pct: Option<f64>,
    pub last_probed_unix: Option<u64>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Only populated when a real server API supplies capacity/load telemetry — never faked.
    #[serde(default)]
    pub load_pct: Option<u8>,
    #[serde(default)]
    pub mtu_override: Option<u32>,
    #[serde(default)]
    pub keepalive_override: Option<u16>,
    pub summary: ConfigSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMetadataPatch {
    pub name: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub mtu_override: Option<u32>,
    pub keepalive_override: Option<u16>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileIndexFile {
    version: u32,
    profiles: Vec<ProfileMetadata>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Encrypted local profile storage backed by per-user Windows DPAPI.
/// `index.json` contains ONLY non-secret redacted metadata; full `.conf` payloads
/// live exclusively inside `<id>.dpapi` ciphertext files.
pub struct ProfileStore {
    root_dir: PathBuf,
}

impl ProfileStore {
    pub fn new(root_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&root_dir)
            .map_err(|e| format!("Failed creating profile storage dir: {e}"))?;
        Ok(Self { root_dir })
    }

    pub fn default_user_store() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA environment variable not set".to_string())?;
        Self::new(base.join("HoneyShield").join("profiles"))
    }

    fn index_path(&self) -> PathBuf {
        self.root_dir.join("index.json")
    }

    fn secret_path(&self, id: &str) -> Result<PathBuf, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        Ok(self.root_dir.join(format!("{id}.dpapi")))
    }

    fn read_index(&self) -> Result<ProfileIndexFile, String> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(ProfileIndexFile {
                version: 1,
                profiles: Vec::new(),
            });
        }
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("Failed reading profile index: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("Corrupt profile index: {e}"))
    }

    fn write_index(&self, index: &ProfileIndexFile) -> Result<(), String> {
        let json = serde_json::to_string_pretty(index)
            .map_err(|e| format!("Failed serializing profile index: {e}"))?;
        atomic_write(&self.index_path(), json.as_bytes())
    }

    pub fn list(&self) -> Result<Vec<ProfileMetadata>, String> {
        Ok(self.read_index()?.profiles)
    }

    pub fn get_meta(&self, id: &str) -> Result<ProfileMetadata, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        self.read_index()?
            .profiles
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| "Profile not found".to_string())
    }

    /// Validates, encrypts with DPAPI, and persists a new profile without ever writing
    /// plaintext keys or raw endpoint IPs to disk.
    pub fn import_profile(&self, name: &str, raw_conf: &str) -> Result<ProfileMetadata, String> {
        validate_profile_name(name).map_err(|e| e.to_string())?;
        let parsed = parse_config_strict(raw_conf).map_err(|e| e.to_string())?;
        let summary = summarize_parsed_config(&parsed);

        let id = Uuid::new_v4().to_string();
        let cipher = protect_bytes(raw_conf.as_bytes())?;
        let spath = self.secret_path(&id)?;
        atomic_write(&spath, &cipher)?;

        let (hint_country, hint_city) = extract_config_location_hints(raw_conf);
        let meta = ProfileMetadata {
            id,
            name: name.trim().to_string(),
            favorite: false,
            created_unix: now_unix(),
            last_connected_unix: None,
            last_success_unix: None,
            last_ping_ms: None,
            last_jitter_ms: None,
            last_loss_pct: None,
            last_probed_unix: None,
            country: hint_country,
            city: hint_city,
            protocol: default_protocol(),
            load_pct: None,
            mtu_override: None,
            keepalive_override: None,
            summary,
        };

        let mut index = self.read_index()?;
        index.version = 1;
        index.profiles.push(meta.clone());
        self.write_index(&index)?;
        Ok(meta)
    }

    /// Decrypts a profile strictly into a `Zeroizing<String>` buffer in memory.
    pub fn load_decrypted_config(&self, id: &str) -> Result<Zeroizing<String>, String> {
        let spath = self.secret_path(id)?;
        let cipher =
            fs::read(&spath).map_err(|e| format!("Failed reading encrypted profile: {e}"))?;
        let plain = unprotect_bytes(&cipher)?;
        let text = String::from_utf8(plain.to_vec())
            .map_err(|_| "Decrypted profile is not valid UTF-8".to_string())?;
        Ok(Zeroizing::new(text))
    }

    /// Extracts `(host, port)` of the primary peer strictly in RAM for ICMP latency probing.
    pub fn extract_primary_endpoint(&self, id: &str) -> Result<(String, u16), String> {
        let raw = self.load_decrypted_config(id)?;
        let parsed = parse_config_strict(&raw).map_err(|e| e.to_string())?;
        let peer = parsed
            .peers
            .first()
            .ok_or_else(|| "Profile has no peers".to_string())?;
        Ok((peer.endpoint_host.clone(), peer.endpoint_port))
    }

    pub fn update_metadata(
        &self,
        id: &str,
        patch: ProfileMetadataPatch,
    ) -> Result<ProfileMetadata, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        if let Some(ref name) = patch.name {
            validate_profile_name(name).map_err(|e| e.to_string())?;
        }
        if let Some(mtu) = patch.mtu_override {
            if !(1280..=1500).contains(&mtu) {
                return Err("MTU override must be between 1280 and 1500.".to_string());
            }
        }
        let clean_opt = |v: Option<String>| -> Option<String> {
            v.map(|s| s.trim().chars().take(64).collect::<String>())
                .filter(|s| !s.is_empty())
        };

        let mut index = self.read_index()?;
        let item = index
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| "Profile not found".to_string())?;
        if let Some(name) = patch.name {
            item.name = name.trim().to_string();
        }
        item.country = clean_opt(patch.country);
        item.city = clean_opt(patch.city);
        item.mtu_override = patch.mtu_override;
        item.keepalive_override = patch.keepalive_override;
        let updated = item.clone();
        self.write_index(&index)?;
        Ok(updated)
    }

    pub fn rename(&self, id: &str, new_name: &str) -> Result<ProfileMetadata, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        validate_profile_name(new_name).map_err(|e| e.to_string())?;
        let mut index = self.read_index()?;
        let item = index
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| "Profile not found".to_string())?;
        item.name = new_name.trim().to_string();
        let updated = item.clone();
        self.write_index(&index)?;
        Ok(updated)
    }

    pub fn set_favorite(&self, id: &str, favorite: bool) -> Result<ProfileMetadata, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        let mut index = self.read_index()?;
        let item = index
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| "Profile not found".to_string())?;
        item.favorite = favorite;
        let updated = item.clone();
        self.write_index(&index)?;
        Ok(updated)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        let spath = self.secret_path(id)?;
        let mut index = self.read_index()?;
        let before = index.profiles.len();
        index.profiles.retain(|p| p.id != id);
        if index.profiles.len() == before {
            return Err("Profile not found".to_string());
        }
        self.write_index(&index)?;
        if spath.exists() {
            let _ = fs::remove_file(spath);
        }
        Ok(())
    }

    pub fn record_probe(
        &self,
        id: &str,
        ping_ms: Option<f64>,
        jitter_ms: Option<f64>,
        loss_pct: f64,
    ) -> Result<ProfileMetadata, String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        let mut index = self.read_index()?;
        let item = index
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| "Profile not found".to_string())?;
        item.last_ping_ms = ping_ms;
        item.last_jitter_ms = jitter_ms;
        item.last_loss_pct = Some(loss_pct);
        item.last_probed_unix = Some(now_unix());
        let updated = item.clone();
        self.write_index(&index)?;
        Ok(updated)
    }

    pub fn record_connection_result(&self, id: &str, succeeded: bool) -> Result<(), String> {
        validate_profile_id(id).map_err(|e| e.to_string())?;
        let mut index = self.read_index()?;
        if let Some(item) = index.profiles.iter_mut().find(|p| p.id == id) {
            let now = now_unix();
            item.last_connected_unix = Some(now);
            if succeeded {
                item.last_success_unix = Some(now);
            }
            self.write_index(&index)?;
        }
        Ok(())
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    const KEY_A: &str = "ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gI=";
    const KEY_B: &str = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

    #[test]
    fn stores_encrypted_profile_without_plaintext_on_disk() {
        let dir = std::env::temp_dir().join(format!("hs-store-{}", Uuid::new_v4()));
        let store = ProfileStore::new(dir.clone()).expect("init store");
        let conf = format!(
            "[Interface]\nPrivateKey = {KEY_A}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {KEY_B}\nEndpoint = 198.51.100.99:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let meta = store.import_profile("Test Node", &conf).expect("import");

        // Ensure index.json and .dpapi contain zero plaintext secrets.
        for entry in fs::read_dir(&dir).expect("read dir").flatten() {
            let bytes = fs::read(entry.path()).expect("read file");
            let s = String::from_utf8_lossy(&bytes);
            assert!(!s.contains(KEY_A), "private key leaked on disk!");
            assert!(
                !s.contains("198.51.100.99"),
                "raw endpoint IP leaked on disk!"
            );
        }

        let decrypted = store.load_decrypted_config(&meta.id).expect("decrypt");
        assert!(decrypted.contains(KEY_A));

        let renamed = store.rename(&meta.id, "US Node 1").expect("rename");
        assert_eq!(renamed.name, "US Node 1");
        assert_eq!(renamed.load_pct, None);

        let patched = store
            .update_metadata(
                &meta.id,
                ProfileMetadataPatch {
                    name: Some("US East".into()),
                    country: Some("United States".into()),
                    city: Some("New York".into()),
                    mtu_override: Some(1380),
                    keepalive_override: Some(15),
                },
            )
            .expect("patch metadata");
        assert_eq!(patched.country.as_deref(), Some("United States"));
        assert_eq!(patched.city.as_deref(), Some("New York"));
        assert_eq!(patched.mtu_override, Some(1380));
        assert_eq!(patched.keepalive_override, Some(15));
        assert_eq!(patched.load_pct, None);

        store.delete(&meta.id).expect("delete");
        assert!(store.list().expect("list").is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

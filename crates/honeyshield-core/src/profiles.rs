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
    /// SHA-256 hex digest of the stored plaintext WireGuard config for tamper detection.
    #[serde(default)]
    pub config_sha256: Option<String>,
    pub summary: ConfigSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileIntegrityStatus {
    Verified,
    UnhashedLegacy,
    Tampered,
    MissingPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileIntegrityReport {
    pub profile_id: String,
    pub profile_name: String,
    pub status: ProfileIntegrityStatus,
    pub detail: String,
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
            config_sha256: Some(sha256_hex(raw_conf.as_bytes())),
            summary,
        };

        let mut index = self.read_index()?;
        index.version = 1;
        index.profiles.push(meta.clone());
        self.write_index(&index)?;
        Ok(meta)
    }

    /// Decrypts a profile strictly into a `Zeroizing<String>` buffer in memory
    /// and verifies its stored SHA-256 digest when present to catch local tampering.
    pub fn load_decrypted_config(&self, id: &str) -> Result<Zeroizing<String>, String> {
        let meta = self.get_meta(id)?;
        let spath = self.secret_path(id)?;
        let cipher =
            fs::read(&spath).map_err(|e| format!("Failed reading encrypted profile: {e}"))?;
        let plain = unprotect_bytes(&cipher)?;
        if let Some(ref expected) = meta.config_sha256 {
            let actual = sha256_hex(&plain);
            if actual != *expected {
                return Err(
                    "Configuration integrity check failed: local config checksum mismatch (possible tampering). Delete and re-import this profile from your trusted source."
                        .to_string(),
                );
            }
        }
        let text = String::from_utf8(plain.to_vec())
            .map_err(|_| "Decrypted profile is not valid UTF-8".to_string())?;
        Ok(Zeroizing::new(text))
    }

    /// Verifies encrypted payload readability and SHA-256 integrity across all stored profiles
    /// without exposing keys or config contents.
    pub fn verify_all_integrity(&self) -> Result<Vec<ProfileIntegrityReport>, String> {
        let list = self.list()?;
        let mut reports = Vec::with_capacity(list.len());
        for meta in list {
            let Ok(spath) = self.secret_path(&meta.id) else {
                reports.push(ProfileIntegrityReport {
                    profile_id: meta.id,
                    profile_name: meta.name,
                    status: ProfileIntegrityStatus::Tampered,
                    detail: "Invalid profile identifier in index.".into(),
                });
                continue;
            };
            if !spath.exists() {
                reports.push(ProfileIntegrityReport {
                    profile_id: meta.id,
                    profile_name: meta.name,
                    status: ProfileIntegrityStatus::MissingPayload,
                    detail: "Encrypted .dpapi file is missing from disk.".into(),
                });
                continue;
            }
            let Ok(cipher) = fs::read(&spath) else {
                reports.push(ProfileIntegrityReport {
                    profile_id: meta.id,
                    profile_name: meta.name,
                    status: ProfileIntegrityStatus::Tampered,
                    detail: "Could not read encrypted .dpapi file.".into(),
                });
                continue;
            };
            let plain = match unprotect_bytes(&cipher) {
                Ok(p) => p,
                Err(_) => {
                    reports.push(ProfileIntegrityReport {
                        profile_id: meta.id,
                        profile_name: meta.name,
                        status: ProfileIntegrityStatus::Tampered,
                        detail: "DPAPI decryption failed (file altered or wrong Windows account)."
                            .into(),
                    });
                    continue;
                }
            };
            if let Some(ref expected) = meta.config_sha256 {
                let actual = sha256_hex(&plain);
                if actual == *expected {
                    reports.push(ProfileIntegrityReport {
                        profile_id: meta.id,
                        profile_name: meta.name,
                        status: ProfileIntegrityStatus::Verified,
                        detail: "DPAPI ciphertext and SHA-256 config digest verified.".into(),
                    });
                } else {
                    reports.push(ProfileIntegrityReport {
                        profile_id: meta.id,
                        profile_name: meta.name,
                        status: ProfileIntegrityStatus::Tampered,
                        detail: "SHA-256 config digest mismatch (possible local tampering).".into(),
                    });
                }
            } else {
                reports.push(ProfileIntegrityReport {
                    profile_id: meta.id,
                    profile_name: meta.name,
                    status: ProfileIntegrityStatus::UnhashedLegacy,
                    detail: "DPAPI ciphertext valid (imported before SHA-256 checksums).".into(),
                });
            }
        }
        Ok(reports)
    }

    pub fn delete_all(&self) -> Result<(), String> {
        let index = self.read_index()?;
        for p in &index.profiles {
            if let Ok(spath) = self.secret_path(&p.id) {
                if spath.exists() {
                    let _ = fs::remove_file(spath);
                }
            }
        }
        self.write_index(&ProfileIndexFile {
            version: 1,
            profiles: Vec::new(),
        })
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

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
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

        // Tamper detection check: replacing encrypted .dpapi with different DPAPI ciphertext
        // must fail integrity verification and block decryption.
        let meta2 = store
            .import_profile("Integrity Node", &conf)
            .expect("import 2");
        assert!(meta2.config_sha256.is_some());
        let reports_ok = store.verify_all_integrity().expect("verify ok");
        assert_eq!(reports_ok[0].status, ProfileIntegrityStatus::Verified);

        let alt_conf = conf.replace("10.2.0.2/32", "10.2.0.99/32");
        let alt_cipher = protect_bytes(alt_conf.as_bytes()).expect("protect alt");
        atomic_write(&store.secret_path(&meta2.id).unwrap(), &alt_cipher).expect("tamper write");

        let tamper_err = store.load_decrypted_config(&meta2.id).unwrap_err();
        assert!(tamper_err.contains("checksum mismatch"));
        let reports_bad = store.verify_all_integrity().expect("verify tampered");
        assert_eq!(reports_bad[0].status, ProfileIntegrityStatus::Tampered);

        store.delete_all().expect("delete all");
        assert!(store.list().expect("empty list").is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

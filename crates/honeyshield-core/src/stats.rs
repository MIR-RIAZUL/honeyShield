use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::redact::scrub_ipv4_literals;

const MAX_STABILITY_EVENTS: usize = 200;
const MAX_LATENCY_SAMPLES: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StabilityEventKind {
    Connected,
    Disconnected,
    Reconnecting,
    Reconnected,
    Dropped,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StabilityEvent {
    pub timestamp_unix: u64,
    pub kind: StabilityEventKind,
    pub profile_name: String,
    pub reason: String,
    pub duration_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencySample {
    pub timestamp_unix: u64,
    pub ping_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageStatsSnapshot {
    pub version: u32,
    pub today_date: String,
    pub today_rx_bytes: u64,
    pub today_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_sessions: u64,
    pub total_connected_secs: u64,
    pub active_session_key: Option<String>,
    pub last_session_rx: u64,
    pub last_session_tx: u64,
    pub last_session_tick_unix: Option<u64>,
    pub stability_events: Vec<StabilityEvent>,
    pub latency_history: Vec<LatencySample>,
}

impl Default for UsageStatsSnapshot {
    fn default() -> Self {
        Self {
            version: 1,
            today_date: local_date_string(),
            today_rx_bytes: 0,
            today_tx_bytes: 0,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            total_sessions: 0,
            total_connected_secs: 0,
            active_session_key: None,
            last_session_rx: 0,
            last_session_tx: 0,
            last_session_tick_unix: None,
            stability_events: Vec::new(),
            latency_history: Vec::new(),
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
pub fn local_date_string() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
}

#[cfg(not(windows))]
pub fn local_date_string() -> String {
    let days = (now_unix_secs() / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if m <= 2 { 1 } else { 0 };
    format!("{yr:04}-{m:02}-{d:02}")
}

pub struct UsageStatsStore {
    path: PathBuf,
}

impl UsageStatsStore {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating stats dir: {e}"))?;
        }
        Ok(Self { path })
    }

    pub fn default_user_store() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA environment variable not set".to_string())?;
        Self::new(base.join("HoneyShield").join("stats.json"))
    }

    pub fn load(&self) -> UsageStatsSnapshot {
        let mut snap = match fs::read_to_string(&self.path) {
            Ok(raw) => serde_json::from_str::<UsageStatsSnapshot>(&raw).unwrap_or_default(),
            Err(_) => UsageStatsSnapshot::default(),
        };
        roll_day_if_needed(&mut snap, &local_date_string());
        snap
    }

    fn save(&self, snap: &UsageStatsSnapshot) -> Result<(), String> {
        let json = serde_json::to_string_pretty(snap)
            .map_err(|e| format!("Failed serializing stats: {e}"))?;
        atomic_write(&self.path, json.as_bytes())
    }

    /// Accumulates real counter deltas for the active tunnel session cleanly without
    /// double-counting across polls or resetting on counter wrap.
    #[allow(clippy::too_many_arguments)]
    pub fn record_active_sample(
        &self,
        session_key: &str,
        connected_since_unix: Option<u64>,
        rx_bytes: u64,
        tx_bytes: u64,
        ping_ms: Option<f64>,
        jitter_ms: Option<f64>,
        loss_pct: Option<f64>,
    ) -> Result<UsageStatsSnapshot, String> {
        let mut snap = self.load();
        let today = local_date_string();
        roll_day_if_needed(&mut snap, &today);
        let now = now_unix_secs();

        if snap.active_session_key.as_deref() == Some(session_key) {
            let drx = rx_bytes.saturating_sub(snap.last_session_rx);
            let dtx = tx_bytes.saturating_sub(snap.last_session_tx);
            snap.today_rx_bytes = snap.today_rx_bytes.saturating_add(drx);
            snap.today_tx_bytes = snap.today_tx_bytes.saturating_add(dtx);
            snap.total_rx_bytes = snap.total_rx_bytes.saturating_add(drx);
            snap.total_tx_bytes = snap.total_tx_bytes.saturating_add(dtx);
            if let Some(prev_t) = snap.last_session_tick_unix {
                let dt = now.saturating_sub(prev_t).min(30);
                snap.total_connected_secs = snap.total_connected_secs.saturating_add(dt);
            }
        } else {
            snap.active_session_key = Some(session_key.to_string());
            snap.today_rx_bytes = snap.today_rx_bytes.saturating_add(rx_bytes);
            snap.today_tx_bytes = snap.today_tx_bytes.saturating_add(tx_bytes);
            snap.total_rx_bytes = snap.total_rx_bytes.saturating_add(rx_bytes);
            snap.total_tx_bytes = snap.total_tx_bytes.saturating_add(tx_bytes);
            snap.total_sessions = snap.total_sessions.saturating_add(1);
            if let Some(cs) = connected_since_unix {
                if now > cs {
                    let initial_dt = now.saturating_sub(cs).min(60);
                    snap.total_connected_secs =
                        snap.total_connected_secs.saturating_add(initial_dt);
                }
            }
        }

        snap.last_session_rx = rx_bytes;
        snap.last_session_tx = tx_bytes;
        snap.last_session_tick_unix = Some(now);

        if ping_ms.is_some() || loss_pct.is_some() {
            let push_sample = snap
                .latency_history
                .last()
                .map(|last| {
                    now.saturating_sub(last.timestamp_unix) >= 4
                        || last.ping_ms != ping_ms
                        || last.loss_pct != loss_pct.unwrap_or(0.0)
                })
                .unwrap_or(true);
            if push_sample {
                snap.latency_history.push(LatencySample {
                    timestamp_unix: now,
                    ping_ms,
                    jitter_ms,
                    loss_pct: loss_pct.unwrap_or(0.0),
                });
                if snap.latency_history.len() > MAX_LATENCY_SAMPLES {
                    let drop_n = snap.latency_history.len() - MAX_LATENCY_SAMPLES;
                    snap.latency_history.drain(..drop_n);
                }
            }
        }

        self.save(&snap)?;
        Ok(snap)
    }

    pub fn record_stability_event(
        &self,
        kind: StabilityEventKind,
        profile_name: &str,
        reason: &str,
        duration_secs: Option<u64>,
    ) -> Result<UsageStatsSnapshot, String> {
        let mut snap = self.load();
        if matches!(
            kind,
            StabilityEventKind::Disconnected
                | StabilityEventKind::Dropped
                | StabilityEventKind::Error
        ) {
            snap.active_session_key = None;
            snap.last_session_rx = 0;
            snap.last_session_tx = 0;
            snap.last_session_tick_unix = None;
        }
        snap.stability_events.push(StabilityEvent {
            timestamp_unix: now_unix_secs(),
            kind,
            profile_name: scrub_ipv4_literals(profile_name),
            reason: scrub_ipv4_literals(reason),
            duration_secs,
        });
        if snap.stability_events.len() > MAX_STABILITY_EVENTS {
            let drop_n = snap.stability_events.len() - MAX_STABILITY_EVENTS;
            snap.stability_events.drain(..drop_n);
        }
        self.save(&snap)?;
        Ok(snap)
    }

    pub fn clear(&self) -> Result<UsageStatsSnapshot, String> {
        let fresh = UsageStatsSnapshot::default();
        self.save(&fresh)?;
        Ok(fresh)
    }
}

fn roll_day_if_needed(snap: &mut UsageStatsSnapshot, today: &str) {
    if snap.today_date != today {
        snap.today_date = today.to_string();
        snap.today_rx_bytes = 0;
        snap.today_tx_bytes = 0;
    }
}

fn csv_escape(field: &str) -> String {
    let scrubbed = scrub_ipv4_literals(field);
    if scrubbed.contains(',') || scrubbed.contains('"') || scrubbed.contains('\n') {
        format!("\"{}\"", scrubbed.replace('"', "\"\""))
    } else {
        scrubbed
    }
}

pub fn export_usage_csv(stats: &UsageStatsSnapshot, session_rx: u64, session_tx: u64) -> String {
    let mut out = String::new();
    out.push_str("# HoneyShield VPN Redacted Usage & Stability Export\n");
    out.push_str("section,timestamp_or_date,kind_or_scope,profile_or_rx_bytes,detail_or_tx_bytes,metric_1,metric_2\n");
    out.push_str(&format!(
        "summary,{},session,{session_rx},{session_tx},,\n",
        stats.today_date
    ));
    out.push_str(&format!(
        "summary,{},today,{},{},{},{}\n",
        stats.today_date,
        stats.today_rx_bytes,
        stats.today_tx_bytes,
        stats.total_sessions,
        stats.total_connected_secs
    ));
    out.push_str(&format!(
        "summary,{},all_time,{},{},{},{}\n",
        stats.today_date,
        stats.total_rx_bytes,
        stats.total_tx_bytes,
        stats.total_sessions,
        stats.total_connected_secs
    ));
    for l in &stats.latency_history {
        let ping_s = l.ping_ms.map(|v| format!("{v:.1}")).unwrap_or_default();
        let jitter_s = l.jitter_ms.map(|v| format!("{v:.1}")).unwrap_or_default();
        let loss_s = format!("{:.1}", l.loss_pct);
        out.push_str(&format!(
            "latency,{},probe,{ping_s},{jitter_s},{loss_s},\n",
            l.timestamp_unix
        ));
    }
    for ev in &stats.stability_events {
        out.push_str(&format!(
            "stability,{},{:?},{},{},{},\n",
            ev.timestamp_unix,
            ev.kind,
            csv_escape(&ev.profile_name),
            csv_escape(&ev.reason),
            ev.duration_secs.map(|d| d.to_string()).unwrap_or_default(),
        ));
    }
    out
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
    use uuid::Uuid;

    #[test]
    fn accumulates_session_and_daily_deltas_without_double_counting() {
        let path = std::env::temp_dir().join(format!("hs-stats-{}.json", Uuid::new_v4()));
        let store = UsageStatsStore::new(path.clone()).expect("init stats store");
        let ten_secs_ago = now_unix_secs().saturating_sub(10);

        let s1 = store
            .record_active_sample(
                "sess-1",
                Some(ten_secs_ago),
                1000,
                400,
                Some(42.5),
                Some(3.1),
                Some(0.0),
            )
            .expect("tick 1");
        assert_eq!(s1.today_rx_bytes, 1000);
        assert_eq!(s1.total_tx_bytes, 400);
        assert_eq!(s1.total_sessions, 1);
        assert!(s1.total_connected_secs >= 9);

        let s2 = store
            .record_active_sample(
                "sess-1",
                Some(ten_secs_ago),
                1800,
                650,
                Some(45.0),
                Some(2.4),
                Some(0.0),
            )
            .expect("tick 2");
        assert_eq!(s2.today_rx_bytes, 1800);
        assert_eq!(s2.total_tx_bytes, 650);
        assert_eq!(s2.total_sessions, 1);

        let five_secs_ago = now_unix_secs().saturating_sub(5);
        let s3 = store
            .record_active_sample(
                "sess-2",
                Some(five_secs_ago),
                500,
                200,
                Some(39.0),
                Some(1.8),
                Some(0.0),
            )
            .expect("sess 2");
        assert_eq!(s3.today_rx_bytes, 2300);
        assert_eq!(s3.total_tx_bytes, 850);
        assert_eq!(s3.total_sessions, 2);
        assert!(s3.total_connected_secs >= 14);

        let _ = store.record_stability_event(
            StabilityEventKind::Dropped,
            "US Node",
            "Public IP 198.51.100.42 unreachable",
            Some(120),
        );
        let loaded = store.load();
        assert_eq!(loaded.stability_events.len(), 1);
        let csv = export_usage_csv(&loaded, 500, 200);
        assert!(!csv.contains("198.51.100.42"));
        assert!(csv.contains("[redacted-ip]"));
        let _ = fs::remove_file(path);
    }
}

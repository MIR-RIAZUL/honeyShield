use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartConnectCandidate {
    pub id: String,
    pub name: String,
    pub ping_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub last_success_unix: Option<u64>,
    pub favorite: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartConnectScore {
    pub id: String,
    pub name: String,
    pub score: f64,
    pub reachable: bool,
    pub reasons: Vec<String>,
}

/// Deterministic on-device Smart Connect scoring (not AI).
/// Higher score (0..=100) wins. Reachable profiles with low ping, low jitter,
/// zero packet loss, recent successful handshakes, and favorite status rank highest.
pub fn score_candidate(c: &SmartConnectCandidate, now_unix: u64) -> SmartConnectScore {
    let mut reasons = Vec::new();
    let loss = c.loss_pct.unwrap_or(100.0).clamp(0.0, 100.0);
    let reachable = c.ping_ms.is_some() && loss < 100.0;

    // 1. Latency score: up to 50 points (<=20ms = 50, >=350ms = 0).
    let latency_pts = match c.ping_ms {
        Some(ms) if loss < 100.0 => {
            let clamped = ms.clamp(20.0, 350.0);
            let pts = 50.0 * (1.0 - (clamped - 20.0) / 330.0);
            if ms <= 80.0 {
                reasons.push("low_latency".to_string());
            }
            pts
        }
        _ => 0.0,
    };

    // 2. Packet loss & jitter score: up to 25 points (15 loss + 10 jitter).
    let loss_pts = 15.0 * (1.0 - loss / 100.0);
    if c.loss_pct.is_some() && loss == 0.0 {
        reasons.push("zero_loss".to_string());
    } else if loss >= 100.0 {
        reasons.push("icmp_unreachable_or_blocked".to_string());
    }

    let jitter_pts = match c.jitter_ms {
        Some(j) if loss < 100.0 => 10.0 * (1.0 - j.clamp(0.0, 50.0) / 50.0),
        _ => 0.0,
    };

    // 3. Recent handshake success bonus: up to 15 points.
    let recency_pts = match c.last_success_unix {
        Some(ts) => {
            let age = now_unix.saturating_sub(ts);
            reasons.push("recent_success".to_string());
            if age <= 3600 {
                15.0
            } else if age <= 86400 {
                11.0
            } else if age <= 7 * 86400 {
                7.0
            } else {
                3.0
            }
        }
        None => 0.0,
    };

    // 4. Favorite pin boost: +10 points.
    let fav_pts = if c.favorite {
        reasons.push("favorite".to_string());
        10.0
    } else {
        0.0
    };

    let total = (latency_pts + loss_pts + jitter_pts + recency_pts + fav_pts).clamp(0.0, 100.0);
    SmartConnectScore {
        id: c.id.clone(),
        name: c.name.clone(),
        score: (total * 10.0).round() / 10.0,
        reachable,
        reasons,
    }
}

pub fn rank_smart_connect(
    candidates: &[SmartConnectCandidate],
    now_unix: u64,
) -> Vec<SmartConnectScore> {
    let mut scored: Vec<SmartConnectScore> = candidates
        .iter()
        .map(|c| score_candidate(c, now_unix))
        .collect();
    scored.sort_by(|a, b| {
        b.reachable
            .cmp(&a.reachable)
            .then_with(|| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_fast_zero_loss_candidate_over_slow_or_unreachable() {
        let now = 1_700_000_000;
        let list = vec![
            SmartConnectCandidate {
                id: "1".into(),
                name: "Slow EU".into(),
                ping_ms: Some(210.0),
                jitter_ms: Some(18.0),
                loss_pct: Some(0.0),
                last_success_unix: Some(now - 300),
                favorite: true,
            },
            SmartConnectCandidate {
                id: "2".into(),
                name: "Fast SG".into(),
                ping_ms: Some(42.0),
                jitter_ms: Some(2.0),
                loss_pct: Some(0.0),
                last_success_unix: Some(now - 600),
                favorite: false,
            },
            SmartConnectCandidate {
                id: "3".into(),
                name: "Blocked".into(),
                ping_ms: None,
                jitter_ms: None,
                loss_pct: Some(100.0),
                last_success_unix: Some(now - 100),
                favorite: true,
            },
        ];

        let ranked = rank_smart_connect(&list, now);
        assert_eq!(ranked[0].id, "2");
        assert_eq!(ranked[1].id, "1");
        assert_eq!(ranked[2].id, "3");
        assert!(!ranked[2].reachable);
    }
}

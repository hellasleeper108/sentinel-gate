/// anomaly_engine.rs — scored heuristic / behavioural anomaly detection.
///
/// # Scoring model
///
/// Every packet from a source IP contributes evidence to a per-IP
/// floating-point score in [0, 100].  The score decays exponentially
/// with a configurable half-life (default 60 s) so that stale evidence
/// does not permanently label a host.
///
/// ## Heuristics and their score contributions
///
/// | Heuristic          | Trigger                              | Score Δ |
/// |--------------------|--------------------------------------|---------|
/// | XMAS scan          | FIN+PSH+URG                          | +35     |
/// | NULL scan          | no TCP flags                         | +30     |
/// | FIN scan           | FIN without ACK                      | +20     |
/// | SYN flood          | ≥ 500 SYN-only pkts / second         | +35     |
/// | Port scan          | ≥ 20 unique dst ports / 10 s         | +25     |
/// | Excessive DNS      | ≥ 100 UDP/53 queries / 10 s          | +15     |
/// | High packet rate   | ≥ 1 000 pkts / second                | +15     |
/// | Large transfer     | ≥ 10 MB outbound in 60 s             | +20     |
/// | Beaconing          | IAT CV < 0.15, ≥ 10 samples          | +20     |
///
/// ## Score bands
///
/// |  Score  |  Band       |  Alert severity  |
/// |---------|-------------|------------------|
/// |   0–30  |  Normal     |  (no alert)      |
/// |  31–60  |  Suspicious |  medium          |
/// |  61–100 |  Malicious  |  critical        |
///
/// An alert is emitted whenever the score band **increases** (Normal →
/// Suspicious, or Suspicious → Malicious).  Band is always updated on each
/// call so that score decay can reset it back to Normal, allowing future
/// re-alerting if the same source becomes active again.
///
/// # Thread safety
///
/// `AnomalyEngine` is `Send + Sync`.  `DashMap` provides per-shard locking
/// so concurrent `inspect()` calls for different source IPs do not contend.

use crate::packet_parser::{PacketMeta, PROTO_TCP, PROTO_UDP};
use dashmap::DashMap;
use serde::Serialize;
use std::{
    collections::{HashSet, VecDeque},
    time::{Duration, Instant},
};

// ─────────────────────────────────────────────────────────────────────────
// Tuning constants
// ─────────────────────────────────────────────────────────────────────────

/// Score above which an IP is classified Suspicious.
const BAND_SUSPICIOUS: f32 = 31.0;
/// Score above which an IP is classified Malicious.
const BAND_MALICIOUS:  f32 = 61.0;

/// Score half-life: score halves every N seconds of elapsed time.
const DECAY_HALF_LIFE_SECS: f32 = 60.0;

// Per-heuristic score contributions (Δ added once per trigger event).
const SCORE_XMAS_SCAN:  f32 = 35.0;
const SCORE_NULL_SCAN:  f32 = 30.0;
const SCORE_FIN_SCAN:   f32 = 20.0;
const SCORE_SYN_FLOOD:  f32 = 35.0;
const SCORE_PORT_SCAN:  f32 = 25.0;
const SCORE_EXCESS_DNS: f32 = 15.0;
const SCORE_HIGH_RATE:  f32 = 15.0;
const SCORE_LARGE_XFR:  f32 = 20.0;
const SCORE_BEACONING:  f32 = 20.0;

// Sliding-window parameters for stateful heuristics.
const RATE_WINDOW:     Duration = Duration::from_secs(1);
const RATE_THRESHOLD:  u64      = 1_000;  // pkts/s

const PORT_SCAN_WINDOW:    Duration = Duration::from_secs(10);
const PORT_SCAN_THRESHOLD: usize    = 20;  // unique dst ports

const SYN_WINDOW:     Duration = Duration::from_secs(1);
const SYN_THRESHOLD:  u64      = 500;  // SYN-only pkts/s

const DNS_WINDOW:     Duration = Duration::from_secs(10);
const DNS_THRESHOLD:  u64      = 100;  // queries / window

const XFR_WINDOW:     Duration = Duration::from_secs(60);
const XFR_THRESHOLD:  u64      = 10 * 1024 * 1024;  // 10 MB / window

// Beaconing detection parameters.
/// Minimum IAT samples before CV is computed.
const BEACON_MIN_SAMPLES:  usize = 10;
/// IAT coefficient-of-variation below which traffic is considered periodic.
const BEACON_CV_THRESHOLD: f64   = 0.15;
/// Only IATs in this range (ms) are counted; filters bulk transfers and idle.
const BEACON_IAT_MIN_MS:   f64   = 2_000.0;   //  2 s
const BEACON_IAT_MAX_MS:   f64   = 300_000.0; //  5 min
/// Rolling window of IAT samples kept per IP.
const BEACON_HISTORY:      usize = 40;
/// Minimum cooldown between successive beaconing score additions (per IP).
const BEACON_COOLDOWN: Duration  = Duration::from_secs(120);

// ─────────────────────────────────────────────────────────────────────────
// Public types
// ─────────────────────────────────────────────────────────────────────────

/// Which heuristic category is primarily responsible for an alert.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    // Flag-based (stateless)
    XmasScan,
    NullScan,
    FinScan,
    // Rate / flood
    SynFlood,
    HighPacketRate,
    // Reconnaissance
    PortScan,
    // Protocol abuse
    ExcessiveDns,
    // Persistence / exfiltration
    LargeTransfer,
    Beaconing,
    // Multiple heuristics fired together
    CompoundAnomaly,
}

/// Alert emitted when a source IP's score band increases.
#[derive(Debug, Serialize, Clone)]
pub struct AnomalyAlert {
    /// Primary heuristic category that drove the score increase.
    pub kind:     AnomalyKind,
    /// `"medium"` (Suspicious band) or `"critical"` (Malicious band).
    pub severity: &'static str,
    pub src_ip:   String,
    /// Current score 0–100 at the moment of alert emission.
    pub score:    u8,
    /// Human-readable list of contributing heuristics with their Δ values,
    /// e.g. `["port_scan(≥20 ports/10s,+25)", "null_scan(+30)"]`.
    pub factors:  Vec<String>,
    /// Short natural-language description.
    pub detail:   String,
}

// ─────────────────────────────────────────────────────────────────────────
// Score band
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScoreBand {
    Normal     = 0,
    Suspicious = 1,
    Malicious  = 2,
}

impl ScoreBand {
    fn of(score: f32) -> Self {
        if score >= BAND_MALICIOUS {
            Self::Malicious
        } else if score >= BAND_SUSPICIOUS {
            Self::Suspicious
        } else {
            Self::Normal
        }
    }

    fn severity(self) -> &'static str {
        match self {
            Self::Normal     => "info",
            Self::Suspicious => "medium",
            Self::Malicious  => "critical",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Normal     => "NORMAL",
            Self::Suspicious => "SUSPICIOUS",
            Self::Malicious  => "MALICIOUS",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Per-IP state
// ─────────────────────────────────────────────────────────────────────────

struct IpState {
    // ── Score ─────────────────────────────────────────────────────────────
    score:         f32,
    score_updated: Instant,
    last_band:     ScoreBand,

    // ── General packet rate ───────────────────────────────────────────────
    rate_count: u64,
    rate_start: Instant,

    // ── SYN flood ─────────────────────────────────────────────────────────
    syn_count: u64,
    syn_start: Instant,

    // ── Port scan (unique destination ports) ──────────────────────────────
    dst_ports:   HashSet<u16>,
    ports_start: Instant,

    // ── Excessive DNS queries ─────────────────────────────────────────────
    dns_count: u64,
    dns_start: Instant,

    // ── Large outbound transfer ────────────────────────────────────────────
    xfr_bytes: u64,
    xfr_start: Instant,

    // ── Periodic beaconing (inter-arrival time regularity) ────────────────
    last_seen:           Option<Instant>,
    /// Filtered IAT samples (ms) within the [MIN, MAX] window.
    iats:                VecDeque<f64>,
    beacon_last_scored:  Option<Instant>,
}

impl IpState {
    fn new(now: Instant) -> Self {
        Self {
            score:              0.0,
            score_updated:      now,
            last_band:          ScoreBand::Normal,
            rate_count:         0,
            rate_start:         now,
            syn_count:          0,
            syn_start:          now,
            dst_ports:          HashSet::new(),
            ports_start:        now,
            dns_count:          0,
            dns_start:          now,
            xfr_bytes:          0,
            xfr_start:          now,
            last_seen:          None,
            iats:               VecDeque::with_capacity(BEACON_HISTORY + 1),
            beacon_last_scored: None,
        }
    }

    /// Apply exponential decay: score halves every `DECAY_HALF_LIFE_SECS`.
    fn decay(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.score_updated).as_secs_f32();
        if elapsed > 0.0 && self.score > 0.0 {
            self.score *= 0.5_f32.powf(elapsed / DECAY_HALF_LIFE_SECS);
            if self.score < 0.1 {
                self.score = 0.0;
            }
        }
        self.score_updated = now;
    }

    /// Add `delta` to the score, clamped to 100.
    #[inline]
    fn add(&mut self, delta: f32) {
        self.score = (self.score + delta).min(100.0);
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Engine
// ─────────────────────────────────────────────────────────────────────────

pub struct AnomalyEngine {
    state: DashMap<u32, IpState>,
}

impl AnomalyEngine {
    pub fn new() -> Self {
        Self {
            state: DashMap::new(),
        }
    }

    /// Inspect one packet.
    ///
    /// Returns `Some(AnomalyAlert)` when the source IP's score band increases
    /// (Normal → Suspicious, or Suspicious → Malicious).
    /// Returns `None` when the band stays the same or decreases.
    pub fn inspect(&self, meta: &PacketMeta) -> Option<AnomalyAlert> {
        let now  = Instant::now();
        let src  = meta.src_ip;
        let addr = meta.src_addr().to_string();

        let mut entry = self
            .state
            .entry(src)
            .or_insert_with(|| IpState::new(now));

        let s = entry.value_mut();

        // ── Step 1: decay stale score ─────────────────────────────────────
        s.decay(now);

        // ── Step 2: update IAT history for beaconing ──────────────────────
        if let Some(prev) = s.last_seen {
            let iat_ms = now.duration_since(prev).as_secs_f64() * 1000.0;
            if (BEACON_IAT_MIN_MS..=BEACON_IAT_MAX_MS).contains(&iat_ms) {
                if s.iats.len() >= BEACON_HISTORY {
                    s.iats.pop_front();
                }
                s.iats.push_back(iat_ms);
            }
        }
        s.last_seen = Some(now);

        // ── Step 3: run all heuristics, accumulate score Δ and labels ─────
        let mut factors: Vec<String> = Vec::new();

        // ── 3a. Unusual TCP flag patterns (stateless) ─────────────────────
        if meta.is_xmas_scan() {
            s.add(SCORE_XMAS_SCAN);
            factors.push(format!("xmas_scan(+{SCORE_XMAS_SCAN})"));
        } else if meta.is_null_scan() {
            s.add(SCORE_NULL_SCAN);
            factors.push(format!("null_scan(+{SCORE_NULL_SCAN})"));
        } else if meta.is_fin_scan() {
            s.add(SCORE_FIN_SCAN);
            factors.push(format!("fin_scan(+{SCORE_FIN_SCAN})"));
        }

        // ── 3b. High general packet rate ──────────────────────────────────
        // Fires exactly once when the window count hits the threshold;
        // resets at the next window boundary.
        if now.duration_since(s.rate_start) > RATE_WINDOW {
            s.rate_count = 0;
            s.rate_start = now;
        }
        s.rate_count += 1;
        if s.rate_count == RATE_THRESHOLD {
            s.add(SCORE_HIGH_RATE);
            factors.push(format!("high_pkt_rate(≥{RATE_THRESHOLD}pps,+{SCORE_HIGH_RATE})"));
        }

        // ── 3c. SYN flood ─────────────────────────────────────────────────
        if meta.is_syn_only() {
            if now.duration_since(s.syn_start) > SYN_WINDOW {
                s.syn_count = 0;
                s.syn_start = now;
            }
            s.syn_count += 1;
            if s.syn_count == SYN_THRESHOLD {
                s.add(SCORE_SYN_FLOOD);
                factors.push(format!("syn_flood(≥{SYN_THRESHOLD}/s,+{SCORE_SYN_FLOOD})"));
            }
        }

        // ── 3d. Port scan ─────────────────────────────────────────────────
        if meta.protocol == PROTO_TCP && meta.dst_port != 0 {
            if now.duration_since(s.ports_start) > PORT_SCAN_WINDOW {
                s.dst_ports.clear();
                s.ports_start = now;
            }
            s.dst_ports.insert(meta.dst_port);
            if s.dst_ports.len() == PORT_SCAN_THRESHOLD {
                s.add(SCORE_PORT_SCAN);
                factors.push(format!(
                    "port_scan(≥{PORT_SCAN_THRESHOLD} ports/{:.0}s,+{SCORE_PORT_SCAN})",
                    PORT_SCAN_WINDOW.as_secs_f32(),
                ));
            }
        }

        // ── 3e. Excessive DNS queries ─────────────────────────────────────
        if meta.protocol == PROTO_UDP && meta.dst_port == 53 {
            if now.duration_since(s.dns_start) > DNS_WINDOW {
                s.dns_count = 0;
                s.dns_start = now;
            }
            s.dns_count += 1;
            if s.dns_count == DNS_THRESHOLD {
                s.add(SCORE_EXCESS_DNS);
                factors.push(format!(
                    "excessive_dns(≥{DNS_THRESHOLD} queries/{:.0}s,+{SCORE_EXCESS_DNS})",
                    DNS_WINDOW.as_secs_f32(),
                ));
            }
        }

        // ── 3f. Large outbound transfer ────────────────────────────────────
        if now.duration_since(s.xfr_start) > XFR_WINDOW {
            s.xfr_bytes = 0;
            s.xfr_start = now;
        }
        s.xfr_bytes = s.xfr_bytes.saturating_add(u64::from(meta.packet_length));
        if s.xfr_bytes == XFR_THRESHOLD {
            s.add(SCORE_LARGE_XFR);
            factors.push(format!(
                "large_transfer(≥{}MB/{:.0}s,+{SCORE_LARGE_XFR})",
                XFR_THRESHOLD / (1024 * 1024),
                XFR_WINDOW.as_secs_f32(),
            ));
        }

        // ── 3g. Periodic beaconing ────────────────────────────────────────
        // Score is added at most once per BEACON_COOLDOWN to prevent runaway
        // accumulation from a long-running beacon.
        if s.iats.len() >= BEACON_MIN_SAMPLES {
            let cooldown_elapsed = s.beacon_last_scored
                .map(|t| now.duration_since(t) > BEACON_COOLDOWN)
                .unwrap_or(true);

            if cooldown_elapsed {
                if let Some(cv) = iat_cv(&s.iats) {
                    if cv < BEACON_CV_THRESHOLD {
                        s.beacon_last_scored = Some(now);
                        s.add(SCORE_BEACONING);
                        factors.push(format!(
                            "beaconing(IAT_CV={cv:.3}<{BEACON_CV_THRESHOLD},\
                             samples={},+{SCORE_BEACONING})",
                            s.iats.len(),
                        ));
                    }
                }
            }
        }

        // ── Step 4: determine band and emit alert on upward crossing ───────
        let new_band  = ScoreBand::of(s.score);
        let prev_band = s.last_band;
        s.last_band   = new_band;   // always update so decay can reset it

        let score_u8 = s.score.round().min(100.0) as u8;

        // Emit only on upward band crossings.
        if new_band <= prev_band {
            return None;
        }

        let kind = primary_kind(&factors, new_band);

        Some(AnomalyAlert {
            kind,
            severity: new_band.severity(),
            src_ip:   addr,
            score:    score_u8,
            factors,
            detail:   format!(
                "Anomaly score {score_u8}/100 entered {} band",
                new_band.label(),
            ),
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

/// Coefficient of variation (σ / μ) for a set of IAT samples.
///
/// Returns `None` when fewer than 2 samples are present or the mean is
/// below 1 ms (sub-millisecond IATs are too noisy for beaconing detection).
fn iat_cv(iats: &VecDeque<f64>) -> Option<f64> {
    if iats.len() < 2 {
        return None;
    }
    let n    = iats.len() as f64;
    let mean = iats.iter().sum::<f64>() / n;
    if mean < 1.0 {
        return None;
    }
    let variance = iats.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    Some(variance.sqrt() / mean)
}

/// Select the most representative `AnomalyKind` from the factor list.
/// Priority is ordered by threat severity (highest first).
fn primary_kind(factors: &[String], band: ScoreBand) -> AnomalyKind {
    if factors.is_empty() {
        // Score crossed a band through accumulated sub-threshold events.
        return AnomalyKind::CompoundAnomaly;
    }

    // Ordered from most to least severe.
    const PRIORITY: &[(&str, AnomalyKind)] = &[
        ("xmas_scan",      AnomalyKind::XmasScan),
        ("null_scan",      AnomalyKind::NullScan),
        ("syn_flood",      AnomalyKind::SynFlood),
        ("port_scan",      AnomalyKind::PortScan),
        ("beaconing",      AnomalyKind::Beaconing),
        ("large_transfer", AnomalyKind::LargeTransfer),
        ("excessive_dns",  AnomalyKind::ExcessiveDns),
        ("fin_scan",       AnomalyKind::FinScan),
        ("high_pkt_rate",  AnomalyKind::HighPacketRate),
    ];

    for (prefix, kind) in PRIORITY {
        if factors.iter().any(|f| f.starts_with(prefix)) {
            return kind.clone();
        }
    }

    if factors.len() >= 2 || band == ScoreBand::Malicious {
        AnomalyKind::CompoundAnomaly
    } else {
        AnomalyKind::HighPacketRate
    }
}

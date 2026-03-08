/// flow_tracker.rs — 5-tuple flow cache with TTL-based expiry.
///
/// # Data model
///
/// A *flow* is identified by a `FlowKey` (src_ip, dst_ip, src_port,
/// dst_port, protocol). One `FlowRecord` is maintained per key; it
/// accumulates packet counts, byte counts, observed TCP flags, and timing.
///
/// # Lifecycle
///
/// ```text
///  first packet  → FlowEvent::New      → record inserted
///  later packets → FlowEvent::Updated  → record mutated in place
///  RST / FIN+ACK → FlowEvent::Completed
///  idle > TTL    → drained by reaper   → FlowSummary emitted for logging
///  table full    → FlowEvent::Evicted  → oldest record removed first
/// ```
///
/// # Thread safety
///
/// `FlowTracker` uses `DashMap` internally and is `Send + Sync`.
/// All methods take `&self` (no exclusive lock on the whole table).

use crate::packet_parser::{PacketMeta, Verdict, PROTO_TCP, TCP_ACK, TCP_FIN, TCP_RST};
use dashmap::{mapref::entry::Entry, DashMap};
use serde::Serialize;
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use tracing::debug;

// ─────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct FlowTrackerConfig {
    /// Evict flows that have been idle for longer than this.
    pub flow_ttl: Duration,

    /// Hard cap on the number of tracked flows. When full, the least-recently-
    /// seen flow is evicted before a new one is inserted.
    pub max_flows: usize,
}

impl Default for FlowTrackerConfig {
    fn default() -> Self {
        Self {
            flow_ttl:  Duration::from_secs(60),
            max_flows: 65_536,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// FlowKey — 5-tuple, used as the DashMap hash key
// ─────────────────────────────────────────────────────────────────────────

/// The 5-tuple that uniquely identifies a network flow.
///
/// All IP addresses are stored in the same "raw BPF" byte order as
/// `PacketMeta::src_ip` / `dst_ip` (network byte order interpreted as a
/// native-endian `u32` on x86). `src_addr()` / `dst_addr()` convert back
/// to `Ipv4Addr` for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct FlowKey {
    pub src_ip:   u32,
    pub dst_ip:   u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}

impl FlowKey {
    pub fn src_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.src_ip))
    }

    pub fn dst_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.dst_ip))
    }

    pub fn protocol_name(&self) -> &'static str {
        match self.protocol {
            1  => "ICMP",
            6  => "TCP",
            17 => "UDP",
            _  => "OTHER",
        }
    }
}

impl From<&PacketMeta> for FlowKey {
    fn from(m: &PacketMeta) -> Self {
        Self {
            src_ip:   m.src_ip,
            dst_ip:   m.dst_ip,
            src_port: m.src_port,
            dst_port: m.dst_port,
            protocol: m.protocol,
        }
    }
}

impl std::fmt::Display for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {}:{} → {}:{}",
            self.protocol_name(),
            self.src_addr(), self.src_port,
            self.dst_addr(), self.dst_port,
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────
// FlowRecord — per-flow accumulated state (internal to FlowTracker)
// ─────────────────────────────────────────────────────────────────────────

pub struct FlowRecord {
    pub key:                FlowKey,
    pub packet_count:       u64,
    pub byte_count:         u64,
    /// Monotonic timestamp of the first packet.
    pub first_seen:         Instant,
    /// Monotonic timestamp of the most recent packet.
    pub last_seen:          Instant,
    /// Bitwise OR of all TCP flag bytes observed across packets in this flow.
    pub tcp_flags_observed: u8,
    /// Count of packets with `VERDICT_SUSPICIOUS`.
    pub suspicious_packets: u32,
    /// Count of packets with any drop verdict.
    pub dropped_packets:    u32,
    /// True once RST or FIN+ACK is observed (TCP only).
    pub completed:          bool,
}

impl FlowRecord {
    fn new(key: FlowKey, meta: &PacketMeta) -> Self {
        let now = Instant::now();
        let mut r = Self {
            key,
            packet_count:       0,
            byte_count:         0,
            first_seen:         now,
            last_seen:          now,
            tcp_flags_observed: 0,
            suspicious_packets: 0,
            dropped_packets:    0,
            completed:          false,
        };
        r.absorb(meta);
        r
    }

    /// Incorporate one packet into this record.
    fn absorb(&mut self, meta: &PacketMeta) {
        self.packet_count += 1;
        self.byte_count   += u64::from(meta.packet_length);
        self.last_seen     = Instant::now();
        self.tcp_flags_observed |= meta.tcp_flags;

        let v = meta.verdict();
        if v.is_suspicious() { self.suspicious_packets += 1; }
        if v.is_drop()       { self.dropped_packets    += 1; }

        // Detect TCP flow completion.
        if !self.completed && meta.protocol == PROTO_TCP {
            let f = meta.tcp_flags;
            if f & TCP_RST != 0
                || (f & (TCP_FIN | TCP_ACK)) == (TCP_FIN | TCP_ACK)
            {
                self.completed = true;
            }
        }
    }

    /// How long this flow has been active.
    pub fn duration(&self) -> Duration {
        self.last_seen.duration_since(self.first_seen)
    }

    /// How long since the last packet.
    pub fn idle_duration(&self) -> Duration {
        Instant::now().duration_since(self.last_seen)
    }

    /// Convert to a serializable summary. `reason` describes why the record
    /// is being emitted ("ttl_expired", "completed", "evicted", "shutdown").
    pub fn into_summary(self, reason: &'static str) -> FlowSummary {
        let duration_secs = self.duration().as_secs_f64();
        let pps = if duration_secs > 0.0 {
            self.packet_count as f64 / duration_secs
        } else {
            0.0
        };
        let bps = if duration_secs > 0.0 {
            self.byte_count as f64 / duration_secs
        } else {
            0.0
        };

        FlowSummary {
            src:                format!("{}:{}", self.key.src_addr(), self.key.src_port),
            dst:                format!("{}:{}", self.key.dst_addr(), self.key.dst_port),
            protocol:           self.key.protocol_name(),
            packet_count:       self.packet_count,
            byte_count:         self.byte_count,
            duration_secs,
            pps,
            bps,
            tcp_flags:          tcp_flags_str(self.tcp_flags_observed),
            suspicious_packets: self.suspicious_packets,
            dropped_packets:    self.dropped_packets,
            completed:          self.completed,
            reason,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// FlowSummary — serializable DTO for logging / export
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    pub src:                String,
    pub dst:                String,
    pub protocol:           &'static str,
    pub packet_count:       u64,
    pub byte_count:         u64,
    /// Total flow duration in seconds (last_seen − first_seen).
    pub duration_secs:      f64,
    /// Average packets per second over the flow's lifetime.
    pub pps:                f64,
    /// Average bytes per second over the flow's lifetime.
    pub bps:                f64,
    /// Human-readable union of all TCP flags seen, e.g. "SYN|ACK|FIN".
    pub tcp_flags:          String,
    pub suspicious_packets: u32,
    pub dropped_packets:    u32,
    /// True if a RST or FIN+ACK was observed (TCP only).
    pub completed:          bool,
    /// Why this record is being emitted.
    pub reason:             &'static str,
}

// ─────────────────────────────────────────────────────────────────────────
// FlowEvent — outcome of a single FlowTracker::update() call
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum FlowEvent {
    /// First packet for this 5-tuple; a new record was inserted.
    New,
    /// Subsequent packet; an existing record was updated.
    Updated,
    /// This packet triggered TCP completion (RST or FIN+ACK).
    Completed,
    /// The table was full; the oldest flow was evicted to make room.
    Evicted(Box<FlowSummary>),
}

// ─────────────────────────────────────────────────────────────────────────
// FlowTracker
// ─────────────────────────────────────────────────────────────────────────

pub struct FlowTracker {
    table:  DashMap<FlowKey, FlowRecord>,
    config: FlowTrackerConfig,
}

impl FlowTracker {
    pub fn new(config: FlowTrackerConfig) -> Self {
        Self {
            table:  DashMap::with_capacity(config.max_flows.min(4096)),
            config,
        }
    }

    /// Number of flows currently tracked.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    // ── Core update ───────────────────────────────────────────────────────

    /// Incorporate one packet into the flow table. Returns a `FlowEvent`
    /// describing what changed.
    ///
    /// Thread-safe: concurrent calls from multiple tasks are safe (DashMap
    /// uses per-shard locking).
    pub fn update(&self, meta: &PacketMeta) -> FlowEvent {
        let key = FlowKey::from(meta);

        // ── Capacity guard ────────────────────────────────────────────────
        // If the table is full and this is a new key, evict the oldest
        // idle flow before inserting.
        if !self.table.contains_key(&key) && self.table.len() >= self.config.max_flows {
            if let Some(summary) = self.evict_oldest() {
                debug!(flow = %summary.src, "evicted oldest flow (table full)");
                self.table.insert(key, FlowRecord::new(key, meta));
                return FlowEvent::Evicted(Box::new(summary));
            }
        }

        // ── Insert-or-update ──────────────────────────────────────────────
        match self.table.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(FlowRecord::new(key, meta));
                FlowEvent::New
            }
            Entry::Occupied(mut slot) => {
                let record = slot.get_mut();
                let was_completed = record.completed;
                record.absorb(meta);
                if !was_completed && record.completed {
                    FlowEvent::Completed
                } else {
                    FlowEvent::Updated
                }
            }
        }
    }

    // ── Expiry and draining ───────────────────────────────────────────────

    /// Remove and return all flows that have been idle longer than
    /// `config.flow_ttl`. Called periodically by the reaper task.
    pub fn drain_expired(&self) -> Vec<FlowSummary> {
        let ttl = self.config.flow_ttl;
        let now = Instant::now();

        // Collect keys first (avoids holding shard locks while removing).
        let expired_keys: Vec<FlowKey> = self
            .table
            .iter()
            .filter(|e| now.duration_since(e.value().last_seen) > ttl)
            .map(|e| *e.key())
            .collect();

        let count = expired_keys.len();

        let summaries: Vec<FlowSummary> = expired_keys
            .into_iter()
            .filter_map(|k| {
                self.table
                    .remove(&k)
                    .map(|(_, r)| r.into_summary("ttl_expired"))
            })
            .collect();

        if count > 0 {
            debug!(expired = count, remaining = self.table.len(), "flow reaper");
        }

        summaries
    }

    /// Remove and return all flows that are marked as completed (TCP RST /
    /// FIN+ACK observed). The caller is responsible for logging them.
    pub fn drain_completed(&self) -> Vec<FlowSummary> {
        let keys: Vec<FlowKey> = self
            .table
            .iter()
            .filter(|e| e.value().completed)
            .map(|e| *e.key())
            .collect();

        keys.into_iter()
            .filter_map(|k| {
                self.table
                    .remove(&k)
                    .map(|(_, r)| r.into_summary("completed"))
            })
            .collect()
    }

    /// Remove and return all remaining flows. Useful at shutdown.
    pub fn drain_all(&self) -> Vec<FlowSummary> {
        let keys: Vec<FlowKey> = self.table.iter().map(|e| *e.key()).collect();

        keys.into_iter()
            .filter_map(|k| {
                self.table
                    .remove(&k)
                    .map(|(_, r)| r.into_summary("shutdown"))
            })
            .collect()
    }

    // ── Snapshots ─────────────────────────────────────────────────────────

    /// Return summaries for all active flows without removing them.
    /// Useful for periodic diagnostics.
    pub fn snapshot(&self) -> Vec<FlowSummary> {
        self.table
            .iter()
            .map(|e| {
                let r = e.value();
                let duration_secs = r.duration().as_secs_f64();
                let pps = if duration_secs > 0.0 { r.packet_count as f64 / duration_secs } else { 0.0 };
                let bps = if duration_secs > 0.0 { r.byte_count as f64 / duration_secs } else { 0.0 };
                FlowSummary {
                    src:                format!("{}:{}", r.key.src_addr(), r.key.src_port),
                    dst:                format!("{}:{}", r.key.dst_addr(), r.key.dst_port),
                    protocol:           r.key.protocol_name(),
                    packet_count:       r.packet_count,
                    byte_count:         r.byte_count,
                    duration_secs,
                    pps,
                    bps,
                    tcp_flags:          tcp_flags_str(r.tcp_flags_observed),
                    suspicious_packets: r.suspicious_packets,
                    dropped_packets:    r.dropped_packets,
                    completed:          r.completed,
                    reason:             "snapshot",
                }
            })
            .collect()
    }

    // ── Internal helpers ──────────────────────────────────────────────────

    /// Evict the flow with the oldest `last_seen` timestamp.
    fn evict_oldest(&self) -> Option<FlowSummary> {
        // Find the key of the least-recently-seen flow.
        let oldest_key: FlowKey = self
            .table
            .iter()
            .min_by_key(|e| e.value().last_seen)
            .map(|e| *e.key())?;

        self.table
            .remove(&oldest_key)
            .map(|(_, r)| r.into_summary("evicted"))
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

/// Format the union of TCP flags observed across a flow as a human-readable
/// string, e.g. "SYN|ACK|FIN".
pub fn tcp_flags_str(flags: u8) -> String {
    if flags == 0 {
        return String::new();
    }
    let mut parts = Vec::with_capacity(8);
    if flags & 0x01 != 0 { parts.push("FIN"); }
    if flags & 0x02 != 0 { parts.push("SYN"); }
    if flags & 0x04 != 0 { parts.push("RST"); }
    if flags & 0x08 != 0 { parts.push("PSH"); }
    if flags & 0x10 != 0 { parts.push("ACK"); }
    if flags & 0x20 != 0 { parts.push("URG"); }
    if flags & 0x40 != 0 { parts.push("ECE"); }
    if flags & 0x80 != 0 { parts.push("CWR"); }
    parts.join("|")
}

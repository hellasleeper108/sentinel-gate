/// collector.rs — async ring buffer reader and packet dispatch.
///
/// # Role in the pipeline
///
/// ```text
/// eBPF ring buffer
///       │
///  ┌────▼────────────────────────────────────────────────┐
///  │  Collector::run()  (runs inline in main task,       │
///  │  no Send requirement — owns &mut RingBuf)           │
///  │                                                     │
///  │  • polls RingBuf::next() in a tight loop            │
///  │  • copies each PacketMeta off the ring buffer        │
///  │  • forwards via mpsc::Sender<PacketMeta>            │
///  │  • tracks throughput / drop counters                │
///  └────────────────────────────────────────────────────-┘
///       │  mpsc::channel<PacketMeta>
///  ┌────▼───────────────────┐
///  │  Processor task        │  ← spawned, receives packets,
///  │  (Send + 'static)      │    runs FlowTracker + engines
///  └────────────────────────┘
/// ```
///
/// # Backpressure
///
/// When the processor task falls behind, `mpsc::Sender::try_send` returns
/// `TrySendError::Full`. The collector drops the packet, increments
/// `channel_drops`, and logs a warning every 1 000 drops. This protects
/// the collector from blocking on a slow consumer.
///
/// # Ring buffer copy
///
/// `RingBuf::next()` returns `Item<'_>`, a shared slice into the kernel
/// ring buffer. We must consume (copy away) the data before moving to the
/// next item, so the collector does:
///
/// ```rust,ignore
/// let meta: PacketMeta = unsafe {
///     std::ptr::read(data.as_ptr() as *const PacketMeta)
/// };
/// ```
///
/// This is safe because `size_of::<PacketMeta>()` is checked first and
/// the ring buffer provides a memory-barrier on consume.

use crate::packet_parser::PacketMeta;
use anyhow::Result;
use aya::maps::RingBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

// ─────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct CollectorConfig {
    /// Sleep duration between ring-buffer polls when no packets are available.
    /// Lower values reduce latency at the cost of CPU usage.
    pub poll_sleep:       Duration,

    /// Capacity of the `mpsc` channel between the collector and the
    /// processor task.  Should be large enough to absorb bursts without
    /// dropping packets; too large wastes memory.
    pub channel_capacity: usize,

    /// Log a throughput snapshot every N packets (0 = disabled).
    pub log_every:        u64,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            poll_sleep:       Duration::from_micros(500),
            channel_capacity: 4_096,
            log_every:        100_000,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Internal stats (collector-side only)
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct CollectorStats {
    /// Total ring-buffer items read.
    ring_reads:    u64,
    /// Items successfully forwarded to the processor channel.
    sent:          u64,
    /// Items discarded because they were too small to be a valid PacketMeta.
    malformed:     u64,
    /// Items dropped because the channel was full (processor lagging).
    channel_drops: u64,
}

impl CollectorStats {
    fn log(&self) {
        let drop_pct = if self.ring_reads > 0 {
            (self.channel_drops + self.malformed) as f64 / self.ring_reads as f64 * 100.0
        } else {
            0.0
        };

        info!(
            ring_reads    = self.ring_reads,
            sent          = self.sent,
            malformed     = self.malformed,
            channel_drops = self.channel_drops,
            drop_pct      = format!("{drop_pct:.2}%"),
            "collector stats",
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Collector
// ─────────────────────────────────────────────────────────────────────────

pub struct Collector {
    config: CollectorConfig,
}

impl Collector {
    pub fn new(config: CollectorConfig) -> Self {
        Self { config }
    }

    /// Create an `mpsc` channel sized according to `config.channel_capacity`.
    ///
    /// Convenience helper so the caller doesn't need to import `tokio::sync`.
    pub fn channel(&self) -> (mpsc::Sender<PacketMeta>, mpsc::Receiver<PacketMeta>) {
        mpsc::channel(self.config.channel_capacity)
    }

    /// Poll the ring buffer forever, copying valid `PacketMeta` records and
    /// forwarding them to `tx`.
    ///
    /// Returns when:
    /// - `tx` is closed (processor task shut down) → `Ok(())`
    /// - an unrecoverable error occurs → `Err(...)`
    ///
    /// # Why `&mut RingBuf<&mut aya::maps::MapData>` here
    ///
    /// `RingBuf<&mut MapData>` holds a mutable reference into the `Bpf`
    /// object's internal map storage.  This borrow is not `Send`, so the
    /// function must be called directly in the task that owns `bpf` (the
    /// main task).  All other pipeline stages receive owned `PacketMeta`
    /// values through the channel and are freely spawnable.
    pub async fn run(
        &self,
        ring_buf: &mut RingBuf<&mut aya::maps::MapData>,
        tx:       mpsc::Sender<PacketMeta>,
    ) -> Result<()> {
        let meta_size  = std::mem::size_of::<PacketMeta>();
        let mut stats  = CollectorStats::default();

        debug!("collector started");

        loop {
            let mut idle = true;

            // ── Drain all available items from the ring buffer ────────────
            while let Some(item) = ring_buf.next() {
                idle = false;
                stats.ring_reads += 1;

                let data: &[u8] = &item;

                // ── Size check ────────────────────────────────────────────
                if data.len() < meta_size {
                    stats.malformed += 1;
                    warn!(
                        expected = meta_size,
                        got      = data.len(),
                        "ring buffer item too small — struct version mismatch?",
                    );
                    continue;
                }

                // ── Copy PacketMeta off the ring buffer ───────────────────
                //
                // SAFETY:
                //   1. data.len() >= size_of::<PacketMeta>() (checked above).
                //   2. PacketMeta is #[repr(C)] with the same layout as the
                //      C struct in xdp_filter.c (compile-time assert in
                //      packet_parser.rs ensures size == 104).
                //   3. ptr::read() performs a bitwise copy, which is valid
                //      for PacketMeta because all its fields are Copy.
                //   4. The BPF ring buffer guarantees a memory barrier
                //      between the producer (eBPF submit) and consumer
                //      (this read), so we always see a fully-written record.
                let meta: PacketMeta = unsafe {
                    std::ptr::read(data.as_ptr() as *const PacketMeta)
                };

                // ── Forward to processor ──────────────────────────────────
                match tx.try_send(meta) {
                    Ok(()) => {
                        stats.sent += 1;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        stats.channel_drops += 1;
                        // Warn every 1 000 drops to avoid log spam.
                        if stats.channel_drops % 1_000 == 1 {
                            warn!(
                                total_drops = stats.channel_drops,
                                "processor channel full — packets being dropped. \
                                 Consider increasing --channel-capacity or \
                                 reducing --poll-sleep-us.",
                            );
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        // Processor has shut down; we should too.
                        info!("processor channel closed — collector stopping");
                        stats.log();
                        return Ok(());
                    }
                }

                // ── Periodic throughput log ───────────────────────────────
                if self.config.log_every > 0
                    && stats.ring_reads % self.config.log_every == 0
                {
                    stats.log();
                }
            }

            // ── Idle: yield so tokio::select! can check ctrl_c ───────────
            if idle {
                tokio::time::sleep(self.config.poll_sleep).await;
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Processor loop (runs as a spawned tokio task)
// ─────────────────────────────────────────────────────────────────────────

use crate::{
    anomaly_engine::AnomalyEngine,
    control::SharedStats,
    dashboard::{DashAlert, DashboardState, TrafficEvent},
    flow_tracker::{FlowEvent, FlowTracker},
    logger,
    packet_parser::{PROTO_TCP, PROTO_UDP},
    response_engine::ResponseEngine,
    signature_engine::SignatureEngine,
};
use std::sync::{Arc, RwLock};

/// Per-packet processing pipeline. Receives `PacketMeta` from the collector,
/// updates the flow table, runs signature + anomaly detection, and logs results.
///
/// This function is designed to be spawned with `tokio::spawn`. It requires
/// all arguments to be `Send + 'static` — satisfied by wrapping engines in
/// `Arc` and passing `mpsc::Receiver` by move.
pub async fn processor_loop(
    mut rx:          mpsc::Receiver<PacketMeta>,
    flow_tracker:    Arc<FlowTracker>,
    sig_engine:      Arc<RwLock<SignatureEngine>>,
    anomaly_engine:  Arc<AnomalyEngine>,
    response_engine: Arc<ResponseEngine>,
    shared_stats:    Arc<SharedStats>,
    dash_state:      Option<Arc<DashboardState>>,
    stats_every:     u64,
) {
    let mut total:      u64 = 0;
    let mut new_flows:  u64 = 0;
    let mut completed:  u64 = 0;
    let mut evicted:    u64 = 0;
    let mut sig_alerts: u64 = 0;
    let mut anomalies:  u64 = 0;
    let mut responses:  u64 = 0;

    debug!("processor task started");

    while let Some(meta) = rx.recv().await {
        total += 1;
        shared_stats.inc_packets();

        // ── Flow tracking ─────────────────────────────────────────────────
        match flow_tracker.update(&meta) {
            FlowEvent::New => {
                new_flows += 1;
                debug!(
                    flow     = %crate::flow_tracker::FlowKey::from(&meta),
                    "new flow",
                );
            }
            FlowEvent::Completed => {
                completed += 1;
                // Drain completed flows and log them.  We drain here (on
                // detection) rather than waiting for the reaper so completed
                // flows are emitted promptly.
                for summary in flow_tracker.drain_completed() {
                    logger::log_flow(&summary);
                }
            }
            FlowEvent::Evicted(summary) => {
                evicted += 1;
                logger::log_flow(&summary);
            }
            FlowEvent::Updated => {}
        }

        // ── Per-packet logging (verdict-based) ────────────────────────────
        logger::log_packet(&meta);

        // ── Dashboard: traffic event ──────────────────────────────────────
        if let Some(ds) = &dash_state {
            let verdict_str = if meta.verdict().is_drop() { "drop" }
                else if meta.verdict().is_suspicious() { "suspicious" }
                else { "pass" };
            let proto_str: &'static str = match meta.protocol {
                PROTO_TCP => "TCP",
                PROTO_UDP => "UDP",
                1         => "ICMP",
                _         => "OTHER",
            };
            ds.push_traffic(TrafficEvent {
                ts_ms:    crate::dashboard::now_ms(),
                src:      meta.src_addr().to_string(),
                dst:      meta.dst_addr().to_string(),
                proto:    proto_str,
                dst_port: meta.dst_port,
                verdict:  verdict_str,
            });
        }

        // ── Signature engine ──────────────────────────────────────────────
        let sig_alert = sig_engine.read().unwrap().inspect(&meta);
        if let Some(alert) = sig_alert {
            sig_alerts += 1;
            shared_stats.inc_sig_alerts();
            logger::log_alert(&alert);

            if let Some(ds) = &dash_state {
                ds.push_alert(DashAlert {
                    ts:       crate::logger::now_rfc3339(),
                    src_ip:   alert.src_ip.to_string(),
                    dst_ip:   alert.dst_ip.to_string(),
                    severity: alert.severity.to_string(),
                    kind:     "signature".into(),
                    reason:   alert.rule_name.clone(),
                });
            }

            if let Some(outcome) = response_engine.respond_to_signature(&alert).await {
                responses += 1;
                shared_stats.inc_responses();
                logger::log_response(&outcome);
            }
        }

        // ── Anomaly engine ────────────────────────────────────────────────
        if let Some(anomaly) = anomaly_engine.inspect(&meta) {
            anomalies += 1;
            shared_stats.inc_anomalies();
            logger::log_anomaly(&anomaly);

            if let Some(ds) = &dash_state {
                ds.push_alert(DashAlert {
                    ts:       crate::logger::now_rfc3339(),
                    src_ip:   anomaly.src_ip.to_string(),
                    dst_ip:   meta.dst_addr().to_string(),
                    severity: anomaly.severity.to_string(),
                    kind:     "anomaly".into(),
                    reason:   format!("{:?}: {}", anomaly.kind, anomaly.factors.join(", ")),
                });
            }

            if let Some(outcome) = response_engine.respond_to_anomaly(&anomaly).await {
                responses += 1;
                shared_stats.inc_responses();
                logger::log_response(&outcome);
            }
        }

        // ── Periodic stats ────────────────────────────────────────────────
        if stats_every > 0 && total % stats_every == 0 {
            response_engine.gc_bans();
            info!(
                total_packets   = total,
                new_flows       = new_flows,
                completed_flows = completed,
                evicted_flows   = evicted,
                active_flows    = flow_tracker.len(),
                sig_alerts      = sig_alerts,
                anomalies       = anomalies,
                responses       = responses,
                active_bans     = response_engine.active_ban_count(),
                "processor stats",
            );
        }
    }

    info!(total_packets = total, "processor task finished");
}

// ─────────────────────────────────────────────────────────────────────────
// Reaper loop (runs as a spawned tokio task)
// ─────────────────────────────────────────────────────────────────────────

/// Periodically drains TTL-expired flows from the flow table and logs them.
///
/// This function is designed to be spawned with `tokio::spawn`.
/// `tokio::task::JoinHandle::abort()` should be called at shutdown to stop it.
pub async fn reaper_loop(
    flow_tracker:  Arc<FlowTracker>,
    reap_interval: Duration,
) {
    let mut ticker = tokio::time::interval(reap_interval);
    // Skip the first immediate tick so the reaper doesn't run at t=0.
    ticker.tick().await;

    debug!("reaper task started (interval={reap_interval:?})");

    loop {
        ticker.tick().await;

        let expired = flow_tracker.drain_expired();
        let count   = expired.len();

        for summary in expired {
            logger::log_flow(&summary);
        }

        debug!(
            expired_this_tick = count,
            active_flows      = flow_tracker.len(),
            "reaper tick",
        );
    }
}

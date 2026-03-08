/// sentinel-gate — pre-host XDP packet inspection daemon
///
/// # Async pipeline
///
/// ```text
/// ┌────────────────────────────────────────────────────────────────┐
/// │ main task  (current_thread, owns non-Send &mut RingBuf)        │
/// │                                                                │
/// │  ┌──────────────────────────────────────────────────────────┐  │
/// │  │ Collector::run(&mut ring_buf, tx)                        │  │
/// │  │   Polls ring buffer → copies PacketMeta → sends to mpsc │  │
/// │  └──────────────────────────┬───────────────────────────────┘  │
/// └─────────────────────────────│──────────────────────────────────┘
///                               │ mpsc::channel<PacketMeta>
///       ┌────────────────────── ▼ ──────────────────────────┐
///       │  processor_loop (spawned task — Send + 'static)   │
///       │    rx.recv() → FlowTracker::update()              │
///       │             → SignatureEngine::inspect()           │
///       │             → AnomalyEngine::inspect()            │
///       │             → logger::{log_packet,log_alert,…}    │
///       └───────────────────────────────────────────────────┘
///       ┌────────────────────────────────────────────────────┐
///       │  reaper_loop (spawned task — Send + 'static)      │
///       │    tick → FlowTracker::drain_expired()            │
///       │         → logger::log_flow()                      │
///       └────────────────────────────────────────────────────┘
/// ```
///
/// ## Why `current_thread`?
///
/// `RingBuf<&mut MapData>` holds a mutable borrow of the `Bpf` object's
/// internal map storage and is therefore not `Send`.  The collector holds
/// this reference and runs inline in the main task via `tokio::select!`.
/// The processor and reaper tasks hold only `Arc<T>` values and are `Send`.
///
/// ## Borrow ordering for aya maps
///
/// Each `bpf.map_mut()` call is an exclusive borrow of `bpf`.  Setup-phase
/// accesses (blocklist population) are in their own blocks so that borrow
/// ends before the ring buffer borrow begins.

mod anomaly_engine;
mod collector;
mod control;
mod dashboard;
mod flow_tracker;
mod logger;
mod packet_parser;
mod response_engine;
mod signature_engine;

use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, path::PathBuf, sync::{Arc, RwLock}, time::Duration};

use anyhow::{Context, Result};
use aya::{
    maps::{HashMap, RingBuf},
    programs::{Xdp, XdpFlags},
    Bpf,
};
use clap::Parser;
use tokio::signal;
use tracing::{info, warn};

use anomaly_engine::AnomalyEngine;
use collector::{Collector, CollectorConfig};
use control::{ControlServer, SharedStats};
use dashboard::DashboardServer;
use flow_tracker::{FlowTracker, FlowTrackerConfig};
use logger::{LogFormat, Severity, TelemetryConfig};
use response_engine::{Action, ResponseConfig, ResponseEngine, ResponsePolicy};
use signature_engine::SignatureEngine;

// ─────────────────────────────────────────────────────────────────────────
// CLI
// ─────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name    = "sentinel-gate",
    version,
    about   = "Pre-host XDP packet inspection daemon",
    long_about = "\
Attaches an XDP eBPF program to a network interface.  The program performs\n\
early packet validation in the kernel and exports metadata via a BPF ring\n\
buffer.  The userspace daemon reconstructs flows, runs signature + behavioural\n\
anomaly detection, and logs structured JSON events.\n\
\n\
Examples:\n\
  sudo sentinel-gate -i eth0\n\
  sudo sentinel-gate -i eth0 --mode native --block-ip 203.0.113.1\n\
  sudo sentinel-gate -i eth0 --flow-ttl 120 --max-flows 131072"
)]
struct Args {
    /// Network interface to attach the XDP program to
    #[arg(short, long, default_value = "eth0")]
    interface: String,

    /// Path to the compiled eBPF object file
    #[arg(short, long, default_value = "ebpf/xdp_filter.o")]
    bpf_object: PathBuf,

    /// Path to the JSON signature rules file
    #[arg(short, long, default_value = "rules/signatures.json")]
    signatures: PathBuf,

    /// XDP attachment mode: skb (generic), native (driver), hw (offloaded)
    #[arg(short, long, default_value = "skb")]
    mode: XdpMode,

    /// Minimum tracing level for internal daemon logs:
    /// trace | debug | info | warn | error
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Telemetry output format for stdout: human (default) | json
    #[arg(long, default_value = "human")]
    log_format: LogFormatCli,

    /// Write telemetry events as JSONL to this file (can combine with stdout).
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Rotate the log file after it exceeds this size in megabytes (0 = off).
    #[arg(long, default_value_t = 100)]
    log_rotate_mb: u64,

    /// Minimum severity level to emit: info | low | medium | high | critical
    #[arg(long, default_value = "info")]
    log_min_severity: LogSeverityCli,

    /// Block these source IPs at the kernel level (repeatable).
    #[arg(long, value_name = "IP")]
    block_ip: Vec<Ipv4Addr>,

    // ── Collector tuning ─────────────────────────────────────────────────

    /// Sleep between empty ring-buffer polls (microseconds).
    #[arg(long, default_value_t = 500)]
    poll_sleep_us: u64,

    /// mpsc channel capacity between collector and processor (packets).
    #[arg(long, default_value_t = 4_096)]
    channel_capacity: usize,

    /// Log collector/processor stats every N packets (0 = disabled).
    #[arg(long, default_value_t = 100_000)]
    stats_every: u64,

    // ── Flow tracker tuning ───────────────────────────────────────────────

    /// Evict flows idle for longer than this many seconds.
    #[arg(long, default_value_t = 60)]
    flow_ttl: u64,

    /// Maximum number of concurrent tracked flows.
    #[arg(long, default_value_t = 65_536)]
    max_flows: usize,

    /// How often the flow reaper runs (seconds).
    #[arg(long, default_value_t = 10)]
    reap_interval: u64,

    // ── Response engine ───────────────────────────────────────────────────

    /// Enforcement action for SUSPICIOUS alerts.
    /// Options: log-only | alert | block-flow | temp-ban | perm-ban
    #[arg(long, default_value = "log-only", value_name = "ACTION")]
    response_suspicious: ResponseActionCli,

    /// Enforcement action for MALICIOUS alerts.
    /// Options: log-only | alert | block-flow | temp-ban | perm-ban
    #[arg(long, default_value = "temp-ban", value_name = "ACTION")]
    response_malicious: ResponseActionCli,

    /// Duration of temporary IP bans in seconds (used by temp-ban and
    /// block-flow actions).
    #[arg(long, default_value_t = 600)]
    ban_duration: u64,

    /// nftables table name for firewall rules.
    #[arg(long, default_value = "sentinel_gate")]
    nft_table: String,

    /// Log response actions without executing any nftables commands.
    #[arg(long)]
    response_dry_run: bool,

    // ── Dashboard ─────────────────────────────────────────────────────────

    /// TCP port for the web dashboard (0 = disabled).
    #[arg(long, default_value_t = 9090)]
    dashboard_port: u16,

    /// Bind address for the web dashboard.
    #[arg(long, default_value = "127.0.0.1")]
    dashboard_bind: String,
}

/// Clap-compatible telemetry format selector.
#[derive(Debug, Clone, clap::ValueEnum)]
enum LogFormatCli {
    Human,
    Json,
}

/// Clap-compatible minimum severity selector.
#[derive(Debug, Clone, clap::ValueEnum)]
enum LogSeverityCli {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<LogSeverityCli> for Severity {
    fn from(s: LogSeverityCli) -> Self {
        match s {
            LogSeverityCli::Info     => Severity::Info,
            LogSeverityCli::Low      => Severity::Low,
            LogSeverityCli::Medium   => Severity::Medium,
            LogSeverityCli::High     => Severity::High,
            LogSeverityCli::Critical => Severity::Critical,
        }
    }
}

/// Clap-compatible response action selector.
#[derive(Debug, Clone, clap::ValueEnum)]
enum ResponseActionCli {
    LogOnly,
    Alert,
    BlockFlow,
    TempBan,
    PermBan,
}

impl ResponseActionCli {
    fn into_action(self, ban_duration: Duration) -> Action {
        match self {
            Self::LogOnly   => Action::LogOnly,
            Self::Alert     => Action::Alert,
            Self::BlockFlow => Action::BlockFlow { duration: ban_duration },
            Self::TempBan   => Action::TempIpBan { duration: ban_duration },
            Self::PermBan   => Action::PermanentIpBan,
        }
    }
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum XdpMode {
    Skb,
    Native,
    Hw,
}

impl From<&XdpMode> for XdpFlags {
    fn from(m: &XdpMode) -> Self {
        match m {
            XdpMode::Skb    => XdpFlags::SKB_MODE,
            XdpMode::Native => XdpFlags::DRV_MODE,
            XdpMode::Hw     => XdpFlags::HW_MODE,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();

    logger::init(TelemetryConfig {
        format: match args.log_format {
            LogFormatCli::Human => LogFormat::Human,
            LogFormatCli::Json  => LogFormat::Json,
        },
        log_file:      args.log_file.clone(),
        rotate_mb:     args.log_rotate_mb,
        min_severity:  args.log_min_severity.into(),
        tracing_level: args.log_level.clone(),
    })?;

    info!(
        interface  = %args.interface,
        bpf_object = ?args.bpf_object,
        mode       = ?args.mode,
        "sentinel-gate starting",
    );

    // ── Load eBPF object ──────────────────────────────────────────────────
    let mut bpf = Bpf::load_file(&args.bpf_object).with_context(|| {
        format!(
            "Failed to load {:?}. Run `make bpf` to compile the eBPF program.",
            args.bpf_object
        )
    })?;

    // ── Attach XDP program ────────────────────────────────────────────────
    let xdp_flags: XdpFlags = (&args.mode).into();

    let program: &mut Xdp = bpf
        .program_mut("xdp_sentinel")
        .context("program 'xdp_sentinel' not found in BPF object")?
        .try_into()
        .context("program is not an XDP program")?;

    program.load().context("failed to load XDP program")?;

    let _link = program
        .attach(&args.interface, xdp_flags)
        .with_context(|| {
            format!(
                "Failed to attach XDP to '{}'. Ensure you have CAP_NET_ADMIN.",
                args.interface
            )
        })?;

    info!(interface = %args.interface, mode = ?args.mode, "XDP attached");

    // ── Populate kernel IP blocklist ──────────────────────────────────────
    // Scoped block: the &mut Map borrow ends before the ring buffer borrow.
    if !args.block_ip.is_empty() {
        {
            let map = bpf.map_mut("ip_blocklist").context("ip_blocklist not found")?;
            let mut blocklist: HashMap<_, u32, u8> =
                HashMap::try_from(map).context("ip_blocklist is not a HashMap")?;

            for ip in &args.block_ip {
                // eBPF stores ip->saddr as the network-byte-order value read
                // as a native-endian u32 on x86.  That equals u32::from(*ip)
                // (big-endian/network u32) byte-swapped to little-endian.
                let key = u32::from(*ip).swap_bytes();
                blocklist
                    .insert(key, 1u8, 0)
                    .with_context(|| format!("failed to insert {ip}"))?;
                info!(ip = %ip, "added to kernel blocklist");
            }
        }
        info!(count = args.block_ip.len(), "kernel blocklist populated");
    }

    // ── Build shared inspection engines (must be Send + 'static for spawn) ─
    let sig_engine = Arc::new(RwLock::new(
        SignatureEngine::load(&args.signatures)
            .with_context(|| format!("failed to load {:?}", args.signatures))?,
    ));
    info!(
        count = sig_engine.read().unwrap().rule_count(),
        "signature rules loaded",
    );

    let anomaly_engine = Arc::new(AnomalyEngine::new());

    // ── Build response engine ─────────────────────────────────────────────
    let ban_duration = Duration::from_secs(args.ban_duration);
    let response_engine = Arc::new(ResponseEngine::new(ResponseConfig {
        policy: ResponsePolicy {
            on_suspicious: args.response_suspicious.into_action(ban_duration),
            on_malicious:  args.response_malicious.into_action(ban_duration),
        },
        nft_table: args.nft_table.clone(),
        dry_run:   args.response_dry_run,
    }));
    if let Err(e) = response_engine.setup_nftables().await {
        warn!(
            error = %e,
            "nftables setup failed — firewall blocking disabled \
             (run as root with nftables installed, or use --response-dry-run)",
        );
    }

    // ── Build flow tracker ────────────────────────────────────────────────
    let flow_tracker = Arc::new(FlowTracker::new(FlowTrackerConfig {
        flow_ttl:  Duration::from_secs(args.flow_ttl),
        max_flows: args.max_flows,
    }));
    info!(
        flow_ttl   = args.flow_ttl,
        max_flows  = args.max_flows,
        "flow tracker initialised",
    );

    // ── Build shared stats + control server ──────────────────────────────
    let shared_stats = Arc::new(SharedStats::new(
        args.interface.clone(),
        format!("{:?}", args.mode),
        args.signatures.clone(),
    ));

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let control_server = ControlServer::new(
        Arc::clone(&shared_stats),
        Arc::clone(&sig_engine),
        shutdown_tx,
    );
    tokio::spawn(async move {
        if let Err(e) = control_server.run().await {
            warn!(error = %e, "control server error");
        }
    });

    // ── Spawn dashboard server ────────────────────────────────────────────
    let dash_state = if args.dashboard_port != 0 {
        let bind_addr: IpAddr = args.dashboard_bind
            .parse()
            .unwrap_or(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        let bind = SocketAddr::new(bind_addr, args.dashboard_port);
        let (dash_server, dash_state) = DashboardServer::new(
            bind,
            Arc::clone(&shared_stats),
            Arc::clone(&response_engine),
        );
        let ds = Arc::clone(&dash_state);
        tokio::spawn(async move {
            if let Err(e) = dash_server.run(ds).await {
                warn!(error = %e, "dashboard server error");
            }
        });
        info!(
            url = %format!("http://{}:{}", args.dashboard_bind, args.dashboard_port),
            "dashboard available",
        );
        Some(dash_state)
    } else {
        None
    };

    // ── Build collector and its mpsc channel ─────────────────────────────
    let collector = Collector::new(CollectorConfig {
        poll_sleep:       Duration::from_micros(args.poll_sleep_us),
        channel_capacity: args.channel_capacity,
        log_every:        args.stats_every,
    });

    let (tx, rx) = collector.channel();

    // ── Spawn processor task ──────────────────────────────────────────────
    // Receives PacketMeta from the collector, updates the flow table, runs
    // detection engines.  All arguments are Send + 'static.
    let processor_handle = tokio::spawn(collector::processor_loop(
        rx,
        Arc::clone(&flow_tracker),
        Arc::clone(&sig_engine),
        Arc::clone(&anomaly_engine),
        Arc::clone(&response_engine),
        Arc::clone(&shared_stats),
        dash_state,
        args.stats_every,
    ));

    // ── Spawn reaper task ─────────────────────────────────────────────────
    let reap_interval = Duration::from_secs(args.reap_interval);
    let reaper_handle = tokio::spawn(collector::reaper_loop(
        Arc::clone(&flow_tracker),
        reap_interval,
    ));

    // ── Obtain ring buffer (exclusive borrow of bpf for the rest of main) ─
    let ring_buf_map = bpf
        .map_mut("packet_ringbuf")
        .context("packet_ringbuf map not found")?;
    let mut ring_buf =
        RingBuf::try_from(ring_buf_map).context("failed to create RingBuf")?;

    info!("ring buffer ready — pipeline running");

    // ── Run: collector inline, shutdown on CTRL+C or control stop ────────
    tokio::select! {
        result = collector.run(&mut ring_buf, tx) => {
            if let Err(e) = result {
                tracing::error!(error = %e, "collector error");
            }
        }
        _ = signal::ctrl_c() => {
            info!("SIGINT received — shutting down");
        }
        _ = shutdown_rx.changed() => {
            if *shutdown_rx.borrow() {
                info!("stop command received — shutting down");
            }
        }
    }

    // ── Graceful shutdown ─────────────────────────────────────────────────
    // Dropping `tx` closes the channel; the processor task drains remaining
    // packets then exits naturally.  The reaper is aborted immediately.
    reaper_handle.abort();

    // Wait for the processor to finish draining.
    if let Err(e) = processor_handle.await {
        if !e.is_cancelled() {
            tracing::error!(error = %e, "processor task error");
        }
    }

    // Emit all remaining flows before exiting.
    let remaining = flow_tracker.drain_all();
    info!(count = remaining.len(), "flushing remaining flows at shutdown");
    for summary in remaining {
        logger::log_flow(&summary);
    }

    info!("sentinel-gate stopped — XDP detached");
    logger::log_system("sentinel-gate stopped — XDP detached");
    Ok(())
    // `_link` drops here → XDP program detached from the interface.
}

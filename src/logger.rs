/// logger.rs — structured telemetry system for sentinel-gate.
///
/// # Architecture
///
/// Every detection, enforcement, and lifecycle event is represented as a
/// [`TelemetryEvent`] with a standardised set of fields, then dispatched to
/// one or more output *sinks*.
///
/// ## Sinks
///
/// | Sink              | CLI flag(s)                               |
/// |-------------------|-------------------------------------------|
/// | JSON stdout       | `--log-format json`                       |
/// | Human stdout      | `--log-format human` (default)            |
/// | JSON file (JSONL) | `--log-file <path>`                       |
///
/// Sinks may be combined freely: human stdout + file, JSON stdout + file, etc.
///
/// ## Canonical event shape
///
/// Every JSONL line contains at minimum:
///
/// ```json
/// {
///   "timestamp":      "2024-01-15T10:23:45.123Z",
///   "src_ip":         "203.0.113.1",
///   "dst_ip":         "10.0.0.1",
///   "flow_id":        "tcp:203.0.113.1:4444->10.0.0.1:80",
///   "detection_type": "signature",
///   "severity":       "critical",
///   "reason":         "Log4Shell exploit attempt"
/// }
/// ```
///
/// Event-type-specific fields are merged in at the same level.
///
/// ## File rotation
///
/// When `--log-rotate-mb N` (default 100) is set, the log file is rotated
/// once it exceeds N megabytes.  Up to 3 backups are kept:
/// `sentinel.log`, `sentinel.log.1`, `sentinel.log.2`, `sentinel.log.3`.
///
/// ## Internal operational logs
///
/// Calls to `tracing::debug!`, `tracing::info!`, etc. throughout the codebase
/// are handled by a separate `tracing-subscriber` pipeline whose format
/// mirrors the `--log-format` setting.  This keeps daemon internals (ring-
/// buffer stats, XDP attach messages, etc.) out of the telemetry stream.

use crate::{
    anomaly_engine::AnomalyAlert,
    flow_tracker::FlowSummary,
    packet_parser::{PacketMeta, Verdict},
    response_engine::{ActionTaken, ResponseOutcome},
    signature_engine::{SignatureAlert, Verdict as SigVerdict},
};
use anyhow::{Context, Result};
use indexmap::IndexMap;
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tracing_subscriber::{fmt, EnvFilter};

// ─────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────

/// Which format to use for stdout telemetry output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFormat {
    /// Coloured human-readable lines.  Intended for interactive use / debug.
    Human,
    /// JSONL (one JSON object per line).  Intended for log shippers.
    Json,
}

/// Full telemetry configuration, normally built from CLI arguments.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Format for stdout telemetry output.
    pub format: LogFormat,
    /// If `Some`, also write telemetry as JSONL to this file.
    pub log_file: Option<PathBuf>,
    /// Rotate log file once it exceeds this many megabytes (0 = disabled).
    pub rotate_mb: u64,
    /// Minimum severity to emit.  Events below this level are suppressed.
    pub min_severity: Severity,
    /// Level string for the internal `tracing` subscriber
    /// (`"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"`).
    pub tracing_level: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            format:        LogFormat::Human,
            log_file:      None,
            rotate_mb:     100,
            min_severity:  Severity::Info,
            tracing_level: "info".into(),
        }
    }
}

/// Severity level for filtering and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info     = 0,
    Low      = 1,
    Medium   = 2,
    High     = 3,
    Critical = 4,
}

impl Severity {
    fn from_str(s: &str) -> Self {
        match s {
            "low"      => Self::Low,
            "medium"   => Self::Medium,
            "high"     => Self::High,
            "critical" => Self::Critical,
            _          => Self::Info,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Info     => "info",
            Self::Low      => "low",
            Self::Medium   => "medium",
            Self::High     => "high",
            Self::Critical => "critical",
        }
    }

    /// ANSI colour code for terminal output.
    fn ansi(self) -> &'static str {
        match self {
            Self::Info     => "\x1b[0m",          // reset / default
            Self::Low      => "\x1b[36m",          // cyan
            Self::Medium   => "\x1b[33m",          // yellow
            Self::High     => "\x1b[31m",          // red
            Self::Critical => "\x1b[1;31m",        // bold red
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Telemetry event (internal)
// ─────────────────────────────────────────────────────────────────────────

/// A single structured event ready for emission.
///
/// `extras` holds event-type-specific key/value pairs that are merged into the
/// JSON object at the top level alongside the standard fields.
struct TelemetryEvent {
    timestamp:      String,
    src_ip:         Option<String>,
    dst_ip:         Option<String>,
    flow_id:        Option<String>,
    detection_type: &'static str,
    severity:       Severity,
    reason:         String,
    /// Ordered map of additional fields (deterministic JSON key order).
    extras:         IndexMap<&'static str, serde_json::Value>,
}

impl TelemetryEvent {
    /// Serialise to a single-line JSON object.
    fn to_json_line(&self) -> String {
        // Build the canonical field order as an IndexMap so the output is
        // deterministic regardless of serde_json's internal ordering.
        let mut map: IndexMap<&'static str, serde_json::Value> = IndexMap::new();

        map.insert("timestamp",      self.timestamp.clone().into());
        map.insert("src_ip",         opt_str(&self.src_ip));
        map.insert("dst_ip",         opt_str(&self.dst_ip));
        map.insert("flow_id",        opt_str(&self.flow_id));
        map.insert("detection_type", self.detection_type.into());
        map.insert("severity",       self.severity.as_str().into());
        map.insert("reason",         self.reason.clone().into());

        for (k, v) in &self.extras {
            map.insert(k, v.clone());
        }

        serde_json::to_string(&map).unwrap_or_else(|_| "{}".into())
    }

    /// Format as a human-readable line (with optional ANSI colour).
    fn to_human_line(&self, colour: bool) -> String {
        let sev   = self.severity;
        let reset = if colour { "\x1b[0m" } else { "" };
        let col   = if colour { sev.ansi() } else { "" };
        let dim   = if colour { "\x1b[2m" } else { "" };

        let src = self.src_ip.as_deref().unwrap_or("-");
        let dst = self.dst_ip.as_deref().unwrap_or("-");
        let fid = self.flow_id.as_deref().unwrap_or("-");

        let mut line = format!(
            "{dim}{ts}{reset} {col}{sev:>8}{reset} {dt:>12} \
             {src:>15} → {dst:<15}  {reason}",
            ts     = self.timestamp,
            sev    = sev.as_str().to_uppercase(),
            dt     = self.detection_type,
            reason = self.reason,
        );

        // Print the flow_id on the same line only if it adds information
        // beyond just "src → dst".
        if fid != "-" && fid != format!("{src}->{dst}") {
            line.push_str(&format!("  {dim}[{fid}]{reset}"));
        }

        // Append a compact summary of key extras.
        let notable: Vec<String> = self.extras.iter()
            .filter(|(k, _)| matches!(
                **k,
                "rule_id" | "anomaly_kind" | "score" | "verdict" |
                "action_kind" | "trigger" | "matched_on" | "factors"
            ))
            .map(|(k, v)| format!("{k}={}", compact_json(v)))
            .collect();

        if !notable.is_empty() {
            line.push_str(&format!("  {dim}({}){reset}", notable.join(" ")));
        }

        line
    }
}

fn opt_str(s: &Option<String>) -> serde_json::Value {
    match s {
        Some(v) => v.clone().into(),
        None    => serde_json::Value::Null,
    }
}

fn compact_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) => {
            let items: Vec<String> = a.iter().map(compact_json).collect();
            format!("[{}]", items.join(","))
        }
        other => other.to_string(),
    }
}

// ─────────────────────────────────────────────────────────────────────────
// File sink with rotation
// ─────────────────────────────────────────────────────────────────────────

struct FileSink {
    writer:    BufWriter<File>,
    path:      PathBuf,
    bytes:     u64,
    max_bytes: u64,  // 0 = rotation disabled
}

impl FileSink {
    fn open(path: &Path, max_mb: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("cannot open log file {path:?}"))?;

        let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);

        Ok(Self {
            writer:    BufWriter::new(file),
            path:      path.to_owned(),
            bytes,
            max_bytes: max_mb * 1024 * 1024,
        })
    }

    fn write_line(&mut self, line: &str) {
        if self.max_bytes > 0 && self.bytes >= self.max_bytes {
            if let Err(e) = self.rotate() {
                // On rotation failure continue writing to the current file;
                // a warning was already printed to stderr inside rotate().
                let _ = e;
            }
        }

        let bytes = line.as_bytes();
        if self.writer.write_all(bytes).is_ok()
            && self.writer.write_all(b"\n").is_ok()
        {
            self.bytes += bytes.len() as u64 + 1;
        }
        let _ = self.writer.flush();
    }

    /// Shift existing backups and start a fresh log file.
    ///
    /// Keeps at most 3 backups: `.log.1`, `.log.2`, `.log.3`.
    fn rotate(&mut self) -> Result<()> {
        // Flush and drop the current writer by replacing it with a dummy.
        let _ = self.writer.flush();

        // Shift backups: .log.3 deleted, .2→.3, .1→.2, .log→.1
        for i in (1..=2u8).rev() {
            let from = rotated_path(&self.path, i);
            let to   = rotated_path(&self.path, i + 1);
            if from.exists() {
                let _ = std::fs::rename(&from, &to);
            }
        }
        let backup = rotated_path(&self.path, 1);
        std::fs::rename(&self.path, &backup)
            .with_context(|| format!("log rotation: cannot rename {:?}", self.path))?;

        let new_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .with_context(|| format!("log rotation: cannot create {:?}", self.path))?;

        self.writer = BufWriter::new(new_file);
        self.bytes  = 0;

        eprintln!(
            "sentinel-gate: log rotated → {:?} (backup: {:?})",
            self.path, backup,
        );
        Ok(())
    }
}

fn rotated_path(base: &Path, n: u8) -> PathBuf {
    let mut p = base.as_os_str().to_owned();
    p.push(format!(".{n}"));
    PathBuf::from(p)
}

// ─────────────────────────────────────────────────────────────────────────
// Telemetry logger (global singleton)
// ─────────────────────────────────────────────────────────────────────────

struct TelemetryLogger {
    format:       LogFormat,
    min_severity: Severity,
    colour:       bool,
    file_sink:    Option<Mutex<FileSink>>,
}

impl TelemetryLogger {
    fn emit(&self, event: TelemetryEvent) {
        if event.severity < self.min_severity {
            return;
        }

        match self.format {
            LogFormat::Json => {
                println!("{}", event.to_json_line());
            }
            LogFormat::Human => {
                println!("{}", event.to_human_line(self.colour));
            }
        }

        if let Some(sink) = &self.file_sink {
            if let Ok(mut s) = sink.lock() {
                s.write_line(&event.to_json_line());
            }
        }
    }
}

static LOGGER: OnceLock<TelemetryLogger> = OnceLock::new();

#[inline]
fn logger() -> &'static TelemetryLogger {
    LOGGER.get().expect("logger::init() was not called")
}

// ─────────────────────────────────────────────────────────────────────────
// Public init
// ─────────────────────────────────────────────────────────────────────────

/// Initialise the telemetry system.
///
/// Must be called exactly once before any `log_*` function.
/// Panics if called more than once.
///
/// Also sets up the `tracing` subscriber for internal operational logs
/// (`debug!`, `info!`, `warn!`, `error!` from all modules).  The subscriber
/// format mirrors the `config.format` setting:
/// - `LogFormat::Json`  → JSON lines on stderr
/// - `LogFormat::Human` → pretty lines on stderr
pub fn init(config: TelemetryConfig) -> Result<()> {
    // ── Internal tracing subscriber ───────────────────────────────────────
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&config.tracing_level));

    match config.format {
        LogFormat::Json => {
            fmt()
                .json()
                .with_env_filter(filter)
                .with_target(false)
                .with_current_span(false)
                .with_writer(std::io::stderr)
                .init();
        }
        LogFormat::Human => {
            fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_writer(std::io::stderr)
                .init();
        }
    }

    // ── File sink ─────────────────────────────────────────────────────────
    let file_sink = config
        .log_file
        .as_deref()
        .map(|p| FileSink::open(p, config.rotate_mb).map(Mutex::new))
        .transpose()
        .context("failed to open log file")?;

    // ── Assemble logger ───────────────────────────────────────────────────
    let colour = config.format == LogFormat::Human
        && std::io::stdout().is_terminal();

    let tl = TelemetryLogger {
        format:       config.format.clone(),
        min_severity: config.min_severity,
        colour,
        file_sink,
    };

    LOGGER.set(tl).map_err(|_| anyhow::anyhow!("logger::init() called twice"))?;

    // Emit a startup event so every log file has a clear beginning.
    logger().emit(system_event("daemon_start", "sentinel-gate telemetry online"));

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────
// Public log_* functions
// ─────────────────────────────────────────────────────────────────────────

/// Emit a telemetry event for a signature rule match.
pub fn log_alert(alert: &SignatureAlert) {
    if matches!(alert.verdict, SigVerdict::Allowed) {
        return;
    }

    let severity = match alert.verdict {
        SigVerdict::Malicious  => Severity::Critical,
        SigVerdict::Suspicious => Severity::Medium,
        SigVerdict::Allowed    => return,
    };

    let flow_id = make_flow_id(
        alert.protocol.as_str(),
        Some(&alert.src_ip),
        alert.src_port,
        Some(&alert.dst_ip),
        alert.dst_port,
    );

    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("rule_id",     alert.rule_id.clone().into());
    extras.insert("rule_name",   alert.rule_name.clone().into());
    extras.insert("verdict",     alert.verdict.to_string().into());
    extras.insert("src_port",    alert.src_port.into());
    extras.insert("dst_port",    alert.dst_port.into());
    extras.insert("protocol",    alert.protocol.clone().into());
    extras.insert("tags",        serde_json::to_value(&alert.tags).unwrap_or_default());
    extras.insert("matched_on",  serde_json::to_value(&alert.matched_on).unwrap_or_default());
    extras.insert("description", alert.description.clone().into());

    logger().emit(TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         Some(alert.src_ip.clone()),
        dst_ip:         Some(alert.dst_ip.clone()),
        flow_id:        Some(flow_id),
        detection_type: "signature",
        severity,
        reason:         alert.rule_name.clone(),
        extras,
    });
}

/// Emit a telemetry event for a behavioural anomaly.
pub fn log_anomaly(alert: &AnomalyAlert) {
    let severity = Severity::from_str(alert.severity);

    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("anomaly_kind", format!("{:?}", alert.kind).into());
    extras.insert("score",        alert.score.into());
    extras.insert("factors",      serde_json::to_value(&alert.factors).unwrap_or_default());

    logger().emit(TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         Some(alert.src_ip.clone()),
        dst_ip:         None,
        flow_id:        Some(format!("ip:{}", alert.src_ip)),
        detection_type: "anomaly",
        severity,
        reason:         alert.detail.clone(),
        extras,
    });
}

/// Emit a telemetry event for a packet with a suspicious or drop verdict.
///
/// Normal (`Pass`) packets are only emitted at `tracing::debug!` level and
/// do not generate telemetry events to avoid flooding the stream.
pub fn log_packet(meta: &PacketMeta) {
    let v = meta.verdict();

    let severity = match v {
        Verdict::Pass          => {
            tracing::debug!(
                src = %meta.src_addr(), dst = %meta.dst_addr(),
                proto = meta.protocol_name(), len = meta.packet_length,
                "rx",
            );
            return; // no telemetry for normal packets
        }
        Verdict::Suspicious           => Severity::Medium,
        Verdict::DropBadLen
        | Verdict::DropBogon
        | Verdict::DropBadFlags       => Severity::High,
        Verdict::DropBlocklist
        | Verdict::DropLand
        | Verdict::DropFragTiny       => Severity::Critical,
    };

    let src = meta.src_addr().to_string();
    let dst = meta.dst_addr().to_string();
    let flow_id = make_flow_id(
        meta.protocol_name(),
        Some(&src),
        meta.src_port,
        Some(&dst),
        meta.dst_port,
    );

    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("verdict",    v.description().into());
    extras.insert("protocol",   meta.protocol_name().into());
    extras.insert("src_port",   meta.src_port.into());
    extras.insert("dst_port",   meta.dst_port.into());
    extras.insert("pkt_len",    meta.packet_length.into());
    extras.insert("ttl",        meta.ttl.into());
    extras.insert("tcp_flags",  meta.flags_str().into());
    extras.insert("ip_flags",   meta.ip_flags_str().into());
    extras.insert("fragmented", meta.is_fragmented().into());
    extras.insert("frag_offset", meta.frag_offset.into());
    extras.insert("cksum_ok",   meta.has_valid_checksum().into());
    extras.insert("ts_ns",      meta.timestamp_ns.into());

    logger().emit(TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         Some(src),
        dst_ip:         Some(dst),
        flow_id:        Some(flow_id),
        detection_type: "packet",
        severity,
        reason:         v.description().to_string(),
        extras,
    });
}

/// Emit a telemetry event for a completed or expired flow.
pub fn log_flow(summary: &FlowSummary) {
    let severity = if summary.dropped_packets > 0 {
        Severity::High
    } else if summary.suspicious_packets > 0 {
        Severity::Medium
    } else {
        Severity::Info
    };

    // FlowSummary.src is "ip:port"; split for structured fields.
    let (src_ip, dst_ip) = split_addr_port(&summary.src, &summary.dst);

    let flow_id = format!(
        "{}:{}->{}", summary.protocol, summary.src, summary.dst,
    );

    let reason = format!(
        "flow {} — {} pkts {:.1}pps {:.0}Bps",
        summary.reason, summary.packet_count, summary.pps, summary.bps,
    );

    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("end_reason",         summary.reason.into());
    extras.insert("protocol",           summary.protocol.into());
    extras.insert("packets",            summary.packet_count.into());
    extras.insert("bytes",              summary.byte_count.into());
    extras.insert("duration_secs",      serde_json::json!(summary.duration_secs));
    extras.insert("pps",                serde_json::json!(summary.pps));
    extras.insert("bps",                serde_json::json!(summary.bps));
    extras.insert("tcp_flags",          summary.tcp_flags.clone().into());
    extras.insert("suspicious_packets", summary.suspicious_packets.into());
    extras.insert("dropped_packets",    summary.dropped_packets.into());
    extras.insert("completed",          summary.completed.into());

    logger().emit(TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         Some(src_ip),
        dst_ip:         Some(dst_ip),
        flow_id:        Some(flow_id),
        detection_type: "flow",
        severity,
        reason,
        extras,
    });
}

/// Emit a telemetry event for a response engine action.
///
/// `LogOnly` actions do not produce telemetry events (they have no effect
/// beyond what the detection engines already logged).
pub fn log_response(outcome: &ResponseOutcome) {
    if matches!(outcome.action, ActionTaken::LogOnly) {
        return;
    }

    let severity = match &outcome.action {
        ActionTaken::IpBannedPermanently    => Severity::Critical,
        ActionTaken::IpBanned { .. }        => Severity::High,
        ActionTaken::FlowBlocked { .. }     => Severity::High,
        ActionTaken::NftError { .. }        => Severity::High,
        ActionTaken::Alerted                => Severity::Medium,
        ActionTaken::AlreadyBanned { .. }   => Severity::Low,
        ActionTaken::NftUnavailable         => Severity::Low,
        ActionTaken::DryRun { .. }          => Severity::Info,
        ActionTaken::LogOnly                => return,
    };

    let action_kind: &'static str = match &outcome.action {
        ActionTaken::LogOnly              => "log_only",
        ActionTaken::Alerted              => "alerted",
        ActionTaken::FlowBlocked { .. }   => "flow_blocked",
        ActionTaken::IpBanned { .. }      => "ip_banned",
        ActionTaken::IpBannedPermanently  => "ip_banned_permanently",
        ActionTaken::AlreadyBanned { .. } => "already_banned",
        ActionTaken::NftUnavailable       => "nft_unavailable",
        ActionTaken::NftError { .. }      => "nft_error",
        ActionTaken::DryRun { .. }        => "dry_run",
    };

    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("action_kind", action_kind.into());
    extras.insert("trigger",     outcome.trigger.clone().into());

    match &outcome.action {
        ActionTaken::IpBanned      { duration_secs } |
        ActionTaken::FlowBlocked   { duration_secs } => {
            extras.insert("duration_secs", (*duration_secs).into());
        }
        ActionTaken::AlreadyBanned { expires_in_secs } => {
            extras.insert("expires_in_secs", (*expires_in_secs).into());
        }
        ActionTaken::NftError { error } => {
            extras.insert("nft_error", error.clone().into());
        }
        ActionTaken::DryRun { intended } => {
            extras.insert("intended_action", intended.clone().into());
        }
        _ => {}
    }

    logger().emit(TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         Some(outcome.src_ip.clone()),
        dst_ip:         None,
        flow_id:        None,
        detection_type: "response",
        severity,
        reason:         outcome.detail.clone(),
        extras,
    });
}

// ─────────────────────────────────────────────────────────────────────────
// System events
// ─────────────────────────────────────────────────────────────────────────

/// Emit a daemon lifecycle event (start, stop, config change, etc.).
pub fn log_system(reason: &str) {
    logger().emit(system_event("daemon", reason));
}

fn system_event(subtype: &str, reason: &str) -> TelemetryEvent {
    let mut extras: IndexMap<&'static str, serde_json::Value> = IndexMap::new();
    extras.insert("subtype", subtype.to_owned().into());

    TelemetryEvent {
        timestamp:      now_rfc3339(),
        src_ip:         None,
        dst_ip:         None,
        flow_id:        None,
        detection_type: "system",
        severity:       Severity::Info,
        reason:         reason.to_owned(),
        extras,
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

/// Build a canonical flow identifier: `"<proto>:<src_ip>:<src_port>-><dst_ip>:<dst_port>"`.
fn make_flow_id(
    proto:    &str,
    src_ip:   Option<&str>,
    src_port: u16,
    dst_ip:   Option<&str>,
    dst_port: u16,
) -> String {
    format!(
        "{}:{}:{}-{}:{}",
        proto.to_lowercase(),
        src_ip.unwrap_or("-"),
        src_port,
        dst_ip.unwrap_or("-"),
        dst_port,
    )
}

/// Split `"ip:port"` strings from `FlowSummary` into separate IP/port parts.
/// Returns `(src_ip, dst_ip)` with the port stripped.
fn split_addr_port(src: &str, dst: &str) -> (String, String) {
    fn ip_only(s: &str) -> String {
        // Handle both "1.2.3.4:port" and bare "1.2.3.4"
        match s.rsplit_once(':') {
            Some((ip, _port)) => ip.to_owned(),
            None              => s.to_owned(),
        }
    }
    (ip_only(src), ip_only(dst))
}

/// Format the current wall-clock time as an RFC 3339 / ISO 8601 timestamp
/// with millisecond precision, e.g. `"2024-01-15T10:23:45.123Z"`.
///
/// Uses the Howard Hinnant algorithm for Gregorian calendar conversion —
/// no external crate required.
pub fn now_rfc3339() -> String {
    let dur  = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let ms   = dur.subsec_millis();

    let time_s = secs % 86_400;
    let h      = time_s / 3_600;
    let m      = (time_s % 3_600) / 60;
    let s      = time_s % 60;

    // Days since the Unix epoch.
    let days = secs / 86_400;

    // Howard Hinnant's civil-from-days algorithm (public domain).
    let z   = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;                // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y   = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);  // [0, 365]
    let mp  = (5 * doy + 2) / 153;                       // [0, 11]
    let d   = doy - (153 * mp + 2) / 5 + 1;             // [1, 31]
    let mo  = if mp < 10 { mp + 3 } else { mp - 9 };    // [1, 12]
    let y   = if mo <= 2 { y + 1 } else { y };

    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

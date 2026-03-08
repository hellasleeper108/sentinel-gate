/// sentinel — CLI front-end for the sentinel-gate daemon.
///
/// # Commands
///
/// | Command                        | Action                                      |
/// |-------------------------------|---------------------------------------------|
/// | `sentinel start [ARGS…]`      | Launch `sentinel-gate` (exec-replace)       |
/// | `sentinel stop`               | Send Stop command via Unix socket           |
/// | `sentinel status`             | Print daemon statistics                     |
/// | `sentinel rules reload`       | Hot-reload signature rules in-place         |
/// | `sentinel interface attach`   | Attempt live interface re-attachment        |
///
/// All socket commands connect to `/run/sentinel-gate/control.sock`.

// This binary does not use the crate library; it re-implements the minimal
// IPC types needed so it compiles without aya/BPF dependencies.

use std::{
    os::unix::process::CommandExt,
    path::PathBuf,
    process,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

// ─────────────────────────────────────────────────────────────────────────
// Minimal IPC types (mirrored from control.rs, no aya dependency)
// ─────────────────────────────────────────────────────────────────────────

const SOCKET_PATH: &str = "/run/sentinel-gate/control.sock";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Serialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ControlCmd {
    Status,
    Stop,
    RulesReload,
    InterfaceAttach { interface: String, mode: String },
}

#[derive(Debug, Deserialize)]
struct ControlResp {
    ok:    bool,
    data:  Option<serde_json::Value>,
    error: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────
// CLI definition
// ─────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name    = "sentinel",
    version,
    about   = "Control interface for the sentinel-gate daemon",
    long_about = "\
Manage a running sentinel-gate daemon or launch a new one.\n\
\n\
Examples:\n\
  sentinel start -i eth0\n\
  sentinel status\n\
  sentinel rules reload\n\
  sentinel stop"
)]
struct Cli {
    /// Path to the control socket
    #[arg(long, default_value = SOCKET_PATH, global = true, value_name = "PATH")]
    socket: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Launch the sentinel-gate daemon (replaces current process)
    Start(StartArgs),

    /// Gracefully stop the running daemon
    Stop,

    /// Show daemon statistics and health
    Status,

    /// Manage signature rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Manage network interfaces
    Interface {
        #[command(subcommand)]
        action: InterfaceAction,
    },
}

#[derive(Args, Debug)]
struct StartArgs {
    /// Network interface to attach the XDP program to
    #[arg(short, long, default_value = "eth0")]
    interface: String,

    /// Path to the compiled eBPF object file
    #[arg(short, long, default_value = "ebpf/xdp_filter.o")]
    bpf_object: PathBuf,

    /// Path to the JSON signature rules file
    #[arg(short, long, default_value = "rules/signatures.json")]
    signatures: PathBuf,

    /// XDP attachment mode: skb | native | hw
    #[arg(short, long, default_value = "skb")]
    mode: String,

    /// Minimum tracing level: trace | debug | info | warn | error
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Telemetry output format: human | json
    #[arg(long, default_value = "human")]
    log_format: String,

    /// Write telemetry events as JSONL to this file
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Rotate log file after N megabytes (0 = off)
    #[arg(long, default_value_t = 100)]
    log_rotate_mb: u64,

    /// Minimum severity: info | low | medium | high | critical
    #[arg(long, default_value = "info")]
    log_min_severity: String,

    /// Block source IP at kernel level (repeatable)
    #[arg(long, value_name = "IP")]
    block_ip: Vec<String>,

    /// Sleep between empty ring-buffer polls (microseconds)
    #[arg(long, default_value_t = 500)]
    poll_sleep_us: u64,

    /// mpsc channel capacity (packets)
    #[arg(long, default_value_t = 4_096)]
    channel_capacity: usize,

    /// Log stats every N packets (0 = disabled)
    #[arg(long, default_value_t = 100_000)]
    stats_every: u64,

    /// Evict flows idle for longer than N seconds
    #[arg(long, default_value_t = 60)]
    flow_ttl: u64,

    /// Maximum concurrent tracked flows
    #[arg(long, default_value_t = 65_536)]
    max_flows: usize,

    /// How often the flow reaper runs (seconds)
    #[arg(long, default_value_t = 10)]
    reap_interval: u64,

    /// Action for SUSPICIOUS alerts: log-only | alert | block-flow | temp-ban | perm-ban
    #[arg(long, default_value = "log-only")]
    response_suspicious: String,

    /// Action for MALICIOUS alerts: log-only | alert | block-flow | temp-ban | perm-ban
    #[arg(long, default_value = "temp-ban")]
    response_malicious: String,

    /// Duration of temporary bans (seconds)
    #[arg(long, default_value_t = 600)]
    ban_duration: u64,

    /// nftables table name
    #[arg(long, default_value = "sentinel_gate")]
    nft_table: String,

    /// Dry-run response engine (no actual nftables changes)
    #[arg(long)]
    response_dry_run: bool,
}

#[derive(Subcommand, Debug)]
enum RulesAction {
    /// Hot-reload signature rules without restarting
    Reload,
}

#[derive(Subcommand, Debug)]
enum InterfaceAction {
    /// Attach (or re-attach) the XDP program to an interface
    Attach {
        /// Target network interface
        #[arg(short, long)]
        interface: String,

        /// XDP mode: skb | native | hw
        #[arg(short, long, default_value = "skb")]
        mode: String,
    },
}

// ─────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Start(args) => cmd_start(args),
        Command::Stop       => cmd_socket(cli.socket, ControlCmd::Stop).await,
        Command::Status     => cmd_status(cli.socket).await,
        Command::Rules { action: RulesAction::Reload } => {
            cmd_socket(cli.socket, ControlCmd::RulesReload).await
        }
        Command::Interface { action: InterfaceAction::Attach { interface, mode } } => {
            cmd_socket(cli.socket, ControlCmd::InterfaceAttach { interface, mode }).await
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Command implementations
// ─────────────────────────────────────────────────────────────────────────

/// `sentinel start` — exec-replace into `sentinel-gate`.
///
/// This never returns on success; on failure it prints the error and exits 1.
fn cmd_start(args: StartArgs) -> Result<()> {
    // Locate sentinel-gate: same directory as this binary, then PATH.
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sentinel-gate")))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("sentinel-gate"));

    let mut cmd = process::Command::new(&exe);

    cmd.args(["--interface",    &args.interface])
       .args(["--bpf-object",  &args.bpf_object.to_string_lossy()])
       .args(["--signatures",  &args.signatures.to_string_lossy()])
       .args(["--mode",        &args.mode])
       .args(["--log-level",   &args.log_level])
       .args(["--log-format",  &args.log_format])
       .args(["--log-rotate-mb",       &args.log_rotate_mb.to_string()])
       .args(["--log-min-severity",    &args.log_min_severity])
       .args(["--poll-sleep-us",       &args.poll_sleep_us.to_string()])
       .args(["--channel-capacity",    &args.channel_capacity.to_string()])
       .args(["--stats-every",         &args.stats_every.to_string()])
       .args(["--flow-ttl",            &args.flow_ttl.to_string()])
       .args(["--max-flows",           &args.max_flows.to_string()])
       .args(["--reap-interval",       &args.reap_interval.to_string()])
       .args(["--response-suspicious", &args.response_suspicious])
       .args(["--response-malicious",  &args.response_malicious])
       .args(["--ban-duration",        &args.ban_duration.to_string()])
       .args(["--nft-table",           &args.nft_table]);

    if let Some(log_file) = &args.log_file {
        cmd.args(["--log-file", &log_file.to_string_lossy()]);
    }
    for ip in &args.block_ip {
        cmd.args(["--block-ip", ip]);
    }
    if args.response_dry_run {
        cmd.arg("--response-dry-run");
    }

    // exec() replaces this process; on success it never returns.
    let err = cmd.exec();
    Err(anyhow::anyhow!("failed to exec {:?}: {}", exe, err))
}

/// `sentinel status` — pretty-print daemon statistics.
async fn cmd_status(socket: PathBuf) -> Result<()> {
    let resp = send_cmd(socket, ControlCmd::Status).await?;
    if !resp.ok {
        let msg = resp.error.as_deref().unwrap_or("unknown error");
        eprintln!("error: {msg}");
        process::exit(1);
    }

    match resp.data {
        None => println!("(no data)"),
        Some(data) => {
            let interface   = str_field(&data, "interface");
            let mode        = str_field(&data, "mode");
            let rules_path  = str_field(&data, "rules_path");
            let uptime_secs = data["uptime_secs"].as_u64().unwrap_or(0);
            let packets     = data["packets_total"].as_u64().unwrap_or(0);
            let sig_alerts  = data["sig_alerts"].as_u64().unwrap_or(0);
            let anomalies   = data["anomalies"].as_u64().unwrap_or(0);
            let responses   = data["responses"].as_u64().unwrap_or(0);

            let (h, m, s) = hms(uptime_secs);
            println!("sentinel-gate status");
            println!("  interface : {interface}  ({mode} mode)");
            println!("  rules     : {rules_path}");
            println!("  uptime    : {h:02}h {m:02}m {s:02}s");
            println!("  packets   : {packets}");
            println!("  alerts    : sig={sig_alerts}  anomaly={anomalies}  responses={responses}");
        }
    }

    Ok(())
}

/// Generic socket command — send, print result, exit non-zero on error.
async fn cmd_socket(socket: PathBuf, cmd: ControlCmd) -> Result<()> {
    let resp = send_cmd(socket, cmd).await?;
    if resp.ok {
        if let Some(data) = resp.data {
            if let Some(msg) = data.get("message").and_then(|v| v.as_str()) {
                println!("{msg}");
            } else {
                println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
            }
        }
    } else {
        let msg = resp.error.as_deref().unwrap_or("unknown error");
        eprintln!("error: {msg}");
        process::exit(1);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────
// IPC helpers
// ─────────────────────────────────────────────────────────────────────────

async fn send_cmd(socket: PathBuf, cmd: ControlCmd) -> Result<ControlResp> {
    let stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(&socket))
        .await
        .with_context(|| format!("timeout connecting to {:?}", socket))?
        .with_context(|| {
            format!("cannot connect to {:?} — is sentinel-gate running?", socket)
        })?;

    let (read_half, mut write_half) = stream.into_split();

    let mut payload = serde_json::to_string(&cmd).context("serialize command")?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await.context("write command")?;

    let mut reader = BufReader::new(read_half);
    let mut line   = String::new();
    reader.read_line(&mut line).await.context("read response")?;

    serde_json::from_str::<ControlResp>(line.trim_end()).context("parse response")
}

// ─────────────────────────────────────────────────────────────────────────
// Formatting helpers
// ─────────────────────────────────────────────────────────────────────────

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|f| f.as_str()).unwrap_or("-")
}

fn hms(total_secs: u64) -> (u64, u64, u64) {
    (total_secs / 3600, (total_secs % 3600) / 60, total_secs % 60)
}

/// control.rs — Unix domain socket control server and shared stats.
///
/// # IPC protocol
///
/// The daemon listens on `/run/sentinel-gate/control.sock`.  Each connection
/// carries exactly one request/response pair:
///
/// ```text
/// client → server:  <JSON>\n       (ControlCmd)
/// server → client:  <JSON>\n       (ControlResp)
/// connection closed by server
/// ```
///
/// All JSON is newline-delimited (one object per line).
///
/// # Shutdown
///
/// `ControlServer` holds the sender half of a `watch::channel<bool>`.  When
/// the `Stop` command is received the sender broadcasts `true`; `main()` reads
/// the receiver inside `tokio::select!` and initiates graceful shutdown.

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Instant,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::watch,
};
use tracing::{debug, error, info, warn};

use crate::signature_engine::SignatureEngine;

// ─────────────────────────────────────────────────────────────────────────
// Public constants
// ─────────────────────────────────────────────────────────────────────────

pub const SOCKET_PATH: &str = "/run/sentinel-gate/control.sock";

// ─────────────────────────────────────────────────────────────────────────
// Shared statistics (updated by processor_loop, read by status handler)
// ─────────────────────────────────────────────────────────────────────────

/// Counters shared between the processor task and the control server.
/// All fields use `Ordering::Relaxed` — approximate real-time stats,
/// not used for synchronisation.
pub struct SharedStats {
    pub started_at:     Instant,
    pub interface:      String,
    pub mode:           String,
    pub rules_path:     PathBuf,
    pub packets_total:  AtomicU64,
    pub sig_alerts:     AtomicU64,
    pub anomalies:      AtomicU64,
    pub responses:      AtomicU64,
}

impl SharedStats {
    pub fn new(interface: String, mode: String, rules_path: PathBuf) -> Self {
        Self {
            started_at:    Instant::now(),
            interface,
            mode,
            rules_path,
            packets_total: AtomicU64::new(0),
            sig_alerts:    AtomicU64::new(0),
            anomalies:     AtomicU64::new(0),
            responses:     AtomicU64::new(0),
        }
    }

    pub fn inc_packets(&self)   { self.packets_total.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_sig_alerts(&self) { self.sig_alerts.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_anomalies(&self)  { self.anomalies.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_responses(&self)  { self.responses.fetch_add(1, Ordering::Relaxed); }
}

// ─────────────────────────────────────────────────────────────────────────
// IPC message types
// ─────────────────────────────────────────────────────────────────────────

/// Commands the CLI sends to the daemon.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlCmd {
    Status,
    Stop,
    RulesReload,
    InterfaceAttach { interface: String, mode: String },
}

/// Response the daemon sends back for every command.
#[derive(Debug, Serialize, Deserialize)]
pub struct ControlResp {
    pub ok:    bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data:  Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ControlResp {
    fn ok(data: serde_json::Value) -> Self {
        Self { ok: true, data: Some(data), error: None }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self { ok: false, data: None, error: Some(msg.into()) }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Control server
// ─────────────────────────────────────────────────────────────────────────

pub struct ControlServer {
    socket_path:    PathBuf,
    stats:          Arc<SharedStats>,
    sig_engine:     Arc<RwLock<SignatureEngine>>,
    shutdown_tx:    watch::Sender<bool>,
}

impl ControlServer {
    pub fn new(
        stats:       Arc<SharedStats>,
        sig_engine:  Arc<RwLock<SignatureEngine>>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            socket_path: PathBuf::from(SOCKET_PATH),
            stats,
            sig_engine,
            shutdown_tx,
        }
    }

    /// Bind the Unix socket and accept connections until the process exits.
    pub async fn run(self) -> Result<()> {
        // Ensure the socket directory exists.
        if let Some(dir) = self.socket_path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("create socket dir {:?}", dir))?;
        }

        // Remove stale socket from a previous run.
        let _ = std::fs::remove_file(&self.socket_path);

        let listener = UnixListener::bind(&self.socket_path)
            .with_context(|| format!("bind {:?}", self.socket_path))?;

        info!(socket = %self.socket_path.display(), "control socket listening");

        let server = Arc::new(self);

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let srv = Arc::clone(&server);
                    tokio::spawn(async move {
                        if let Err(e) = srv.handle_connection(stream).await {
                            warn!(error = %e, "control connection error");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "control socket accept error");
                }
            }
        }
    }

    async fn handle_connection(&self, stream: UnixStream) -> Result<()> {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line   = String::new();

        reader.read_line(&mut line).await.context("read command")?;
        let line = line.trim_end();

        debug!(raw = line, "control command received");

        let resp = match serde_json::from_str::<ControlCmd>(line) {
            Ok(cmd)  => self.dispatch(cmd).await,
            Err(e)   => ControlResp::err(format!("invalid command JSON: {e}")),
        };

        let mut encoded = serde_json::to_string(&resp).unwrap_or_default();
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await.context("write response")?;

        Ok(())
    }

    async fn dispatch(&self, cmd: ControlCmd) -> ControlResp {
        match cmd {
            ControlCmd::Status => self.cmd_status(),
            ControlCmd::Stop   => self.cmd_stop(),
            ControlCmd::RulesReload => self.cmd_rules_reload().await,
            ControlCmd::InterfaceAttach { interface, mode } => {
                self.cmd_interface_attach(interface, mode)
            }
        }
    }

    // ── Command handlers ─────────────────────────────────────────────────

    fn cmd_status(&self) -> ControlResp {
        let uptime_secs = self.stats.started_at.elapsed().as_secs();
        ControlResp::ok(serde_json::json!({
            "interface":     self.stats.interface,
            "mode":          self.stats.mode,
            "rules_path":    self.stats.rules_path.display().to_string(),
            "uptime_secs":   uptime_secs,
            "packets_total": self.stats.packets_total.load(Ordering::Relaxed),
            "sig_alerts":    self.stats.sig_alerts.load(Ordering::Relaxed),
            "anomalies":     self.stats.anomalies.load(Ordering::Relaxed),
            "responses":     self.stats.responses.load(Ordering::Relaxed),
        }))
    }

    fn cmd_stop(&self) -> ControlResp {
        info!("stop command received via control socket");
        let _ = self.shutdown_tx.send(true);
        ControlResp::ok(serde_json::json!({ "message": "daemon stopping" }))
    }

    async fn cmd_rules_reload(&self) -> ControlResp {
        let rules_path = self.stats.rules_path.clone();
        match SignatureEngine::load(&rules_path) {
            Ok(new_engine) => {
                let count = new_engine.rule_count();
                match self.sig_engine.write() {
                    Ok(mut guard) => {
                        *guard = new_engine;
                        info!(count, path = %rules_path.display(), "signature rules reloaded");
                        ControlResp::ok(serde_json::json!({
                            "message": "rules reloaded",
                            "rule_count": count,
                        }))
                    }
                    Err(e) => ControlResp::err(format!("lock poisoned: {e}")),
                }
            }
            Err(e) => ControlResp::err(format!("failed to load rules: {e}")),
        }
    }

    fn cmd_interface_attach(&self, interface: String, mode: String) -> ControlResp {
        // Live interface re-attachment requires root + XDP unload/reload which
        // cannot be done safely from within the running daemon without full
        // restart.  Return a clear message instead of silently doing nothing.
        warn!(
            interface, mode,
            "interface-attach received — hot re-attach is not supported; \
             restart the daemon with the new --interface and --mode flags",
        );
        ControlResp::err(
            "Hot interface re-attachment is not supported. \
             Stop the daemon and restart with --interface and --mode flags."
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Helper: connect and send a single command, return the response
// ─────────────────────────────────────────────────────────────────────────

/// Send one `ControlCmd` to a running daemon and return the parsed response.
/// Used by the `sentinel` CLI binary.
pub async fn send_command(cmd: &ControlCmd) -> Result<ControlResp>
where
    ControlCmd: Serialize,
{
    send_command_to(SOCKET_PATH, cmd).await
}

pub async fn send_command_to(socket_path: impl AsRef<Path>, cmd: &ControlCmd) -> Result<ControlResp>
where
    ControlCmd: Serialize,
{
    let stream = UnixStream::connect(socket_path.as_ref())
        .await
        .with_context(|| {
            format!(
                "cannot connect to {:?} — is sentinel-gate running?",
                socket_path.as_ref()
            )
        })?;

    let (read_half, mut write_half) = stream.into_split();

    let mut payload = serde_json::to_string(cmd).context("serialize command")?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await.context("write command")?;

    let mut reader = BufReader::new(read_half);
    let mut line   = String::new();
    reader.read_line(&mut line).await.context("read response")?;

    serde_json::from_str::<ControlResp>(line.trim_end()).context("parse response")
}

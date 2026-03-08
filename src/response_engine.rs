/// response_engine.rs — automated enforcement response to detected threats.
///
/// # Action hierarchy (ordered by enforcement strength)
///
/// ```text
/// 1. LogOnly        — no additional enforcement; detection is already logged
/// 2. Alert          — emit an additional ERROR-level tracing event for
///                     external alerting (Loki/Alertmanager, Splunk, etc.)
/// 3. BlockFlow      — nftables: drop src_ip . dst_port for a limited time
/// 4. TempIpBan      — nftables: drop all traffic from src_ip for a duration
/// 5. PermanentIpBan — nftables: add src_ip to a persistent drop set
/// ```
///
/// # nftables layout
///
/// The engine creates and owns one `inet sentinel_gate` table:
///
/// ```text
/// table inet sentinel_gate {
///
///     # Temporary IP bans (auto-expire via nftables timeout GC)
///     set banned_ips {
///         type ipv4_addr ; flags timeout ;
///     }
///
///     # Persistent IP bans (survive process restart until explicit removal)
///     set permanent_bans {
///         type ipv4_addr ;
///     }
///
///     # 5-tuple flow blocks: src_ip . dst_port (TCP or UDP)
///     set blocked_flows {
///         type ipv4_addr . inet_service ; flags timeout ;
///     }
///
///     chain input {
///         type filter hook input priority filter ; policy accept ;
///         ip saddr @banned_ips        counter drop  # temp ban
///         ip saddr @permanent_bans    counter drop  # perm ban
///         ip saddr . tcp dport @blocked_flows counter drop
///         ip saddr . udp dport @blocked_flows counter drop
///     }
/// }
/// ```
///
/// The chain is flushed and rebuilt on each startup to avoid rule
/// duplication across restarts.  Set *elements* (active bans) survive
/// the flush — nftables retains them independently of the rules.
///
/// # Deduplication
///
/// An in-process `DashMap<Ipv4Addr, Instant>` tracks active temporary bans
/// so that repeated alerts for the same IP do not generate redundant
/// `nft add element` calls while the ban is still active.  Permanent bans
/// are idempotent by nature.
///
/// # Graceful degradation
///
/// If nftables setup fails (missing binary, insufficient privileges), the
/// engine warns and sets `nft_ready = false`.  All firewall-level actions
/// then return `NftUnavailable` instead of an error, and the daemon
/// continues operating in log-only mode.
///
/// # Dry-run mode
///
/// `--response-dry-run` causes the engine to log the *intended* action
/// without executing any `nft` commands.

use crate::{
    anomaly_engine::AnomalyAlert,
    signature_engine::{SignatureAlert, Verdict as SigVerdict},
};
use anyhow::{Context, Result};
use dashmap::DashMap;
use serde::Serialize;
use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::process::Command;
use tracing::{debug, info, warn};

// ─────────────────────────────────────────────────────────────────────────
// Public action and policy types
// ─────────────────────────────────────────────────────────────────────────

/// An enforcement action the response engine can execute.
#[derive(Debug, Clone)]
pub enum Action {
    /// No additional enforcement beyond what the detection engines already log.
    LogOnly,

    /// Emit an additional `ERROR`-level structured tracing event tagged with
    /// `event_type = "response_alert"`.  Useful as a high-fidelity hook for
    /// log-based alerting pipelines without touching firewall state.
    Alert,

    /// Drop packets matching (src_ip, dst_port) for `duration` via the
    /// `blocked_flows` nftables set.
    ///
    /// For anomaly alerts that carry no specific destination port, this
    /// automatically degrades to [`Action::TempIpBan`] with the same duration.
    BlockFlow { duration: Duration },

    /// Drop all traffic from `src_ip` for `duration` via the `banned_ips`
    /// nftables timeout set.
    TempIpBan { duration: Duration },

    /// Add `src_ip` to the `permanent_bans` nftables set.
    /// The entry persists until removed with `nft delete element`.
    PermanentIpBan,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Self::LogOnly          => "log_only",
            Self::Alert            => "alert",
            Self::BlockFlow { .. } => "block_flow",
            Self::TempIpBan { .. } => "temp_ip_ban",
            Self::PermanentIpBan   => "permanent_ip_ban",
        }
    }
}

/// Maps alert verdict/severity to enforcement actions.
#[derive(Debug, Clone)]
pub struct ResponsePolicy {
    /// Action for SUSPICIOUS-verdict alerts (score 31–60, severity medium).
    pub on_suspicious: Action,
    /// Action for MALICIOUS-verdict alerts (score 61–100, severity critical/high).
    pub on_malicious:  Action,
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            on_suspicious: Action::LogOnly,
            on_malicious:  Action::TempIpBan {
                duration: Duration::from_secs(600), // 10 minutes
            },
        }
    }
}

/// Full engine configuration, normally built from CLI arguments.
#[derive(Debug, Clone)]
pub struct ResponseConfig {
    pub policy:    ResponsePolicy,
    /// nftables table name (default: `"sentinel_gate"`).
    pub nft_table: String,
    /// When true, log intended actions without executing `nft` commands.
    pub dry_run:   bool,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            policy:    ResponsePolicy::default(),
            nft_table: "sentinel_gate".to_string(),
            dry_run:   false,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Response outcome types (returned to caller for logging)
// ─────────────────────────────────────────────────────────────────────────

/// The complete result of one response engine decision.
#[derive(Debug, Clone, Serialize)]
pub struct ResponseOutcome {
    pub action:  ActionTaken,
    pub src_ip:  String,
    /// ID of the rule or anomaly kind that triggered this response,
    /// e.g. `"signature:SIG-016"` or `"anomaly:PortScan"`.
    pub trigger: String,
    pub detail:  String,
}

/// What the engine actually did (or why it did not act).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionTaken {
    LogOnly,
    Alerted,
    FlowBlocked      { duration_secs: u64 },
    IpBanned         { duration_secs: u64 },
    IpBannedPermanently,
    /// IP is already covered by an active ban; no duplicate entry was added.
    AlreadyBanned    { expires_in_secs: u64 },
    /// Action required nftables but setup has not succeeded.
    NftUnavailable,
    /// The `nft` command ran but returned a non-zero exit status.
    NftError         { error: String },
    /// Dry-run mode: shows what would have been done.
    DryRun           { intended: String },
}

// ─────────────────────────────────────────────────────────────────────────
// Engine
// ─────────────────────────────────────────────────────────────────────────

pub struct ResponseEngine {
    config:      ResponseConfig,
    /// Active temporary bans: IP → expiry `Instant`.
    active_bans: DashMap<Ipv4Addr, Instant>,
    /// Set to `true` after `setup_nftables()` succeeds.
    nft_ready:   AtomicBool,
}

impl ResponseEngine {
    pub fn new(config: ResponseConfig) -> Self {
        Self {
            config,
            active_bans: DashMap::new(),
            nft_ready:   AtomicBool::new(false),
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // nftables setup
    // ─────────────────────────────────────────────────────────────────────

    /// Create the sentinel_gate nftables table, sets, and input chain.
    ///
    /// Idempotent: safe to call on every startup even if the table already
    /// exists from a prior run.  The chain is flushed and rebuilt to prevent
    /// rule accumulation across restarts; set *elements* (active bans) are
    /// unaffected by a chain flush.
    ///
    /// On failure the engine falls back to `LogOnly` for all firewall actions.
    pub async fn setup_nftables(&self) -> Result<()> {
        let t = self.config.nft_table.as_str();

        // Create table (no-op if already present).
        nft(&["add", "table", "inet", t])
            .await
            .with_context(|| format!("nft add table inet {t}"))?;

        // Create sets — idempotent; returns Ok on "already exists".
        nft(&["add", "set", "inet", t, "banned_ips",
              "{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "}"])
            .await
            .context("nft: create banned_ips")?;

        nft(&["add", "set", "inet", t, "permanent_bans",
              "{", "type", "ipv4_addr", ";", "}"])
            .await
            .context("nft: create permanent_bans")?;

        nft(&["add", "set", "inet", t, "blocked_flows",
              "{", "type", "ipv4_addr", ".", "inet_service", ";",
              "flags", "timeout", ";", "}"])
            .await
            .context("nft: create blocked_flows")?;

        // Create input chain (idempotent).
        nft(&["add", "chain", "inet", t, "input",
              "{", "type", "filter", "hook", "input", "priority", "filter", ";",
              "policy", "accept", ";", "}"])
            .await
            .context("nft: create input chain")?;

        // Flush chain rules then re-add our four drop rules.
        // IMPORTANT: flush removes rules only, never set elements —
        // active bans in the sets are preserved.
        nft(&["flush", "chain", "inet", t, "input"])
            .await
            .context("nft: flush input chain")?;

        nft(&["add", "rule", "inet", t, "input",
              "ip", "saddr", "@banned_ips", "counter", "drop",
              "comment", "\"sentinel-gate:ip-ban\""])
            .await
            .context("nft: add banned_ips drop rule")?;

        nft(&["add", "rule", "inet", t, "input",
              "ip", "saddr", "@permanent_bans", "counter", "drop",
              "comment", "\"sentinel-gate:perm-ban\""])
            .await
            .context("nft: add permanent_bans drop rule")?;

        nft(&["add", "rule", "inet", t, "input",
              "ip", "saddr", ".", "tcp", "dport", "@blocked_flows",
              "counter", "drop",
              "comment", "\"sentinel-gate:flow-block\""])
            .await
            .context("nft: add blocked_flows/tcp drop rule")?;

        nft(&["add", "rule", "inet", t, "input",
              "ip", "saddr", ".", "udp", "dport", "@blocked_flows",
              "counter", "drop",
              "comment", "\"sentinel-gate:flow-block\""])
            .await
            .context("nft: add blocked_flows/udp drop rule")?;

        self.nft_ready.store(true, Ordering::Release);

        info!(
            table = t,
            sets  = "banned_ips, permanent_bans, blocked_flows",
            "nftables setup complete",
        );
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────
    // Public response entry points
    // ─────────────────────────────────────────────────────────────────────

    /// Evaluate and execute the response policy for a signature match.
    ///
    /// Returns `None` for `LogOnly` (caller can omit the response log line).
    pub async fn respond_to_signature(
        &self,
        alert: &SignatureAlert,
    ) -> Option<ResponseOutcome> {
        let action = match alert.verdict {
            SigVerdict::Malicious  => &self.config.policy.on_malicious,
            SigVerdict::Suspicious => &self.config.policy.on_suspicious,
            SigVerdict::Allowed    => return None,
        };

        if matches!(action, Action::LogOnly) {
            return None;
        }

        let ip = parse_ip(&alert.src_ip)?;
        let trigger = format!("signature:{}", alert.rule_id);

        Some(self.execute(ip, Some(alert.dst_port), action.clone(), trigger).await)
    }

    /// Evaluate and execute the response policy for an anomaly alert.
    ///
    /// `BlockFlow` is upgraded to `TempIpBan` because anomaly alerts are
    /// per-source-IP and carry no specific destination port.
    pub async fn respond_to_anomaly(
        &self,
        alert: &AnomalyAlert,
    ) -> Option<ResponseOutcome> {
        let action = match alert.severity {
            "critical" | "high" => &self.config.policy.on_malicious,
            _                   => &self.config.policy.on_suspicious,
        };

        if matches!(action, Action::LogOnly) {
            return None;
        }

        let ip = parse_ip(&alert.src_ip)?;
        let trigger = format!("anomaly:{:?}", alert.kind);

        // Upgrade BlockFlow → TempIpBan (no specific port available).
        let action = match action {
            Action::BlockFlow { duration } => Action::TempIpBan { duration: *duration },
            other => other.clone(),
        };

        Some(self.execute(ip, None, action, trigger).await)
    }

    // ─────────────────────────────────────────────────────────────────────
    // Core action dispatcher
    // ─────────────────────────────────────────────────────────────────────

    async fn execute(
        &self,
        ip:       Ipv4Addr,
        dst_port: Option<u16>,
        action:   Action,
        trigger:  String,
    ) -> ResponseOutcome {
        let src_ip = ip.to_string();

        let taken = match &action {
            Action::LogOnly => ActionTaken::LogOnly,

            Action::Alert => {
                tracing::error!(
                    event_type = "response_alert",
                    src_ip     = %src_ip,
                    trigger    = %trigger,
                    "RESPONSE ALERT — manual review required",
                );
                ActionTaken::Alerted
            }

            Action::BlockFlow { duration } => {
                let port = dst_port.unwrap_or(0);
                self.do_block_flow(ip, port, *duration).await
            }

            Action::TempIpBan { duration } => {
                // Avoid re-adding an element that is already active.
                if let Some(remaining) = self.ban_remaining(ip) {
                    let detail = format!(
                        "IP {ip} already banned — {remaining}s remaining"
                    );
                    return ResponseOutcome {
                        action:  ActionTaken::AlreadyBanned { expires_in_secs: remaining },
                        src_ip,
                        trigger,
                        detail,
                    };
                }
                self.do_temp_ban(ip, *duration).await
            }

            Action::PermanentIpBan => {
                self.do_perm_ban(ip).await
            }
        };

        let detail = describe(&taken, ip, dst_port);

        ResponseOutcome { action: taken, src_ip, trigger, detail }
    }

    // ─────────────────────────────────────────────────────────────────────
    // nftables operations
    // ─────────────────────────────────────────────────────────────────────

    async fn do_temp_ban(&self, ip: Ipv4Addr, duration: Duration) -> ActionTaken {
        let secs = duration.as_secs().max(1);

        if self.config.dry_run {
            debug!(ip = %ip, secs, "dry-run: would temp-ban IP");
            return ActionTaken::DryRun { intended: format!("temp_ip_ban {ip} for {secs}s") };
        }

        if !self.nft_ready.load(Ordering::Acquire) {
            return ActionTaken::NftUnavailable;
        }

        let t    = self.config.nft_table.as_str();
        let secs_str  = format!("{secs}s");
        let ip_str    = ip.to_string();

        match nft(&["add", "element", "inet", t, "banned_ips",
                    "{", &ip_str, "timeout", &secs_str, "}"]).await
        {
            Ok(()) => {
                self.active_bans.insert(ip, Instant::now() + duration);
                info!(ip = %ip, secs, "IP temp-banned via nftables");
                ActionTaken::IpBanned { duration_secs: secs }
            }
            Err(e) => {
                warn!(ip = %ip, error = %e, "nft temp-ban failed");
                ActionTaken::NftError { error: e.to_string() }
            }
        }
    }

    async fn do_block_flow(
        &self,
        ip:       Ipv4Addr,
        dst_port: u16,
        duration: Duration,
    ) -> ActionTaken {
        let secs = duration.as_secs().max(1);

        if self.config.dry_run {
            debug!(ip = %ip, dst_port, secs, "dry-run: would block flow");
            return ActionTaken::DryRun {
                intended: format!("block_flow {ip}:{dst_port} for {secs}s"),
            };
        }

        if !self.nft_ready.load(Ordering::Acquire) {
            return ActionTaken::NftUnavailable;
        }

        // No specific port → fall back to a full IP ban.
        if dst_port == 0 {
            return self.do_temp_ban(ip, duration).await;
        }

        let t        = self.config.nft_table.as_str();
        let secs_str = format!("{secs}s");
        let ip_str   = ip.to_string();
        let port_str = dst_port.to_string();

        match nft(&["add", "element", "inet", t, "blocked_flows",
                    "{", &ip_str, ".", &port_str, "timeout", &secs_str, "}"]).await
        {
            Ok(()) => {
                info!(ip = %ip, dst_port, secs, "flow blocked via nftables");
                ActionTaken::FlowBlocked { duration_secs: secs }
            }
            Err(e) => {
                warn!(ip = %ip, dst_port, error = %e, "nft flow-block failed");
                ActionTaken::NftError { error: e.to_string() }
            }
        }
    }

    async fn do_perm_ban(&self, ip: Ipv4Addr) -> ActionTaken {
        if self.config.dry_run {
            debug!(ip = %ip, "dry-run: would permanently ban IP");
            return ActionTaken::DryRun {
                intended: format!("permanent_ip_ban {ip}"),
            };
        }

        if !self.nft_ready.load(Ordering::Acquire) {
            return ActionTaken::NftUnavailable;
        }

        let t      = self.config.nft_table.as_str();
        let ip_str = ip.to_string();

        match nft(&["add", "element", "inet", t, "permanent_bans",
                    "{", &ip_str, "}"]).await
        {
            Ok(()) => {
                // Record in active_bans with a far-future expiry so temporary-ban
                // deduplication also suppresses redundant permanent-ban calls.
                self.active_bans.insert(
                    ip,
                    Instant::now() + Duration::from_secs(86_400 * 365),
                );
                info!(ip = %ip, "IP permanently banned via nftables");
                ActionTaken::IpBannedPermanently
            }
            Err(e) => {
                warn!(ip = %ip, error = %e, "nft perm-ban failed");
                ActionTaken::NftError { error: e.to_string() }
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // Ban deduplication
    // ─────────────────────────────────────────────────────────────────────

    /// Returns remaining ban seconds if `ip` is currently active in the ban
    /// table, `None` if absent or expired (lazily removed on access).
    fn ban_remaining(&self, ip: Ipv4Addr) -> Option<u64> {
        let entry  = self.active_bans.get(&ip)?;
        let expiry = *entry;
        let now    = Instant::now();

        if expiry > now {
            Some((expiry - now).as_secs())
        } else {
            drop(entry);
            self.active_bans.remove(&ip);
            None
        }
    }

    /// Remove in-process records for bans that have already expired.
    /// nftables expires its own set elements automatically — this only
    /// cleans up the in-process deduplication map.
    pub fn gc_bans(&self) {
        let now = Instant::now();
        self.active_bans.retain(|_, expiry| *expiry > now);
    }

    /// Number of IPs currently tracked as actively banned.
    pub fn active_ban_count(&self) -> usize {
        self.active_bans.len()
    }

    /// Snapshot of active temporary bans: (ip_string, expires_in_secs).
    /// Expired entries are lazily dropped.
    pub fn list_active_bans(&self) -> Vec<(String, u64)> {
        let now = Instant::now();
        self.active_bans
            .iter()
            .filter_map(|e| {
                let expiry = *e.value();
                if expiry > now {
                    Some((e.key().to_string(), (expiry - now).as_secs()))
                } else {
                    None
                }
            })
            .collect()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// nftables CLI wrapper
// ─────────────────────────────────────────────────────────────────────────

/// Run `nft <args>` and return `Ok(())` on success.
///
/// "Already exists" errors from nftables are treated as success so that
/// idempotent setup commands can be called unconditionally.
async fn nft(args: &[&str]) -> Result<()> {
    let output = Command::new("nft")
        .args(args)
        .output()
        .await
        .context("failed to execute `nft` — is nftables installed and on PATH?")?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower  = stderr.to_lowercase();

    // nftables returns non-zero for benign "already exists" conditions
    // on some kernel/nft versions.  Treat them as success.
    if lower.contains("already exists") || lower.contains("file exists") {
        return Ok(());
    }

    anyhow::bail!(
        "`nft {}` exited {}: {}",
        args.join(" "),
        output.status,
        stderr.trim(),
    )
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    s.parse::<Ipv4Addr>()
        .map_err(|e| warn!(src_ip = %s, error = %e, "response_engine: cannot parse IP"))
        .ok()
}

fn describe(taken: &ActionTaken, ip: Ipv4Addr, dst_port: Option<u16>) -> String {
    match taken {
        ActionTaken::LogOnly =>
            "no enforcement action".into(),
        ActionTaken::Alerted =>
            format!("response alert emitted for {ip}"),
        ActionTaken::FlowBlocked { duration_secs } =>
            format!("flow {ip}:{} blocked for {duration_secs}s",
                    dst_port.unwrap_or(0)),
        ActionTaken::IpBanned { duration_secs } =>
            format!("IP {ip} banned for {duration_secs}s"),
        ActionTaken::IpBannedPermanently =>
            format!("IP {ip} permanently banned"),
        ActionTaken::AlreadyBanned { expires_in_secs } =>
            format!("IP {ip} already banned — {expires_in_secs}s remaining"),
        ActionTaken::NftUnavailable =>
            "nftables unavailable — action skipped (check permissions)".into(),
        ActionTaken::NftError { error } =>
            format!("nft error: {error}"),
        ActionTaken::DryRun { intended } =>
            format!("dry-run: would execute [{intended}]"),
    }
}

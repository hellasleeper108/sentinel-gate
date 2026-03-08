/// signature_engine.rs — multi-capability rule-based packet signature matching.
///
/// # Architecture
///
/// ```text
/// rules/signatures.json
///       │
///   load()  ─────────────────────────────────────────────┐
///       │                                                 │
///       ├─► IpReputationDb  (category → HashSet<u32> + Vec<Ipv4Net>)
///       ├─► GlobalDomainList (HashSet<String>)
///       └─► Vec<CompiledRule>
///                 │
///             inspect(&PacketMeta)
///                 │
///                 ├─ Rule 1 ── try_match() ──► conditions matched? ──► Some(Vec<String>)
///                 ├─ Rule 2 ── try_match()
///                 │   ...   (first match wins)
///                 └─ Global domain blacklist fallback
///                 │
///                 └─► Option<SignatureAlert>  (None = ALLOWED)
/// ```
///
/// # Rule evaluation
///
/// All specified conditions within a rule are AND'd.
/// Within a condition that accepts a list (e.g., `dst_port`), values are OR'd.
/// `src_ip` and `src_cidr` are OR'd together as a single "source IP" condition.
///
/// # Verdict mapping
///
/// | Rule `severity` | Default `verdict`   |
/// |-----------------|---------------------|
/// | info / low      | `Suspicious`        |
/// | medium          | `Suspicious`        |
/// | high / critical | `Malicious`         |
///
/// An explicit `"verdict"` field on the rule overrides the above.

use crate::packet_parser::{PacketMeta, PROTO_ICMP, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN};
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::Path,
};
use tracing::{debug, warn};

// ─────────────────────────────────────────────────────────────────────────
// Public verdict type
// ─────────────────────────────────────────────────────────────────────────

/// The three-state verdict returned for every inspected packet.
///
/// `Allowed` is only produced by the engine as a conceptual result;
/// `inspect()` returning `None` represents `Allowed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// No rule matched — packet is allowed through.
    Allowed,
    /// A rule matched with medium-or-lower severity. Log and monitor.
    Suspicious,
    /// A rule matched with high-or-critical severity. Log, alert, consider blocking.
    Malicious,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allowed    => "ALLOWED",
            Self::Suspicious => "SUSPICIOUS",
            Self::Malicious  => "MALICIOUS",
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Severity
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Default verdict implied by this severity level.
    pub fn default_verdict(&self) -> Verdict {
        match self {
            Self::Info | Self::Low | Self::Medium => Verdict::Suspicious,
            Self::High | Self::Critical           => Verdict::Malicious,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Info     => "info",
            Self::Low      => "low",
            Self::Medium   => "medium",
            Self::High     => "high",
            Self::Critical => "critical",
        };
        f.write_str(s)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// JSON schema — what the rules file looks like on disk
// ─────────────────────────────────────────────────────────────────────────

/// Top-level structure of `rules/signatures.json`.
#[derive(Debug, Deserialize, Default)]
pub struct RulesFile {
    /// Ordered list of detection rules.
    #[serde(default)]
    pub rules: Vec<RuleDef>,

    /// Global IP reputation database.
    ///
    /// ```json
    /// "ip_reputation": {
    ///   "malicious": ["198.51.100.1", "10.0.0.0/8"],
    ///   "scanner":   ["192.0.2.0/24"]
    /// }
    /// ```
    #[serde(default)]
    pub ip_reputation: HashMap<String, Vec<String>>,

    /// Global domain blacklist. Any payload containing one of these strings
    /// (or an HTTP Host header matching them) triggers a SUSPICIOUS result
    /// even if no specific rule matches.
    #[serde(default)]
    pub domain_blacklist: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RuleDef {
    pub id:          String,
    pub name:        String,
    pub severity:    Severity,
    /// Optional explicit verdict. Overrides the severity-derived default.
    #[serde(default)]
    pub verdict:     Option<VerdictDef>,
    #[serde(default)]
    pub description: String,
    /// Free-form tags for categorisation (e.g. "c2", "exploit", "scan").
    #[serde(default)]
    pub tags:        Vec<String>,
    #[serde(rename = "match")]
    pub matcher:     MatchDef,
}

/// Explicit verdict override on a rule.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VerdictDef {
    Suspicious,
    Malicious,
}

/// All match conditions for one rule.  Every specified field must match
/// (AND logic); unspecified fields always pass.
///
/// Within list-typed fields the values are OR'd: any element is sufficient.
/// `src_ip` and `src_cidr` are OR'd together into a single "source IP" check.
#[derive(Debug, Deserialize, Default)]
pub struct MatchDef {
    // ── IP matching ──────────────────────────────────────────────────────
    /// Exact source IPv4 addresses.
    pub src_ip:   Option<Vec<String>>,
    /// Source IPv4 CIDR ranges, e.g. `"10.0.0.0/8"`.
    pub src_cidr: Option<Vec<String>>,
    /// Exact destination IPv4 addresses.
    pub dst_ip:   Option<Vec<String>>,
    /// Destination IPv4 CIDR ranges.
    pub dst_cidr: Option<Vec<String>>,

    /// Match source IP against a named reputation category from the global
    /// `ip_reputation` table in the rules file.
    pub ip_reputation: Option<String>,

    // ── Port matching ─────────────────────────────────────────────────────
    pub src_port:     Option<Vec<u16>>,
    pub dst_port:     Option<Vec<u16>>,
    /// Match against a named built-in port category:
    /// `"known_backdoor"`, `"irc"`, `"tor"`, `"crypto_mining"`, `"malware_c2"`.
    pub port_category: Option<String>,

    // ── Protocol + TCP flags ──────────────────────────────────────────────
    /// `"tcp"`, `"udp"`, or `"icmp"`.
    pub protocol:  Option<String>,
    /// Named TCP flag preset: `"SYN_ONLY"`, `"XMAS"`, `"NULL"`, `"FIN_ONLY"`,
    /// `"SYN"`, `"ACK_ONLY"`, `"RST"`.
    pub tcp_flags: Option<String>,

    // ── Payload matching ──────────────────────────────────────────────────
    /// Plain substring match against the UTF-8 decoded payload.
    /// Faster than a regex; use for fixed strings.
    pub payload_contains: Option<String>,
    /// PCRE-style regex matched against the UTF-8 decoded payload.
    pub payload_pattern:  Option<String>,

    // ── Domain matching ───────────────────────────────────────────────────
    /// Per-rule domain names to look for in the payload or HTTP Host header.
    pub domain_contains: Option<Vec<String>>,

    // ── Packet size anomaly ───────────────────────────────────────────────
    /// Trigger if `packet_length < packet_size_min`.
    pub packet_size_min: Option<u16>,
    /// Trigger if `packet_length > packet_size_max`.
    pub packet_size_max: Option<u16>,
}

// ─────────────────────────────────────────────────────────────────────────
// IPv4 CIDR (no external crate)
// ─────────────────────────────────────────────────────────────────────────

/// Minimal IPv4 network block for CIDR containment tests.
#[derive(Debug, Clone)]
struct Ipv4Net {
    /// Network address in canonical host-byte-order u32.
    network: u32,
    /// Network mask in host-byte-order u32.
    mask: u32,
    /// Original string (for `matched_on` reporting).
    display: String,
}

impl Ipv4Net {
    fn parse(s: &str) -> Result<Self> {
        let (addr_str, prefix_str) = s
            .split_once('/')
            .with_context(|| format!("invalid CIDR '{s}': missing '/'"))?;

        let addr: Ipv4Addr = addr_str
            .parse()
            .with_context(|| format!("invalid CIDR address '{addr_str}'"))?;

        let prefix: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid prefix length '{prefix_str}'"))?;

        if prefix > 32 {
            anyhow::bail!("prefix length {prefix} > 32 in '{s}'");
        }

        // Build the host-byte-order mask and network.
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !((1u32 << (32 - prefix)).wrapping_sub(1))
        };
        let network = u32::from(addr) & mask;

        Ok(Self {
            network,
            mask,
            display: s.to_owned(),
        })
    }

    /// Test whether a raw BPF IP (network-byte-order bytes read as native LE
    /// u32 on x86) falls within this network.
    #[inline]
    fn contains_raw(&self, raw_bpf_ip: u32) -> bool {
        // `u32::from_be(raw_bpf_ip)` converts to the same canonical u32 that
        // `u32::from(Ipv4Addr::from([a,b,c,d]))` produces (big-endian, MSB first).
        let host_ip = u32::from_be(raw_bpf_ip);
        (host_ip & self.mask) == self.network
    }
}

// ─────────────────────────────────────────────────────────────────────────
// IP reputation database
// ─────────────────────────────────────────────────────────────────────────

struct IpReputationDb {
    /// category name → (exact IPs in BPF form, CIDR ranges)
    categories: HashMap<String, (HashSet<u32>, Vec<Ipv4Net>)>,
}

impl IpReputationDb {
    fn build(raw: HashMap<String, Vec<String>>) -> Self {
        let mut categories: HashMap<String, (HashSet<u32>, Vec<Ipv4Net>)> =
            HashMap::with_capacity(raw.len());

        for (cat, entries) in raw {
            let (ips, cidrs) = categories.entry(cat.clone()).or_default();

            for entry in &entries {
                if entry.contains('/') {
                    match Ipv4Net::parse(entry) {
                        Ok(net) => cidrs.push(net),
                        Err(e)  => warn!("ip_reputation[{cat}]: skipping '{entry}': {e}"),
                    }
                } else {
                    match entry.parse::<Ipv4Addr>() {
                        Ok(ip) => { ips.insert(u32::from(ip).to_be()); }
                        Err(e) => warn!("ip_reputation[{cat}]: skipping '{entry}': {e}"),
                    }
                }
            }
        }

        Self { categories }
    }

    /// True if `raw_bpf_ip` belongs to `category`.
    fn has_category(&self, raw_bpf_ip: u32, category: &str) -> bool {
        match self.categories.get(category) {
            None => false,
            Some((ips, cidrs)) => {
                ips.contains(&raw_bpf_ip)
                    || cidrs.iter().any(|c| c.contains_raw(raw_bpf_ip))
            }
        }
    }

    /// Return all categories that `raw_bpf_ip` belongs to.
    fn lookup_all(&self, raw_bpf_ip: u32) -> Vec<&str> {
        self.categories
            .iter()
            .filter(|(_, (ips, cidrs))| {
                ips.contains(&raw_bpf_ip)
                    || cidrs.iter().any(|c| c.contains_raw(raw_bpf_ip))
            })
            .map(|(cat, _)| cat.as_str())
            .collect()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Built-in port categories
// ─────────────────────────────────────────────────────────────────────────

/// Map a port number to a named threat category, or `None` if benign.
fn port_category(port: u16) -> Option<&'static str> {
    match port {
        // Known RAT / backdoor listening ports
        1234 | 4444 | 4445 | 4446 | 4447 | 4448 | 5555 | 6666 | 7777 | 8888 | 9999
        | 31337 | 31338 | 31339 | 54321 => Some("known_backdoor"),

        // "Leet" / skiddie ports
        1337 | 13337 | 7331 => Some("known_backdoor"),

        // IRC (frequently used by IRC botnets)
        6660..=6669 | 6697 | 7000 | 7001 => Some("irc"),

        // Tor (SOCKS proxy, control, directory)
        9001 | 9030 | 9050 | 9051 | 9150 | 9151 => Some("tor"),

        // Crypto mining pools (Stratum protocol)
        3333 | 3334 | 4444 | 5555 | 7777 | 8332 | 8333 | 9332 | 9333 | 14444 | 18333 => {
            Some("crypto_mining")
        }

        // Known malware C2 ports from threat intel
        1604  // Citrix ICA (abused)
        | 3460 | 4465 | 5938  // TeamViewer (abused)
        | 6892 => Some("malware_c2"),

        _ => None,
    }
}

/// Human-readable description of a port category (for `matched_on`).
fn port_category_label(port: u16) -> String {
    match port_category(port) {
        Some(cat) => format!("port_category:{cat}(port:{port})"),
        None      => format!("port:{port}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Compiled rule — runtime representation
// ─────────────────────────────────────────────────────────────────────────

struct CompiledRule {
    id:          String,
    name:        String,
    verdict:     Verdict,
    severity:    Severity,
    description: String,
    tags:        Vec<String>,

    // Source IP: exact BPF-form u32 values OR CIDR ranges (both checked, either matches)
    src_ips:   Vec<u32>,
    src_cidrs: Vec<Ipv4Net>,
    // Destination IP
    dst_ips:   Vec<u32>,
    dst_cidrs: Vec<Ipv4Net>,

    // IP reputation category (against the global IpReputationDb)
    ip_reputation: Option<String>,

    // Ports
    src_ports:     Vec<u16>,
    dst_ports:     Vec<u16>,
    port_category: Option<String>,

    // Protocol + TCP flags (mask, expected_value)
    protocol:        Option<u8>,
    tcp_flags_check: Option<(u8, u8)>,

    // Payload matching
    payload_contains: Option<String>,
    payload_regex:    Option<Regex>,

    // Domain matching (per-rule)
    domain_contains: Vec<String>,

    // Size anomaly bounds
    packet_size_min: Option<u16>,
    packet_size_max: Option<u16>,
}

impl CompiledRule {
    /// Evaluate all conditions against `meta`.
    ///
    /// Returns `Some(matched_conditions)` if the rule fires, where
    /// `matched_conditions` is the human-readable list of conditions that
    /// triggered (for the `matched_on` field of the alert).
    ///
    /// Returns `None` if any required condition is not satisfied.
    fn try_match(
        &self,
        meta:  &PacketMeta,
        repdb: &IpReputationDb,
    ) -> Option<Vec<String>> {
        let mut on: Vec<String> = Vec::new();

        // ── Protocol filter ───────────────────────────────────────────────
        // Protocol is a filter, not a "matched on" condition.
        if let Some(proto) = self.protocol {
            if meta.protocol != proto {
                return None;
            }
        }

        // ── Source IP / CIDR ──────────────────────────────────────────────
        let has_src_cond = !self.src_ips.is_empty() || !self.src_cidrs.is_empty();
        if has_src_cond {
            if let Some(label) = self.match_ip(meta.src_ip, &self.src_ips, &self.src_cidrs, "src") {
                on.push(label);
            } else {
                return None;
            }
        }

        // ── Destination IP / CIDR ─────────────────────────────────────────
        let has_dst_cond = !self.dst_ips.is_empty() || !self.dst_cidrs.is_empty();
        if has_dst_cond {
            if let Some(label) = self.match_ip(meta.dst_ip, &self.dst_ips, &self.dst_cidrs, "dst") {
                on.push(label);
            } else {
                return None;
            }
        }

        // ── IP reputation ─────────────────────────────────────────────────
        if let Some(category) = &self.ip_reputation {
            if !repdb.has_category(meta.src_ip, category) {
                return None;
            }
            on.push(format!("ip_reputation:{category}"));
        }

        // ── Source ports ──────────────────────────────────────────────────
        if !self.src_ports.is_empty() {
            if !self.src_ports.contains(&meta.src_port) {
                return None;
            }
            on.push(format!("src_port:{}", meta.src_port));
        }

        // ── Destination ports ─────────────────────────────────────────────
        if !self.dst_ports.is_empty() {
            if !self.dst_ports.contains(&meta.dst_port) {
                return None;
            }
            on.push(format!("dst_port:{}", meta.dst_port));
        }

        // ── Port category ─────────────────────────────────────────────────
        if let Some(required_cat) = &self.port_category {
            let dst_cat = port_category(meta.dst_port);
            let src_cat = port_category(meta.src_port);
            let hit_port = if dst_cat.map(|c| c == required_cat.as_str()).unwrap_or(false) {
                Some(meta.dst_port)
            } else if src_cat.map(|c| c == required_cat.as_str()).unwrap_or(false) {
                Some(meta.src_port)
            } else {
                None
            };
            match hit_port {
                Some(p) => on.push(port_category_label(p)),
                None    => return None,
            }
        }

        // ── TCP flags ─────────────────────────────────────────────────────
        if let Some((mask, expected)) = self.tcp_flags_check {
            if meta.tcp_flags & mask != expected {
                return None;
            }
            on.push(format!("tcp_flags:0x{:02X}", meta.tcp_flags));
        }

        // ── Packet size anomaly ───────────────────────────────────────────
        if let Some(min) = self.packet_size_min {
            if meta.packet_length < min {
                return None;
            }
            // size triggered: the packet is abnormally small
            on.push(format!("packet_size_min:{min}(actual:{})", meta.packet_length));
        }
        if let Some(max) = self.packet_size_max {
            if meta.packet_length > max {
                return None;
            }
            on.push(format!("packet_size_max:{max}(actual:{})", meta.packet_length));
        }

        // ── Payload string contains ───────────────────────────────────────
        if let Some(needle) = &self.payload_contains {
            match meta.payload_as_str() {
                Some(s) if s.contains(needle.as_str()) => {
                    on.push(format!("payload_contains:{needle:?}"));
                }
                _ => return None,
            }
        }

        // ── Payload regex ─────────────────────────────────────────────────
        if let Some(re) = &self.payload_regex {
            match meta.payload_as_str() {
                Some(s) if re.is_match(s) => {
                    on.push(format!("payload_pattern:{}", re.as_str()));
                }
                _ => return None,
            }
        }

        // ── Domain contains (per-rule) ────────────────────────────────────
        if !self.domain_contains.is_empty() {
            let payload = meta.payload_as_str().unwrap_or("");
            match self.domain_contains.iter().find(|d| matches_domain(payload, d)) {
                Some(d) => on.push(format!("domain_contains:{d}")),
                None    => return None,
            }
        }

        Some(on)
    }

    /// Check `raw_ip` against an exact list and a CIDR list.
    /// Returns a human-readable label if it matches, `None` otherwise.
    fn match_ip(
        &self,
        raw_ip:  u32,
        exact:   &[u32],
        cidrs:   &[Ipv4Net],
        side:    &'static str,
    ) -> Option<String> {
        if exact.contains(&raw_ip) {
            let addr = Ipv4Addr::from(u32::from_be(raw_ip));
            return Some(format!("{side}_ip:{addr}"));
        }
        for cidr in cidrs {
            if cidr.contains_raw(raw_ip) {
                let addr = Ipv4Addr::from(u32::from_be(raw_ip));
                return Some(format!("{side}_cidr:{addr}∈{}", cidr.display));
            }
        }
        None
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Domain matching helper
// ─────────────────────────────────────────────────────────────────────────

/// Return true if `payload` contains `domain` as:
///   1. A plain substring  (`evil.com` anywhere in the payload)
///   2. An HTTP `Host:` header value  (`Host: evil.com\r\n`)
///   3. A URL hostname      (`http://evil.com/path`)
fn matches_domain(payload: &str, domain: &str) -> bool {
    // 1. Plain substring (covers most cases)
    if payload.contains(domain) {
        return true;
    }

    let low_payload = payload.to_lowercase();
    let low_domain  = domain.to_lowercase();

    // 2. HTTP Host header (case-insensitive)
    if low_payload.contains(&format!("host: {low_domain}"))
        || low_payload.contains(&format!("host: {low_domain}:"))
        || low_payload.contains(&format!("host:{low_domain}"))
    {
        return true;
    }

    // 3. URL patterns
    if low_payload.contains(&format!("://{low_domain}/"))
        || low_payload.contains(&format!("://{low_domain}:"))
        || low_payload.ends_with(&format!("://{low_domain}"))
    {
        return true;
    }

    false
}

// ─────────────────────────────────────────────────────────────────────────
// SignatureAlert — public match result
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct SignatureAlert {
    /// Verdict derived from the rule's severity (or overridden explicitly).
    pub verdict:     Verdict,
    pub rule_id:     String,
    pub rule_name:   String,
    pub severity:    String,
    pub description: String,
    /// Free-form tags from the rule (e.g. `["c2", "http"]`).
    pub tags:        Vec<String>,
    /// Human-readable list of conditions that fired, e.g.:
    /// `["dst_port:80", "payload_contains:\"POST /gate.php\"", "ip_reputation:malicious"]`
    pub matched_on:  Vec<String>,
    pub src_ip:      String,
    pub dst_ip:      String,
    pub src_port:    u16,
    pub dst_port:    u16,
    pub protocol:    String,
    pub packet:      String,
}

// ─────────────────────────────────────────────────────────────────────────
// SignatureEngine — public entry point
// ─────────────────────────────────────────────────────────────────────────

pub struct SignatureEngine {
    rules:          Vec<CompiledRule>,
    reputation:     IpReputationDb,
    global_domains: Vec<String>,
}

impl SignatureEngine {
    /// Load rules, the IP reputation database, and the domain blacklist from
    /// a single JSON file.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read rules file {path:?}"))?;

        let file: RulesFile = serde_json::from_str(&content)
            .with_context(|| format!("invalid JSON in {path:?}"))?;

        let reputation = IpReputationDb::build(file.ip_reputation);

        let mut rules = Vec::with_capacity(file.rules.len());
        for def in file.rules {
            match compile_rule(def) {
                Ok(r)  => rules.push(r),
                Err(e) => warn!("skipping invalid rule: {e}"),
            }
        }

        Ok(Self {
            rules,
            reputation,
            global_domains: file.domain_blacklist,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Inspect a packet against all rules.
    ///
    /// Returns `None` → packet is `ALLOWED`.
    /// Returns `Some(alert)` → alert.verdict is `SUSPICIOUS` or `MALICIOUS`.
    ///
    /// Evaluation order:
    ///   1. Rules, in file order (first match wins).
    ///   2. Global domain blacklist (fallback if no rule matched).
    pub fn inspect(&self, meta: &PacketMeta) -> Option<SignatureAlert> {
        // ── Phase 1: rule matching ────────────────────────────────────────
        for rule in &self.rules {
            if let Some(matched_on) = rule.try_match(meta, &self.reputation) {
                debug!(
                    rule_id  = %rule.id,
                    verdict  = %rule.verdict,
                    matched  = ?matched_on,
                    "signature hit",
                );
                return Some(SignatureAlert {
                    verdict:     rule.verdict,
                    rule_id:     rule.id.clone(),
                    rule_name:   rule.name.clone(),
                    severity:    rule.severity.to_string(),
                    description: rule.description.clone(),
                    tags:        rule.tags.clone(),
                    matched_on,
                    src_ip:      meta.src_addr().to_string(),
                    dst_ip:      meta.dst_addr().to_string(),
                    src_port:    meta.src_port,
                    dst_port:    meta.dst_port,
                    protocol:    meta.protocol_name().to_string(),
                    packet:      meta.to_string(),
                });
            }
        }

        // ── Phase 2: global domain blacklist fallback ─────────────────────
        if let Some(payload) = meta.payload_as_str() {
            for domain in &self.global_domains {
                if matches_domain(payload, domain) {
                    debug!(domain = %domain, "global domain blacklist hit");
                    return Some(SignatureAlert {
                        verdict:     Verdict::Suspicious,
                        rule_id:     "DOMAIN-BL".to_string(),
                        rule_name:   "Global Domain Blacklist".to_string(),
                        severity:    Severity::Medium.to_string(),
                        description: format!(
                            "Payload references blacklisted domain: {domain}"
                        ),
                        tags:        vec!["domain-blacklist".to_string()],
                        matched_on:  vec![format!("global_domain_blacklist:{domain}")],
                        src_ip:      meta.src_addr().to_string(),
                        dst_ip:      meta.dst_addr().to_string(),
                        src_port:    meta.src_port,
                        dst_port:    meta.dst_port,
                        protocol:    meta.protocol_name().to_string(),
                        packet:      meta.to_string(),
                    });
                }
            }
        }

        // ── Phase 3: IP reputation fallback ──────────────────────────────
        // Flag sources that are in the reputation DB but matched no rule.
        let rep_cats = self.reputation.lookup_all(meta.src_ip);
        if !rep_cats.is_empty() {
            let cat_str = rep_cats.join(",");
            debug!(src = %meta.src_addr(), categories = %cat_str, "ip reputation hit (no rule)");
            return Some(SignatureAlert {
                verdict:     Verdict::Suspicious,
                rule_id:     "IP-REP".to_string(),
                rule_name:   "IP Reputation Fallback".to_string(),
                severity:    Severity::Medium.to_string(),
                description: format!(
                    "Source IP {} is in reputation categories: {cat_str}",
                    meta.src_addr()
                ),
                tags:        rep_cats.iter().map(|s| s.to_string()).collect(),
                matched_on:  vec![format!("ip_reputation:{cat_str}")],
                src_ip:      meta.src_addr().to_string(),
                dst_ip:      meta.dst_addr().to_string(),
                src_port:    meta.src_port,
                dst_port:    meta.dst_port,
                protocol:    meta.protocol_name().to_string(),
                packet:      meta.to_string(),
            });
        }

        None
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Rule compilation
// ─────────────────────────────────────────────────────────────────────────

fn compile_rule(def: RuleDef) -> Result<CompiledRule> {
    // Determine verdict: explicit override → severity default
    let verdict = match def.verdict {
        Some(VerdictDef::Suspicious) => Verdict::Suspicious,
        Some(VerdictDef::Malicious)  => Verdict::Malicious,
        None                         => def.severity.default_verdict(),
    };

    // Parse IP lists (exact)
    let src_ips = parse_exact_ips(def.matcher.src_ip.as_deref().unwrap_or(&[]), &def.id)?;
    let dst_ips = parse_exact_ips(def.matcher.dst_ip.as_deref().unwrap_or(&[]), &def.id)?;

    // Parse CIDR lists
    let src_cidrs = parse_cidrs(def.matcher.src_cidr.as_deref().unwrap_or(&[]), &def.id)?;
    let dst_cidrs = parse_cidrs(def.matcher.dst_cidr.as_deref().unwrap_or(&[]), &def.id)?;

    // Protocol
    let protocol = def.matcher.protocol.as_deref().map(|p| match p {
        "tcp"  | "TCP"  => PROTO_TCP,
        "udp"  | "UDP"  => PROTO_UDP,
        "icmp" | "ICMP" => PROTO_ICMP,
        other => {
            warn!(rule = %def.id, "unknown protocol '{other}', ignoring");
            0xFF // sentinel that won't match any real protocol
        }
    });

    // TCP flag presets → (mask, expected_value)
    let tcp_flags_check = def.matcher.tcp_flags.as_deref().map(|f| match f {
        "SYN_ONLY" => (TCP_SYN | TCP_ACK,  TCP_SYN),          // SYN set, ACK clear
        "SYN"      => (TCP_SYN,            TCP_SYN),
        "ACK_ONLY" => (TCP_ACK | TCP_SYN,  TCP_ACK),           // ACK set, SYN clear
        "XMAS"     => (0b00101001u8,       0b00101001u8),       // FIN|PSH|URG
        "NULL"     => (0xFFu8,             0x00u8),             // no flags
        "FIN_ONLY" => (0b00010001u8,       0x01u8),             // FIN, no ACK
        "RST"      => (0b00000100u8,       0b00000100u8),       // RST set
        other => {
            warn!(rule = %def.id, "unknown tcp_flags preset '{other}', ignoring");
            (0u8, 0u8) // always-match sentinel
        }
    });

    // Payload regex
    let payload_regex = def
        .matcher
        .payload_pattern
        .as_deref()
        .map(Regex::new)
        .transpose()
        .with_context(|| format!("invalid payload_pattern in rule {}", def.id))?;

    Ok(CompiledRule {
        id:          def.id,
        name:        def.name,
        verdict,
        severity:    def.severity,
        description: def.description,
        tags:        def.tags,
        src_ips,
        src_cidrs,
        dst_ips,
        dst_cidrs,
        ip_reputation: def.matcher.ip_reputation,
        src_ports:     def.matcher.src_port.unwrap_or_default(),
        dst_ports:     def.matcher.dst_port.unwrap_or_default(),
        port_category: def.matcher.port_category,
        protocol,
        tcp_flags_check,
        payload_contains: def.matcher.payload_contains,
        payload_regex,
        domain_contains: def.matcher.domain_contains.unwrap_or_default(),
        packet_size_min: def.matcher.packet_size_min,
        packet_size_max: def.matcher.packet_size_max,
    })
}

/// Parse a slice of IP address strings into raw BPF-form u32 values.
/// Logs and skips invalid entries rather than failing the entire rule.
fn parse_exact_ips(ips: &[String], rule_id: &str) -> Result<Vec<u32>> {
    Ok(ips
        .iter()
        .filter_map(|s| {
            s.parse::<Ipv4Addr>()
                .map(|ip| u32::from(ip).to_be()) // convert to raw BPF form
                .map_err(|e| {
                    warn!(rule = rule_id, "invalid IP '{s}': {e}");
                    e
                })
                .ok()
        })
        .collect())
}

/// Parse a slice of CIDR strings.  Logs and skips invalid entries.
fn parse_cidrs(cidrs: &[String], rule_id: &str) -> Result<Vec<Ipv4Net>> {
    Ok(cidrs
        .iter()
        .filter_map(|s| {
            Ipv4Net::parse(s)
                .map_err(|e| {
                    warn!(rule = rule_id, "invalid CIDR '{s}': {e}");
                    e
                })
                .ok()
        })
        .collect())
}

/// packet_parser.rs — shared data structures and display utilities.
///
/// `PacketMeta` is the ABI boundary between the eBPF program and userspace.
/// Its layout MUST exactly mirror `struct packet_meta` in ebpf/xdp_filter.c.
///
/// Invariants that must be maintained across both files:
///   - Same field order
///   - Same primitive types and sizes
///   - `#[repr(C)]` suppresses Rust layout optimisations
///   - Explicit `_pad` field aligns `timestamp_ns` to 8 bytes
///
/// A compile-time `assert!` on `size_of::<PacketMeta>()` catches drift.

use std::{fmt, net::Ipv4Addr};

// ─────────────────────────────────────────────────────────────────────────
// TCP flag bit masks (RFC 793 + RFC 3168)
// ─────────────────────────────────────────────────────────────────────────

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;
pub const TCP_ECE: u8 = 0x40;
pub const TCP_CWR: u8 = 0x80;

// ─────────────────────────────────────────────────────────────────────────
// IP flag bits (top 3 bits of the frag_off field)
// ─────────────────────────────────────────────────────────────────────────

pub const IP_FLAG_RESERVED: u8 = 0x04;
pub const IP_FLAG_DF:       u8 = 0x02; // Don't Fragment
pub const IP_FLAG_MF:       u8 = 0x01; // More Fragments

// ─────────────────────────────────────────────────────────────────────────
// IP protocol numbers
// ─────────────────────────────────────────────────────────────────────────

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP:  u8 = 6;
pub const PROTO_UDP:  u8 = 17;

// ─────────────────────────────────────────────────────────────────────────
// Payload capture size — must match MAX_PAYLOAD_CAPTURE in xdp_filter.c
// ─────────────────────────────────────────────────────────────────────────

pub const PAYLOAD_CAPTURE_LEN: usize = 64;

// ─────────────────────────────────────────────────────────────────────────
// Verdict — mirrors VERDICT_* constants in xdp_filter.c
//
// Values 0..=1 result in XDP_PASS; values >= 2 result in XDP_DROP.
// The ring buffer entry is submitted in both cases so userspace sees drops.
// ─────────────────────────────────────────────────────────────────────────

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Pass            = 0,
    Suspicious      = 1,
    DropBlocklist   = 2,
    DropBadFlags    = 3,
    DropLand        = 4,
    DropBogon       = 5,
    DropFragTiny    = 6,
    DropBadLen      = 7,
}

impl Verdict {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Pass,
            1 => Self::Suspicious,
            2 => Self::DropBlocklist,
            3 => Self::DropBadFlags,
            4 => Self::DropLand,
            5 => Self::DropBogon,
            6 => Self::DropFragTiny,
            7 => Self::DropBadLen,
            _ => Self::Suspicious,
        }
    }

    pub fn is_drop(&self) -> bool {
        *self as u8 >= Verdict::DropBlocklist as u8
    }

    pub fn is_suspicious(&self) -> bool {
        *self == Verdict::Suspicious
    }

    pub fn severity(&self) -> &'static str {
        match self {
            Self::Pass          => "info",
            Self::Suspicious    => "warn",
            Self::DropBadFlags  => "high",
            Self::DropLand      => "critical",
            Self::DropBogon     => "high",
            Self::DropFragTiny  => "critical",
            Self::DropBadLen    => "medium",
            Self::DropBlocklist => "critical",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::Pass          => "normal packet",
            Self::Suspicious    => "suspicious — flagged for inspection",
            Self::DropBlocklist => "source IP on kernel blocklist",
            Self::DropBadFlags  => "invalid/impossible TCP flags or data offset",
            Self::DropLand      => "land attack: src_ip == dst_ip",
            Self::DropBogon     => "bogon/martian source (0.0.0.0, loopback, broadcast)",
            Self::DropFragTiny  => "tiny first-fragment attack (payload < 8 bytes)",
            Self::DropBadLen    => "UDP length field < 8 (cannot fit header)",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// PacketMeta — mirrors `struct packet_meta` in ebpf/xdp_filter.c
//
// Layout (natural C / Rust #[repr(C)] alignment, 104 bytes total):
//
//  offset  type      field
//  ──────  ────────  ──────────────────────────────────────────────
//    0     u32       src_ip
//    4     u32       dst_ip
//    8     u16       packet_length
//   10     u16       frag_offset
//   12     u8        protocol
//   13     u8        ttl
//   14     u8        ip_flags
//   15     u8        fragmented
//   16     u16       src_port
//   18     u16       dst_port
//   20     u8        tcp_flags
//   21     u8        tcp_data_offset
//   22     u8        icmp_type
//   23     u8        icmp_code
//   24     u8        checksum_valid
//   25     u8        verdict
//   26     u16       payload_len
//   28     [u8; 64]  payload
//   92     [u8; 4]   _pad
//   96     u64       timestamp_ns
// ─────────────────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Debug)]
pub struct PacketMeta {
    // Layer 3
    pub src_ip:          u32,                       // offset  0
    pub dst_ip:          u32,                       // offset  4
    pub packet_length:   u16,                       // offset  8
    pub frag_offset:     u16,                       // offset 10
    pub protocol:        u8,                        // offset 12
    pub ttl:             u8,                        // offset 13
    pub ip_flags:        u8,                        // offset 14
    pub fragmented:      u8,                        // offset 15 (bool as u8)

    // Layer 4
    pub src_port:        u16,                       // offset 16
    pub dst_port:        u16,                       // offset 18
    pub tcp_flags:       u8,                        // offset 20
    pub tcp_data_offset: u8,                        // offset 21 (bytes)
    pub icmp_type:       u8,                        // offset 22
    pub icmp_code:       u8,                        // offset 23

    // Validation results
    pub checksum_valid:  u8,                        // offset 24 (bool as u8)
    pub verdict:         u8,                        // offset 25 (VERDICT_*)
    pub payload_len:     u16,                       // offset 26

    // Payload snapshot
    pub payload:         [u8; PAYLOAD_CAPTURE_LEN], // offset 28

    // Explicit padding to align timestamp_ns to 8 bytes (offset 96).
    pub _pad:            [u8; 4],                   // offset 92

    // Timing
    pub timestamp_ns:    u64,                       // offset 96
}

// Compile-time ABI guard: this will fail to compile if the layout drifts
// from the C struct.
const _: () = assert!(std::mem::size_of::<PacketMeta>() == 104);

// ─────────────────────────────────────────────────────────────────────────
// PacketMeta methods
// ─────────────────────────────────────────────────────────────────────────

impl PacketMeta {
    /// Decode source IPv4 address.
    ///
    /// `src_ip` is stored as the raw little-endian CPU reading of the
    /// network-byte-order (big-endian) IP address bytes in the packet.
    /// `u32::from_be()` reverses that to produce the canonical Rust u32.
    pub fn src_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.src_ip))
    }

    /// Decode destination IPv4 address.
    pub fn dst_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.dst_ip))
    }

    /// Interpret the `verdict` byte as a typed `Verdict`.
    pub fn verdict(&self) -> Verdict {
        Verdict::from_u8(self.verdict)
    }

    /// True if the eBPF program returned XDP_DROP for this packet.
    pub fn was_dropped(&self) -> bool {
        self.verdict().is_drop()
    }

    /// True if this packet is fragmented (MF set or non-zero offset).
    pub fn is_fragmented(&self) -> bool {
        self.fragmented != 0
    }

    /// True if the IP header checksum validated correctly.
    pub fn has_valid_checksum(&self) -> bool {
        self.checksum_valid != 0
    }

    /// True if the Don't-Fragment bit is set.
    pub fn df_set(&self) -> bool {
        self.ip_flags & IP_FLAG_DF != 0
    }

    /// True if the More-Fragments bit is set.
    pub fn mf_set(&self) -> bool {
        self.ip_flags & IP_FLAG_MF != 0
    }

    pub fn protocol_name(&self) -> &'static str {
        match self.protocol {
            PROTO_TCP  => "TCP",
            PROTO_UDP  => "UDP",
            PROTO_ICMP => "ICMP",
            _          => "OTHER",
        }
    }

    /// True when exactly SYN is set (no ACK, FIN, RST).
    pub fn is_syn_only(&self) -> bool {
        self.protocol == PROTO_TCP
            && (self.tcp_flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == TCP_SYN
    }

    /// XMAS scan: FIN + PSH + URG all set.
    pub fn is_xmas_scan(&self) -> bool {
        self.protocol == PROTO_TCP
            && (self.tcp_flags & (TCP_FIN | TCP_PSH | TCP_URG))
                == (TCP_FIN | TCP_PSH | TCP_URG)
    }

    /// NULL scan: no flags set at all.
    pub fn is_null_scan(&self) -> bool {
        self.protocol == PROTO_TCP && self.tcp_flags == 0
    }

    /// FIN scan: only FIN set (no ACK).
    pub fn is_fin_scan(&self) -> bool {
        self.protocol == PROTO_TCP
            && (self.tcp_flags & (TCP_FIN | TCP_SYN | TCP_RST | TCP_ACK)) == TCP_FIN
    }

    /// Captured payload slice.
    pub fn payload_bytes(&self) -> &[u8] {
        let len = (self.payload_len as usize).min(PAYLOAD_CAPTURE_LEN);
        &self.payload[..len]
    }

    /// UTF-8 decode of the captured payload (best-effort, for text protocols).
    pub fn payload_as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.payload_bytes()).ok()
    }

    /// Human-readable TCP flag string, e.g. `"SYN|ACK"`.
    pub fn flags_str(&self) -> String {
        if self.protocol != PROTO_TCP {
            return String::new();
        }
        let f = self.tcp_flags;
        let mut parts = Vec::with_capacity(8);
        if f & TCP_FIN != 0 { parts.push("FIN"); }
        if f & TCP_SYN != 0 { parts.push("SYN"); }
        if f & TCP_RST != 0 { parts.push("RST"); }
        if f & TCP_PSH != 0 { parts.push("PSH"); }
        if f & TCP_ACK != 0 { parts.push("ACK"); }
        if f & TCP_URG != 0 { parts.push("URG"); }
        if f & TCP_ECE != 0 { parts.push("ECE"); }
        if f & TCP_CWR != 0 { parts.push("CWR"); }
        if parts.is_empty() { "NULL".to_string() } else { parts.join("|") }
    }

    /// Human-readable IP flags string, e.g. `"DF"`.
    pub fn ip_flags_str(&self) -> String {
        let mut parts = Vec::new();
        if self.ip_flags & IP_FLAG_DF != 0 { parts.push("DF"); }
        if self.ip_flags & IP_FLAG_MF != 0 { parts.push("MF"); }
        if self.ip_flags & IP_FLAG_RESERVED != 0 { parts.push("RSV!"); }
        parts.join("|")
    }
}

impl fmt::Display for PacketMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{proto} {src}:{sp} → {dst}:{dp} \
             len={len} ttl={ttl} flags=[{iflags}] frag={frag} \
             cksum={ck} tcp=[{tflags}] verdict={verdict}",
            proto   = self.protocol_name(),
            src     = self.src_addr(),
            sp      = self.src_port,
            dst     = self.dst_addr(),
            dp      = self.dst_port,
            len     = self.packet_length,
            ttl     = self.ttl,
            iflags  = self.ip_flags_str(),
            frag    = if self.is_fragmented() {
                          format!("yes(+{}B)", self.frag_offset)
                      } else {
                          "no".to_string()
                      },
            ck      = if self.has_valid_checksum() { "ok" } else { "BAD" },
            tflags  = self.flags_str(),
            verdict = self.verdict(),
        )
    }
}

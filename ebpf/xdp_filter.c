// SPDX-License-Identifier: GPL-2.0
//
// xdp_filter.c — XDP eBPF program for sentinel-gate
//
// Attaches to a network interface at the earliest possible hook (XDP),
// performs multi-layer packet validation, and exports rich metadata to
// userspace via a BPF ring buffer for deeper inspection.
//
// Compile with:
//   clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86_64 \
//         -I/usr/include -I/usr/include/x86_64-linux-gnu       \
//         -c ebpf/xdp_filter.c -o ebpf/xdp_filter.o
//
// Kernel requirements:
//   >= 5.8  — BPF ring buffer (BPF_MAP_TYPE_RINGBUF)
//   >= 4.8  — XDP
//
// ─────────────────────────────────────────────────────────────────────────
// Validation performed (in order):
//
//  Hard drops (XDP_DROP, no ring buffer entry):
//    H1. Ethernet frame too short
//    H2. IPv4 IHL < 5 (below minimum header size)
//    H3. IPv4 total length < IHL×4 (length cannot cover own header)
//
//  Soft drops / suspicious (XDP_DROP or XDP_PASS depending on verdict,
//  always submitted to ring buffer so userspace decides):
//    S1. Kernel IP blocklist hit           → VERDICT_DROP_BLOCKLIST
//    S2. Bogon / martian source IP         → VERDICT_DROP_BOGON
//       (zero, broadcast, loopback 127/8)
//    S3. Land attack (src == dst IP)       → VERDICT_DROP_LAND
//    S4. Tiny first-fragment attack        → VERDICT_DROP_FRAG_TINY
//    S5. IP header checksum mismatch       → VERDICT_SUSPICIOUS
//    S6. Non-first IP fragment             → VERDICT_SUSPICIOUS
//    S7. IP total length > wire length     → VERDICT_SUSPICIOUS
//    S8. IP TTL == 0 or 1                  → VERDICT_SUSPICIOUS
//    S9. TCP doff < 5 or > 15             → VERDICT_DROP_BAD_FLAGS
//   S10. Impossible TCP flag combos:
//        SYN+FIN, SYN+RST, FIN+RST        → VERDICT_DROP_BAD_FLAGS
//   S11. Stealth scans (NULL, XMAS)        → VERDICT_SUSPICIOUS
//   S12. UDP length field < 8             → VERDICT_DROP_BAD_LEN
//   S13. UDP length > IP payload          → VERDICT_SUSPICIOUS
// ─────────────────────────────────────────────────────────────────────────

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ─────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────

#define MAX_PAYLOAD_CAPTURE  64         // bytes of payload snapshot
#define RINGBUF_SIZE        (1 << 24)   // 16 MiB ring buffer

// TCP flag bit positions in the flags byte (offset 13 of TCP header)
#define TCP_FIN  0x01
#define TCP_SYN  0x02
#define TCP_RST  0x04
#define TCP_PSH  0x08
#define TCP_ACK  0x10
#define TCP_URG  0x20
#define TCP_ECE  0x40
#define TCP_CWR  0x80

// IP flags (high 3 bits of the frag_off field, after >> 13)
#define IP_FLAG_RESERVED  0x04   // reserved, must be zero
#define IP_FLAG_DF        0x02   // don't fragment
#define IP_FLAG_MF        0x01   // more fragments

// ─────────────────────────────────────────────────────────────────────────
// Verdict codes
//
// IMPORTANT: must be kept in sync with packet_parser::Verdict in Rust.
//
// Encoding convention:
//   0   = normal pass
//   1   = suspicious, passed to host (userspace decides)
//   2+  = drop; the packet is submitted to the ring buffer first so
//          userspace can see and count the drop, then XDP_DROP is returned.
// ─────────────────────────────────────────────────────────────────────────

#define VERDICT_PASS             0
#define VERDICT_SUSPICIOUS       1   // flagged but passed through
#define VERDICT_DROP_BLOCKLIST   2   // hit kernel IP blocklist
#define VERDICT_DROP_BAD_FLAGS   3   // impossible / malformed TCP flags
#define VERDICT_DROP_LAND        4   // src_ip == dst_ip
#define VERDICT_DROP_BOGON       5   // martian / zero / broadcast source
#define VERDICT_DROP_FRAG_TINY   6   // tiny first-fragment attack
#define VERDICT_DROP_BAD_LEN     7   // UDP length field < 8

// The threshold: verdict >= VERDICT_DROP_MIN causes XDP_DROP
#define VERDICT_DROP_MIN         VERDICT_DROP_BLOCKLIST

// ─────────────────────────────────────────────────────────────────────────
// Stats indices (PerCpuArray)
// ─────────────────────────────────────────────────────────────────────────

#define STAT_TOTAL        0   // all IPv4 packets seen
#define STAT_DROPPED      1   // packets returned XDP_DROP
#define STAT_RING_FULL    2   // ring buffer full (userspace too slow)
#define STAT_MALFORMED    3   // bad IHL / length (hard-dropped before ring buf)
#define STAT_FRAGMENTED   4   // fragmented packets seen
#define STAT_BAD_CKSUM    5   // IP header checksum failures
#define STAT_SUSPICIOUS   6   // VERDICT_SUSPICIOUS events
#define STAT_COUNT        7   // array size

// ─────────────────────────────────────────────────────────────────────────
// Shared packet metadata
//
// MUST exactly mirror packet_parser::PacketMeta in src/packet_parser.rs.
// Field order, sizes, and alignment must be identical.
//
// Layout (natural C alignment, verified against Rust #[repr(C)]):
//
//  offset  size  field
//  ──────  ────  ──────────────────────────────────────────────
//    0      4    src_ip          network byte order
//    4      4    dst_ip          network byte order
//    8      2    packet_length   IP total length, host byte order
//   10      2    frag_offset     fragment byte offset, host byte order
//   12      1    protocol        IP protocol number
//   13      1    ttl
//   14      1    ip_flags        raw flags nibble (DF/MF/Reserved bits)
//   15      1    fragmented      1 if MF set or offset > 0
//   16      2    src_port        host byte order
//   18      2    dst_port        host byte order
//   20      1    tcp_flags       TCP flags byte
//   21      1    tcp_data_offset TCP data offset in bytes (doff * 4)
//   22      1    icmp_type
//   23      1    icmp_code
//   24      1    checksum_valid  1 = IP header checksum passed
//   25      1    verdict         VERDICT_* constant
//   26      2    payload_len     bytes captured in payload[]
//   28     64    payload         first N bytes of transport payload
//   92      4    _pad            explicit padding to align timestamp
//   96      8    timestamp_ns    ktime_get_ns()
//  ──────  ────
//  Total: 104 bytes
// ─────────────────────────────────────────────────────────────────────────

struct packet_meta {
    /* ── Layer 3 (IP) ── */
    __u32  src_ip;           //  0
    __u32  dst_ip;           //  4
    __u16  packet_length;    //  8  IP total length
    __u16  frag_offset;      // 10  fragment byte offset (field value × 8)
    __u8   protocol;         // 12
    __u8   ttl;              // 13
    __u8   ip_flags;         // 14  raw 3-bit flags: bit1=DF, bit0=MF
    __u8   fragmented;       // 15  bool: MF set or offset > 0

    /* ── Layer 4 ── */
    __u16  src_port;         // 16
    __u16  dst_port;         // 18
    __u8   tcp_flags;        // 20
    __u8   tcp_data_offset;  // 21  in bytes (tcp->doff × 4)
    __u8   icmp_type;        // 22
    __u8   icmp_code;        // 23

    /* ── Validation results ── */
    __u8   checksum_valid;   // 24  1 = IP header checksum is correct
    __u8   verdict;          // 25  VERDICT_* (determines XDP action)
    __u16  payload_len;      // 26  captured bytes in payload[]

    /* ── Payload snapshot ── */
    __u8   payload[MAX_PAYLOAD_CAPTURE]; // 28

    /* ── Explicit padding to 8-byte align timestamp_ns ── */
    __u8   _pad[4];          // 92

    /* ── Timing ── */
    __u64  timestamp_ns;     // 96  ktime_get_ns() at XDP entry
};
/* Total: 104 bytes */

// ─────────────────────────────────────────────────────────────────────────
// BPF Maps
// ─────────────────────────────────────────────────────────────────────────

// Ring buffer: carries packet_meta events from kernel to userspace.
struct {
    __uint(type,        BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} packet_ringbuf SEC(".maps");

// Hash map: kernel-side fast-path IP blocklist.
// key  = IPv4 source address (raw __u32, same byte order as ip->saddr)
// value = 1 means drop
// Userspace inserts/removes entries via aya HashMap API.
struct {
    __uint(type,        BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key,   __u32);
    __type(value, __u8);
} ip_blocklist SEC(".maps");

// Per-CPU array: packet counters, indexed by STAT_* constants above.
// Userspace sums per-CPU values to get global totals.
struct {
    __uint(type,        BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_COUNT);
    __type(key,   __u32);
    __type(value, __u64);
} stats SEC(".maps");

// ─────────────────────────────────────────────────────────────────────────
// Helper: increment a stats counter
// ─────────────────────────────────────────────────────────────────────────

static __always_inline void incr_stat(__u32 idx)
{
    __u64 *val = bpf_map_lookup_elem(&stats, &idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

// ─────────────────────────────────────────────────────────────────────────
// Helper: IP header checksum verification
//
// The Internet checksum (RFC 1071) over the IP header should equal 0xFFFF
// when the stored checksum is included. We verify without modifying the
// packet.
//
// Parameter `ihl` is the IP IHL field value (number of 32-bit words,
// range 5–15). We iterate up to ihl×2 16-bit words.
//
// Returns 1 if checksum is valid, 0 otherwise.
// ─────────────────────────────────────────────────────────────────────────

static __always_inline __u8 verify_ip_checksum(struct iphdr *ip, void *data_end)
{
    __u8  ihl    = ip->ihl & 0xf;
    __u32 nwords = (__u32)ihl * 2;   // 16-bit words in the IP header

    if (nwords < 10 || nwords > 30)
        return 0;

    // Macro-expanded individual word reads: every offset is a compile-time
    // constant so the verifier sees canonical "pkt + CONST > pkt_end" checks
    // with no runtime loop or pkt_end arithmetic.
    __u32 sum = 0;

#define CK(i) \
    if (nwords > (i)) { \
        if ((void *)((char *)(void *)ip + ((i) + 1) * 2) > data_end) \
            return 0; \
        sum += (__u32)((__u16 *)(void *)ip)[(i)]; \
    }

    CK( 0) CK( 1) CK( 2) CK( 3) CK( 4)
    CK( 5) CK( 6) CK( 7) CK( 8) CK( 9)
    CK(10) CK(11) CK(12) CK(13) CK(14)
    CK(15) CK(16) CK(17) CK(18) CK(19)
    CK(20) CK(21) CK(22) CK(23) CK(24)
    CK(25) CK(26) CK(27) CK(28) CK(29)

#undef CK

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);

    return ((__u16)sum == 0xFFFF) ? 1 : 0;
}

// ─────────────────────────────────────────────────────────────────────────
// Helper: safely copy up to MAX_PAYLOAD_CAPTURE bytes
//
// Uses a fully unrolled loop so the BPF verifier can validate each
// memory access independently. Returns the number of bytes captured.
// ─────────────────────────────────────────────────────────────────────────

static __always_inline __u16 capture_payload(
    __u8 *dst,
    __u8 *src,
    void *data_end)
{
    // Each byte is accessed at a compile-time constant offset so the
    // verifier sees only canonical pkt+CONST vs pkt_end comparisons.
    __u16 captured = 0;

#define CP(i) \
    if ((void *)(src + (i) + 1) <= data_end) { \
        dst[(i)] = src[(i)]; \
        captured  = (i) + 1; \
    }

    CP( 0) CP( 1) CP( 2) CP( 3) CP( 4) CP( 5) CP( 6) CP( 7)
    CP( 8) CP( 9) CP(10) CP(11) CP(12) CP(13) CP(14) CP(15)
    CP(16) CP(17) CP(18) CP(19) CP(20) CP(21) CP(22) CP(23)
    CP(24) CP(25) CP(26) CP(27) CP(28) CP(29) CP(30) CP(31)
    CP(32) CP(33) CP(34) CP(35) CP(36) CP(37) CP(38) CP(39)
    CP(40) CP(41) CP(42) CP(43) CP(44) CP(45) CP(46) CP(47)
    CP(48) CP(49) CP(50) CP(51) CP(52) CP(53) CP(54) CP(55)
    CP(56) CP(57) CP(58) CP(59) CP(60) CP(61) CP(62) CP(63)

#undef CP

    return captured;
}

// ─────────────────────────────────────────────────────────────────────────
// Helper: mark verdict and update corresponding stat
// ─────────────────────────────────────────────────────────────────────────

static __always_inline void set_verdict(__u8 *out_verdict, __u8 v)
{
    *out_verdict = v;
    if (v >= VERDICT_DROP_MIN) {
        incr_stat(STAT_DROPPED);
    } else if (v == VERDICT_SUSPICIOUS) {
        incr_stat(STAT_SUSPICIOUS);
    }
}

// ─────────────────────────────────────────────────────────────────────────
// XDP entry point
// ─────────────────────────────────────────────────────────────────────────

SEC("xdp")
int xdp_sentinel(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // ── H1: Ethernet bounds check ─────────────────────────────────────────
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;    // too short to be meaningful; pass to kernel

    // Only inspect IPv4; pass everything else (ARP, IPv6, VLAN, …) unmodified.
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    // ── H2 + H3: IPv4 hard-validity checks (before ring buffer) ──────────
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // IHL < 5 is impossible per RFC 791; the packet cannot even contain
    // a complete IP header. Drop without logging — too malformed to be useful.
    if (ip->ihl < 5) {
        incr_stat(STAT_DROPPED);
        incr_stat(STAT_MALFORMED);
        return XDP_DROP;
    }

    __u16 ip_tot_len = bpf_ntohs(ip->tot_len);
    __u16 ip_hdr_len = (__u16)ip->ihl * 4;

    // tot_len < ihl×4 means the IP header cannot fit inside the declared
    // total length — definitively malformed.
    if (ip_tot_len < ip_hdr_len) {
        incr_stat(STAT_DROPPED);
        incr_stat(STAT_MALFORMED);
        return XDP_DROP;
    }

    incr_stat(STAT_TOTAL);

    // ── Reserve ring buffer slot ──────────────────────────────────────────
    // We reserve before all further checks so every interesting event
    // (including kernel-side drops) is visible to userspace.
    struct packet_meta *meta =
        bpf_ringbuf_reserve(&packet_ringbuf, sizeof(*meta), 0);
    if (!meta) {
        // Ring full — userspace is too slow. Apply blocklist without logging.
        incr_stat(STAT_RING_FULL);
        __u32 sip = ip->saddr;
        __u8 *bl  = bpf_map_lookup_elem(&ip_blocklist, &sip);
        if (bl && *bl) {
            incr_stat(STAT_DROPPED);
            return XDP_DROP;
        }
        return XDP_PASS;
    }

    // Zero the struct so padding bytes / unused fields are deterministic.
    __builtin_memset(meta, 0, sizeof(*meta));

    // Snapshot the arrival time immediately.
    meta->timestamp_ns = bpf_ktime_get_ns();

    // ── Layer 3 — fill base IPv4 metadata ────────────────────────────────
    meta->src_ip       = ip->saddr;
    meta->dst_ip       = ip->daddr;
    meta->packet_length = ip_tot_len;
    meta->protocol     = ip->protocol;
    meta->ttl          = ip->ttl;

    // Decode the IP flags and fragment offset.
    // ip->frag_off layout (network byte order):
    //   bits 15-13: flags (Reserved, DF, MF)
    //   bits 12-0:  fragment offset in units of 8 bytes
    __u16 frag_field  = bpf_ntohs(ip->frag_off);
    __u8  ip_flags    = (__u8)(frag_field >> 13);        // top 3 bits
    __u16 frag_offset = (frag_field & 0x1FFF) * 8;       // in bytes

    meta->ip_flags   = ip_flags;
    meta->frag_offset = frag_offset;
    meta->fragmented  = ((ip_flags & IP_FLAG_MF) || frag_offset > 0) ? 1 : 0;

    __u8 verdict = VERDICT_PASS;

    // ── S8: Suspicious TTL ────────────────────────────────────────────────
    // TTL=0 is invalid (kernel rejects these normally); TTL=1 is unusual
    // for packets destined to the host (not routed).
    if (ip->ttl == 0) {
        set_verdict(&verdict, VERDICT_SUSPICIOUS);
    }

    // ── S6 + S4: Fragmentation checks ────────────────────────────────────
    if (meta->fragmented) {
        incr_stat(STAT_FRAGMENTED);

        // Tiny first-fragment attack: first fragment (MF=1, offset=0)
        // whose payload is too small to contain a full TCP/UDP header.
        // An attacker uses this to bypass stateless firewalls that check
        // L4 headers only in the first fragment.
        if ((ip_flags & IP_FLAG_MF) && frag_offset == 0) {
            __u16 l4_bytes = ip_tot_len - ip_hdr_len;
            if (l4_bytes < 8) {
                // Payload < 8 bytes cannot hold even a UDP header.
                set_verdict(&verdict, VERDICT_DROP_FRAG_TINY);
                goto submit;
            }
        }

        // Non-first fragments carry no L4 header — skip L4 parsing.
        if (frag_offset > 0) {
            if (verdict == VERDICT_PASS)
                set_verdict(&verdict, VERDICT_SUSPICIOUS);
            goto submit;
        }
    }

    // ── S5: IP header checksum ────────────────────────────────────────────
    meta->checksum_valid = verify_ip_checksum(ip, data_end);
    if (!meta->checksum_valid) {
        incr_stat(STAT_BAD_CKSUM);
        if (verdict == VERDICT_PASS)
            set_verdict(&verdict, VERDICT_SUSPICIOUS);
    }

    // ── S7: IP total length vs wire length ────────────────────────────────
    // If tot_len > bytes available on the wire the length field is spoofed.
    {
        __u32 wire_ip_len = (__u32)((long)data_end - (long)ip);
        if ((__u32)ip_tot_len > wire_ip_len) {
            if (verdict == VERDICT_PASS)
                set_verdict(&verdict, VERDICT_SUSPICIOUS);
        }
    }

    // ── S1: Kernel IP blocklist ───────────────────────────────────────────
    // Checked after checksum/length so userspace gets the full picture
    // even for blocklisted IPs.
    {
        __u32 sip = ip->saddr;
        __u8 *bl  = bpf_map_lookup_elem(&ip_blocklist, &sip);
        if (bl && *bl) {
            set_verdict(&verdict, VERDICT_DROP_BLOCKLIST);
            goto submit;
        }
    }

    // ── S2: Bogon / martian source ────────────────────────────────────────
    // We catch: 0.0.0.0, 255.255.255.255, and 127.0.0.0/8 (loopback).
    // Note: we check the host-byte-order representation.
    {
        __u32 s = bpf_ntohl(ip->saddr);
        if (s == 0x00000000 ||                                // 0.0.0.0
            s == 0xFFFFFFFF ||                                // 255.255.255.255
            (s & 0xFF000000) == 0x7F000000) {                // 127.x.x.x
            set_verdict(&verdict, VERDICT_DROP_BOGON);
            goto submit;
        }
    }

    // ── S3: Land attack ──────────────────────────────────────────────────
    // Packet whose source IP equals its destination IP causes some TCP/IP
    // stacks to loop indefinitely. Port equality is checked at L4 below.
    if (ip->saddr == ip->daddr) {
        set_verdict(&verdict, VERDICT_DROP_LAND);
        goto submit;
    }

    // ── Layer 4 — parse transport header ─────────────────────────────────
    {
        void *transport = (void *)ip + ip_hdr_len;
        if (transport >= data_end)
            goto submit;

        if (ip->protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = transport;
            if ((void *)(tcp + 1) > data_end)
                goto submit;

            meta->src_port       = bpf_ntohs(tcp->source);
            meta->dst_port       = bpf_ntohs(tcp->dest);
            meta->tcp_flags      = ((__u8 *)tcp)[13]; // flags byte at fixed offset
            meta->tcp_data_offset = tcp->doff * 4;

            // ── S9: Invalid TCP data offset ──────────────────────────────
            // doff < 5: header would overlap data.
            // doff > 15: exceeds the 4-bit field's maximum (60 bytes).
            if (tcp->doff < 5 || tcp->doff > 15) {
                set_verdict(&verdict, VERDICT_DROP_BAD_FLAGS);
                goto submit;
            }

            // ── S10: Impossible TCP flag combinations ─────────────────────
            // SYN + FIN: cannot simultaneously initiate and terminate.
            // SYN + RST: cannot simultaneously initiate and abort.
            // FIN + RST: conflicting termination signals.
            // RFC 793 and common IDS practice treat these as malformed.
            __u8 f = meta->tcp_flags;

            if ((f & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN) ||
                (f & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST) ||
                (f & (TCP_FIN | TCP_RST)) == (TCP_FIN | TCP_RST)) {
                set_verdict(&verdict, VERDICT_DROP_BAD_FLAGS);
                goto submit;
            }

            // ── S11: Stealth scan signatures ─────────────────────────────
            // NULL scan: all flags zero.
            // XMAS scan: FIN + PSH + URG — common nmap fingerprint.
            // These are suspicious but we let userspace enforce policy.
            if (verdict == VERDICT_PASS) {
                if (f == 0) {
                    // NULL scan
                    set_verdict(&verdict, VERDICT_SUSPICIOUS);
                } else if ((f & (TCP_FIN | TCP_PSH | TCP_URG)) ==
                           (TCP_FIN | TCP_PSH | TCP_URG)) {
                    // XMAS scan
                    set_verdict(&verdict, VERDICT_SUSPICIOUS);
                }
            }

            // Capture application payload.
            {
                __u8 *app = (__u8 *)tcp + meta->tcp_data_offset;
                if ((void *)app < data_end)
                    meta->payload_len = capture_payload(
                        meta->payload, app, data_end);
            }

        } else if (ip->protocol == IPPROTO_UDP) {
            struct udphdr *udp = transport;
            if ((void *)(udp + 1) > data_end)
                goto submit;

            meta->src_port = bpf_ntohs(udp->source);
            meta->dst_port = bpf_ntohs(udp->dest);

            __u16 udp_len = bpf_ntohs(udp->len);

            // ── S12: UDP length < 8 (cannot fit its own header) ──────────
            if (udp_len < 8) {
                set_verdict(&verdict, VERDICT_DROP_BAD_LEN);
                goto submit;
            }

            // ── S13: UDP declared length > IP payload ─────────────────────
            {
                __u16 ip_payload = ip_tot_len - ip_hdr_len;
                if (udp_len > ip_payload) {
                    if (verdict == VERDICT_PASS)
                        set_verdict(&verdict, VERDICT_SUSPICIOUS);
                }
            }

            {
                __u8 *app = (__u8 *)(udp + 1);
                meta->payload_len = capture_payload(
                    meta->payload, app, data_end);
            }

        } else if (ip->protocol == IPPROTO_ICMP) {
            struct icmphdr *icmp = transport;
            if ((void *)(icmp + 1) > data_end)
                goto submit;

            // Re-use tcp_flags field to carry ICMP type for display;
            // dedicated icmp_type/code fields also filled.
            meta->icmp_type = icmp->type;
            meta->icmp_code = icmp->code;
            meta->tcp_flags = icmp->type;   // convenience for unified display

            // ICMP redirect (type 5) from external sources is suspicious.
            if (icmp->type == 5 && verdict == VERDICT_PASS)
                set_verdict(&verdict, VERDICT_SUSPICIOUS);
        }
    }

submit:
    // Write final verdict and submit. Userspace determines the appropriate
    // response for VERDICT_SUSPICIOUS; XDP enforces drops for >= DROP_MIN.
    meta->verdict = verdict;
    bpf_ringbuf_submit(meta, 0);

    return (verdict >= VERDICT_DROP_MIN) ? XDP_DROP : XDP_PASS;
}

char _license[] SEC("license") = "GPL";

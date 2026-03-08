#!/usr/bin/env bash
# attach_xdp.sh — compile the eBPF program and launch sentinel-gate
#
# Usage:
#   sudo ./scripts/attach_xdp.sh [INTERFACE] [MODE] [LOG_LEVEL]
#
# Defaults:
#   INTERFACE  = eth0
#   MODE       = skb   (use 'native' for production; requires driver support)
#   LOG_LEVEL  = info
#
# Prerequisites:
#   sudo apt install clang llvm linux-headers-$(uname -r) libbpf-dev
#   cargo build --release  (or let this script do it)

set -euo pipefail

INTERFACE="${1:-eth0}"
MODE="${2:-skb}"
LOG_LEVEL="${3:-info}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BPF_SRC="$PROJECT_DIR/ebpf/xdp_filter.c"
BPF_OBJ="$PROJECT_DIR/ebpf/xdp_filter.o"
RULES="$PROJECT_DIR/rules/signatures.json"
BINARY="$PROJECT_DIR/target/release/sentinel-gate"

# ---------------------------------------------------------------------------
# Colour helpers
# ---------------------------------------------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[*]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Prerequisite checks
# ---------------------------------------------------------------------------
info "Checking prerequisites..."

command -v clang  >/dev/null 2>&1 || error "clang not found. Run: sudo apt install clang"
command -v cargo  >/dev/null 2>&1 || error "cargo not found. Install Rust: https://rustup.rs"

KERNEL=$(uname -r)
KERNEL_MAJOR=$(echo "$KERNEL" | cut -d. -f1)
KERNEL_MINOR=$(echo "$KERNEL" | cut -d. -f2)
if [[ "$KERNEL_MAJOR" -lt 5 ]] || { [[ "$KERNEL_MAJOR" -eq 5 ]] && [[ "$KERNEL_MINOR" -lt 8 ]]; }; then
    error "Kernel >= 5.8 required for BPF ring buffer (current: $KERNEL)"
fi
info "Kernel $KERNEL — OK"

if [[ "$EUID" -ne 0 ]]; then
    warn "Not running as root. XDP attachment requires CAP_NET_ADMIN / CAP_BPF."
    warn "Re-run with: sudo $0 $*"
fi

# ---------------------------------------------------------------------------
# Compile eBPF C program with clang
# ---------------------------------------------------------------------------
info "Compiling eBPF program: $BPF_SRC → $BPF_OBJ"

KERNEL_INCLUDE="/usr/src/linux-headers-${KERNEL}/include"
ARCH_INCLUDE="/usr/include/$(uname -m)-linux-gnu"

clang -O2 -g -Wall                     \
    -target bpf                         \
    -D__TARGET_ARCH_x86_64              \
    -I/usr/include                      \
    -I/usr/local/include                \
    -I"${ARCH_INCLUDE}"                 \
    -I"${KERNEL_INCLUDE}"               \
    -c "$BPF_SRC"                       \
    -o "$BPF_OBJ"

info "eBPF object compiled: $BPF_OBJ"

# Verify the object contains our XDP section
if ! llvm-objdump -h "$BPF_OBJ" 2>/dev/null | grep -q 'xdp'; then
    warn "Section 'xdp' not found in $BPF_OBJ — check clang output above"
fi

# ---------------------------------------------------------------------------
# Build Rust userspace daemon
# ---------------------------------------------------------------------------
info "Building sentinel-gate (release)..."
cd "$PROJECT_DIR"
cargo build --release 2>&1
info "Binary: $BINARY"

# ---------------------------------------------------------------------------
# Detach any existing XDP program on the interface (best effort)
# ---------------------------------------------------------------------------
if ip link show "$INTERFACE" &>/dev/null; then
    if ip link show "$INTERFACE" | grep -q 'xdp'; then
        warn "Existing XDP program on $INTERFACE — detaching..."
        ip link set "$INTERFACE" xdp off 2>/dev/null || true
    fi
else
    error "Interface '$INTERFACE' not found. Available interfaces:"$'\n'"$(ip link show | grep -oP '^\d+: \K[^:@]+')"
fi

# ---------------------------------------------------------------------------
# Launch daemon
# ---------------------------------------------------------------------------
info "Starting sentinel-gate on interface '$INTERFACE' (mode: $MODE, log: $LOG_LEVEL)"
echo ""

exec "$BINARY"                          \
    --interface  "$INTERFACE"           \
    --bpf-object "$BPF_OBJ"            \
    --signatures "$RULES"              \
    --mode       "$MODE"                \
    --log-level  "$LOG_LEVEL"

# Makefile — sentinel-gate
#
# Common targets:
#   make              — compile eBPF + Rust binary
#   make bpf          — compile only the eBPF C program
#   make build        — compile only the Rust userspace daemon
#   make run          — compile everything and run (requires root)
#   make run-native   — same but with XDP native/driver mode
#   make clean        — remove build artefacts
#   make verify       — dump BPF object sections (requires llvm-objdump)
#   make blocklist    — attach with example blocked IPs
#
# Attach command examples (after `make`):
#
#   # Generic SKB mode — works on any driver, slightly higher latency
#   sudo ./target/release/sentinel-gate --interface eth0 --mode skb
#
#   # Native driver mode — fastest, requires driver support (virtio, mlx5 …)
#   sudo ./target/release/sentinel-gate --interface eth0 --mode native
#
#   # With kernel-side IP blocklist entries
#   sudo ./target/release/sentinel-gate --interface eth0 \
#        --block-ip 198.51.100.1 --block-ip 203.0.113.42
#
#   # Verbose debug output
#   sudo ./target/release/sentinel-gate --interface eth0 --log-level debug
#
#   # Detach: kill the daemon (CTRL+C) — the XDP link object is dropped,
#   # which automatically removes the program from the interface.
#   # Manual detach if needed:
#   sudo ip link set eth0 xdp off

# ─── Configuration ──────────────────────────────────────────────────────────

INTERFACE  ?= eth0
MODE       ?= skb
LOG_LEVEL  ?= info

BPF_SRC    := ebpf/xdp_filter.c
BPF_OBJ    := ebpf/xdp_filter.o
RULES      := rules/signatures.json
BINARY     := target/release/sentinel-gate

CLANG      ?= clang
ARCH       := x86_64

# Detect kernel version for header path
KERNEL     := $(shell uname -r)
KERN_HDRS  := /usr/src/linux-headers-$(KERNEL)/include
ARCH_HDRS  := /usr/include/$(ARCH)-linux-gnu

CLANG_FLAGS := \
    -O2 -g -Wall                    \
    -target bpf                     \
    -D__TARGET_ARCH_$(ARCH)         \
    -D__x86_64__                    \
    -I/usr/include                  \
    -I$(ARCH_HDRS)                  \
    -I$(KERN_HDRS)

# ─── Targets ────────────────────────────────────────────────────────────────

.PHONY: all bpf build run run-native verify blocklist clean check-root check-deps

all: bpf build

# ── Compile eBPF C program → BPF ELF object ──────────────────────────────

bpf: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_SRC)
	@echo "[bpf]  Compiling $< → $@"
	$(CLANG) $(CLANG_FLAGS) -c $< -o $@
	@echo "[bpf]  Done: $@"

# ── Build Rust userspace daemon ───────────────────────────────────────────

build:
	@echo "[rust] Building sentinel-gate (release)"
	cargo build --release
	@echo "[rust] Binary: $(BINARY)"

# ── Run (SKB mode) ────────────────────────────────────────────────────────

run: check-root all
	@echo "[run]  Starting on $(INTERFACE) (mode=$(MODE), log=$(LOG_LEVEL))"
	sudo $(BINARY)              \
	    --interface $(INTERFACE) \
	    --bpf-object $(BPF_OBJ) \
	    --signatures $(RULES)   \
	    --mode $(MODE)          \
	    --log-level $(LOG_LEVEL)

# ── Run in native/driver XDP mode ────────────────────────────────────────

run-native: check-root all
	@echo "[run]  Starting on $(INTERFACE) (mode=native)"
	sudo $(BINARY)              \
	    --interface $(INTERFACE) \
	    --bpf-object $(BPF_OBJ) \
	    --signatures $(RULES)   \
	    --mode native           \
	    --log-level $(LOG_LEVEL)

# ── Attach with an example blocklist ─────────────────────────────────────

blocklist: check-root all
	sudo $(BINARY)                  \
	    --interface $(INTERFACE)     \
	    --bpf-object $(BPF_OBJ)     \
	    --signatures $(RULES)       \
	    --mode $(MODE)              \
	    --block-ip 198.51.100.1     \
	    --block-ip 203.0.113.42     \
	    --log-level $(LOG_LEVEL)

# ── Verify BPF object sections ────────────────────────────────────────────

verify: $(BPF_OBJ)
	@echo "[verify] BPF sections in $(BPF_OBJ):"
	llvm-objdump -h $(BPF_OBJ)
	@echo ""
	@echo "[verify] Maps:"
	llvm-objdump -s --section=.maps $(BPF_OBJ) 2>/dev/null || true

# ── Sanity checks ─────────────────────────────────────────────────────────

check-root:
	@if [ "$$(id -u)" -ne 0 ]; then \
	    echo "Error: XDP attachment requires root (CAP_NET_ADMIN / CAP_BPF)." >&2; \
	    echo "       Run: sudo make run" >&2; \
	    exit 1; \
	fi

check-deps:
	@echo "[deps] Checking prerequisites..."
	@command -v $(CLANG)  >/dev/null || { echo "Missing: clang"; exit 1; }
	@command -v cargo     >/dev/null || { echo "Missing: cargo (rustup)"; exit 1; }
	@command -v ip        >/dev/null || { echo "Missing: iproute2"; exit 1; }
	@echo "[deps] All OK"

# ── Clean ─────────────────────────────────────────────────────────────────

clean:
	rm -f $(BPF_OBJ)
	cargo clean

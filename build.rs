/// build.rs — compiles ebpf/xdp_filter.c into a BPF ELF object with clang.
///
/// Prerequisites on the host:
///   sudo apt install clang llvm linux-headers-$(uname -r) libbpf-dev
///
/// The compiled object is placed at ebpf/xdp_filter.o and loaded at runtime
/// by the aya userspace daemon.

use std::process::Command;

fn main() {
    let c_src  = "ebpf/xdp_filter.c";
    let bpf_obj = "ebpf/xdp_filter.o";

    // Re-run if the C source changes
    println!("cargo:rerun-if-changed={c_src}");

    // Detect the kernel include path automatically (best-effort)
    let uname = Command::new("uname")
        .arg("-r")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let kernel_include = format!("/usr/src/linux-headers-{uname}/include");

    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-Wall",
            // Target the BPF virtual machine, not the host CPU
            "-target", "bpf",
            // Tell BPF headers which arch we're generating for
            "-D__TARGET_ARCH_x86_64",
            // Fix wordsize detection in glibc headers when targeting BPF
            "-D__x86_64__",
            // Standard include paths
            "-I/usr/include",
            "-I/usr/local/include",
            "-I/usr/include/x86_64-linux-gnu",
            &format!("-I{kernel_include}"),
            // Input / output
            "-c", c_src,
            "-o", bpf_obj,
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:warning=eBPF object compiled successfully → {bpf_obj}");
        }
        Ok(s) => {
            // Don't fail the build so that `cargo check` / IDE tooling still works
            // without clang installed; the binary simply won't run.
            println!(
                "cargo:warning=clang exited with {s}. \
                 Install clang + libbpf-dev and rebuild before running sentinel-gate."
            );
        }
        Err(e) => {
            println!(
                "cargo:warning=Could not run clang ({e}). \
                 Install clang + libbpf-dev and rebuild before running sentinel-gate."
            );
        }
    }
}

# BPF open syscall interceptor (Rust / Aya)

Attaches eBPF tracepoint programs to `sys_enter_open` and `sys_enter_openat`. Each file open logs the **path** via `aya-log`, which the userspace loader prints to stdout.

## Requirements

- Linux with eBPF tracepoints (kernel 5.x+)
- Rust stable (for local builds)
- Docker with privileged mode (required on macOS/Windows via Docker Desktop's Linux VM)

## Quick start

```bash
docker compose build
docker compose up --abort-on-container-exit
```

Expected output includes lines like:

```text
open: /etc/hostname
```

when a process opens a file (the entrypoint runs `cat /etc/hostname` as a demo).

## Build locally (Linux)

Requires stable Rust, nightly (for eBPF), and `bpf-linker`:

```bash
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
cargo install bpf-linker
cargo build --release
sudo mount -t debugfs none /sys/kernel/debug
sudo ./target/release/bpf-example
```

In another terminal:

```bash
cat /etc/hostname
```

## Layout

| Path | Purpose |
|------|---------|
| `ebpf/src/open_trace.rs` | eBPF tracepoint programs (open/openat) |
| `src/main.rs` | Aya loader; attaches programs and prints logs |
| `build.rs` | Builds the eBPF object at compile time |
| `docker/entrypoint.sh` | Mounts debugfs, runs loader, triggers demo open |

## How it works

1. BPF programs attach to syscall tracepoints (observation only, not blocking).
2. Each hook reads the userspace filename from the tracepoint and logs `open: <path>`.
3. The Rust loader initializes `EbpfLogger` and flushes log lines to stdout.

On modern kernels, `sys_enter_open` is often missing — the loader treats it as optional and relies on `openat`.

To intercept and modify syscalls (block/redirect), you would need LSM BPF hooks or seccomp-bpf instead of tracepoints.

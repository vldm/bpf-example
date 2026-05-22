#!/bin/bash
set -euo pipefail

mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug

export RUST_LOG="${RUST_LOG:-info}"

echo "Starting open_trace BPF syscall interceptor..."
echo "Open any file in another shell (or wait for the demo below)."
echo

./target/release/bpf-example &
LOADER_PID=$!

cleanup() {
	kill "$LOADER_PID" 2>/dev/null || true
	wait "$LOADER_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 1

echo "Demo: opening /etc/hostname"
cat /etc/hostname >/dev/null
sleep 1

echo
echo "Interceptor running. Press Ctrl+C to stop."
wait "$LOADER_PID"

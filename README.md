# tailtrace

**The 15-Minute Database Latency Profiler** — a single-binary Go + CO-RE eBPF (`cilium/ebpf`) CLI that attaches to local PostgreSQL or ClickHouse instances and reports the top slowest latency events across storage, network, and scheduling.

## Tracked eBPF Signals

- **`vfs_read` / `vfs_write` / `fsync`** (`kprobe` + `kretprobe`): Captures file read/write/WAL-flush stalls with kernel dentry & `/proc/<pid>/fd` path resolution.
- **`tcp_retransmit_skb`** (`tracepoint` + `tcp_sendmsg`/`tcp_recvmsg` socket ownership): Attributes TCP retransmissions (with socket SRTT) to database processes even when triggered in softirq.
- **`sched_switch`** (`tracepoint`): Tracks off-CPU scheduler and lock wait stalls for tracked database threads.
- **`block_rq_issue` / `block_rq_complete`** (`tracepoint`): Measures block device queue + disk I/O latency by device and sector.
- **`mm_filemap_add_to_page_cache`** (`tracepoint`): Counts page cache misses per database process.

## Build

Requires `go`, `clang`, `bpftool` (for `vmlinux.h` generation), and Linux BTF (`/sys/kernel/btf/vmlinux`).

```bash
make generate
make build
```

## Usage

```bash
# Auto-discover Postgres & ClickHouse, capture for 15s, print Top 3 slowest per signal
sudo ./bin/tailtrace

# Target only Postgres for 15 minutes with live streaming
sudo ./bin/tailtrace --target postgres --duration 15m --live

# Target specific PIDs and export JSON
sudo ./bin/tailtrace --pid 1234,1235 --duration 30s --json-out report.json

# Trace all processes on the host (useful for testing without a running DB)
sudo ./bin/tailtrace --all-procs --duration 5s --top 3
```

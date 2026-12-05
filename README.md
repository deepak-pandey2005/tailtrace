# tailtrace

**The 15-Minute Database Latency Profiler** — a single-binary Go + CO-RE eBPF (`cilium/ebpf`) CLI that attaches to local PostgreSQL or ClickHouse instances and reports true P50/P95/P99 latency histograms alongside the top slowest events across storage, network, and scheduling.

## Tracked eBPF Signals

- **`vfs_read` / `vfs_write` / `fsync`** (`kprobe` + `kretprobe`): Captures file read/write/WAL-flush stalls with kernel dentry & `/proc/<pid>/fd` path resolution.
- **`tcp_retransmit_skb`** (`tracepoint` + `tcp_sendmsg`/`tcp_recvmsg` socket ownership): Attributes TCP retransmissions (with socket SRTT) to database processes even when triggered in softirq.
- **`sched_switch`** (`tracepoint` + `bpf_get_stackid`): Tracks off-CPU scheduler/lock wait latency with accurate TGID attribution and kernel stack traces resolved via `/proc/kallsyms`.
- **`block_rq_issue` / `block_rq_complete`** (`tracepoint`): Measures block device queue + disk I/O latency by device and sector.
- **`mm_filemap_add_to_page_cache`** (`tracepoint`): Counts page cache misses per database process.
- **In-kernel Log2 Histograms**: Per-CPU 64-bucket log2 latency histograms compute accurate `AVG`, `P50`, `P95`, `P99`, and `MAX` latencies even for events below `--min-latency`.
- **DB Session Enrichment**: Parses `/proc/<pid>/cmdline` to tag Postgres backend events with `[user@db:COMMAND]` or worker role (`walwriter`, `checkpointer`, etc.).

## Build

Requires `go` (1.22+), and optionally `clang` + `bpftool` + `/sys/kernel/btf/vmlinux` if regenerating eBPF bytecode.

```bash
# Run vet, race-enabled tests, and build bin/tailtrace
make all

# Or build directly (uses pre-generated eBPF bytecode embedded in internal/ebpf)
make build

# Install to /usr/local/bin/tailtrace
sudo make install

# Regenerate vmlinux.h and eBPF bytecode from local kernel BTF
make generate

# Build release tarball + SHA256 checksum in dist/
make release
```

## Usage

Run without flags for the **step-by-step interactive setup wizard**, or pass flags directly:

```bash
# Interactive step-by-step wizard (no flags needed)
sudo ./bin/tailtrace

# Auto-discover Postgres & ClickHouse, capture for 15s, print Top 3 slowest per signal
sudo ./bin/tailtrace --target all --duration 15s

# 15-minute Postgres capture with a refreshing Top-N live dashboard every 2s
sudo ./bin/tailtrace --target postgres --duration 15m --interval 2s

# Stream individual slow events in real time
sudo ./bin/tailtrace --target postgres --duration 1m --live

# Target specific PIDs and export JSON
sudo ./bin/tailtrace --pid 1234,1235 --duration 30s --json-out report.json

# Trace all processes on the host (useful for testing without a running DB)
sudo ./bin/tailtrace --all-procs --duration 5s --top 3

# Generate temporary local I/O data while profiling (auto-cleans on exit)
sudo ./bin/tailtrace --workload temp --workload-size 32 --duration 10s

# Generate temporary table data in Postgres or ClickHouse while profiling (auto-drops table on exit)
sudo ./bin/tailtrace --target postgres --workload db --dsn "postgres://postgres:postgres@localhost:5432/postgres" --workload-rows 25000 --duration 30s
sudo ./bin/tailtrace --target clickhouse --workload db --dsn "http://localhost:8123" --workload-rows 50000 --duration 30s
```

// SPDX-License-Identifier: GPL-2.0 OR MIT
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define AF_INET  2
#define AF_INET6 10
#define TASK_RUNNING 0
#define MAX_STACK_DEPTH 16
#define HIST_BUCKETS 64

enum event_type {
	EVENT_VFS_READ        = 1,
	EVENT_VFS_WRITE       = 2,
	EVENT_FSYNC           = 3,
	EVENT_TCP_RETRANSMIT  = 4,
	EVENT_OFFCPU          = 5,
	EVENT_BLOCK_IO        = 6,
	EVENT_PAGE_CACHE_MISS = 7,
};

struct tailtrace_config {
	__u64 min_lat_ns;
	__u8  filter_pids;
	__u8  pad[7];
};

struct tailtrace_stat {
	__u64 count;
	__u64 total_ns;
	__u64 max_ns;
	__u64 bytes;
	__u64 hist[HIST_BUCKETS];
};

struct tailtrace_event {
	__u64 timestamp_ns;
	__u64 duration_ns;
	__u64 bytes;
	__u64 sector;
	__u32 pid;
	__u32 tid;
	__u32 dev;
	__s32 stack_id;
	__u16 sport;
	__u16 dport;
	__u8  type;
	__u8  family;
	__u8  err_or_state;
	__u8  pad;
	__u8  saddr[16];
	__u8  daddr[16];
	char  comm[16];
	char  name[32];
};

struct vfs_inflight {
	__u64 ts;
	__u64 size;
	__u32 dev;
	__u32 pad;
	char  name[32];
};

struct offcpu_inflight {
	__u64 ts;
	__u32 tgid;
	__s32 stack_id;
};

struct block_key {
	__u32 dev;
	__u32 pad;
	__u64 sector;
};

struct block_inflight {
	__u64 ts;
	__u64 bytes;
	__u32 pid;
	__u32 tid;
	char  comm[16];
	char  rwbs[10];
	__u8  pad[6];
};

struct sock_owner {
	__u32 pid;
	__u32 tid;
	char  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tailtrace_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} target_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, struct tailtrace_stat);
} stats_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 16384);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
} stack_traces SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); // (u64)tid << 8 | event_type
	__type(value, struct vfs_inflight);
} inflight_vfs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // tid
	__type(value, struct offcpu_inflight);
} inflight_offcpu SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct block_key);
	__type(value, struct block_inflight);
} inflight_block SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); // struct sock *
	__type(value, struct sock_owner);
} sock_owners SEC(".maps");

static __always_inline const struct tailtrace_config *get_config(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&config_map, &zero);
}

static __always_inline bool is_pid_tracked(__u32 tgid)
{
	const struct tailtrace_config *cfg = get_config();
	if (!cfg || !cfg->filter_pids)
		return true;
	__u8 *found = bpf_map_lookup_elem(&target_pids, &tgid);
	return found != NULL;
}

static __always_inline __u32 log2_u64(__u64 v)
{
	__u32 r = 0;
	if (v >= (1ULL << 32)) { v >>= 32; r += 32; }
	if (v >= (1ULL << 16)) { v >>= 16; r += 16; }
	if (v >= (1ULL << 8))  { v >>= 8;  r += 8;  }
	if (v >= (1ULL << 4))  { v >>= 4;  r += 4;  }
	if (v >= (1ULL << 2))  { v >>= 2;  r += 2;  }
	if (v >= (1ULL << 1))  {           r += 1;  }
	return r;
}

static __always_inline void record_stat(__u32 type, __u64 duration_ns, __u64 bytes)
{
	if (type >= 8)
		return;
	struct tailtrace_stat *st = bpf_map_lookup_elem(&stats_map, &type);
	if (!st)
		return;
	st->count += 1;
	st->total_ns += duration_ns;
	st->bytes += bytes;
	if (duration_ns > st->max_ns)
		st->max_ns = duration_ns;
	if (duration_ns > 0) {
		__u32 bucket = log2_u64(duration_ns);
		if (bucket < HIST_BUCKETS)
			st->hist[bucket] += 1;
	} else {
		st->hist[0] += 1;
	}
}

static __always_inline bool passes_min_lat(__u64 duration_ns)
{
	const struct tailtrace_config *cfg = get_config();
	if (!cfg)
		return true;
	return duration_ns >= cfg->min_lat_ns;
}

static __always_inline void fill_dentry_name(struct file *file, char *dst, int sz, __u32 *dev_out)
{
	if (!file)
		return;
	struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	if (dentry) {
		const unsigned char *qname = BPF_CORE_READ(dentry, d_name.name);
		if (qname)
			bpf_probe_read_kernel_str(dst, sz, qname);
	}
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (inode && dev_out) {
		struct super_block *sb = BPF_CORE_READ(inode, i_sb);
		if (sb)
			*dev_out = BPF_CORE_READ(sb, s_dev);
	}
}

static __always_inline int enter_vfs(__u8 type, struct file *file, __u64 size)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 tid = (__u32)id;

	if (!is_pid_tracked(tgid))
		return 0;

	struct vfs_inflight val = {};
	val.ts = bpf_ktime_get_ns();
	val.size = size;
	fill_dentry_name(file, val.name, sizeof(val.name), &val.dev);

	// Skip kernel pseudo-FDs like [signalfd], [eventfd], [timerfd], [pidfd]
	if (val.name[0] == '[')
		return 0;

	__u64 key = ((__u64)tid << 8) | type;
	bpf_map_update_elem(&inflight_vfs, &key, &val, BPF_ANY);
	return 0;
}

static __always_inline int exit_vfs(__u8 type, long ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 tid = (__u32)id;
	__u64 key = ((__u64)tid << 8) | type;

	struct vfs_inflight *val = bpf_map_lookup_elem(&inflight_vfs, &key);
	if (!val)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 dur = now > val->ts ? (now - val->ts) : 0;
	__u64 bytes = ret > 0 ? (__u64)ret : val->size;

	record_stat(type, dur, bytes);

	if (passes_min_lat(dur)) {
		struct tailtrace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->timestamp_ns = now;
			e->duration_ns = dur;
			e->bytes = bytes;
			e->pid = tgid;
			e->tid = tid;
			e->dev = val->dev;
			e->stack_id = -1;
			e->type = type;
			bpf_get_current_comm(&e->comm, sizeof(e->comm));
			__builtin_memcpy(e->name, val->name, sizeof(e->name));
			bpf_ringbuf_submit(e, 0);
		}
	}

	bpf_map_delete_elem(&inflight_vfs, &key);
	return 0;
}

SEC("kprobe/vfs_read")
int BPF_KPROBE(kp_vfs_read, struct file *file, char *buf, size_t count)
{
	return enter_vfs(EVENT_VFS_READ, file, count);
}

SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(krp_vfs_read, ssize_t ret)
{
	return exit_vfs(EVENT_VFS_READ, ret);
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(kp_vfs_write, struct file *file, const char *buf, size_t count)
{
	return enter_vfs(EVENT_VFS_WRITE, file, count);
}

SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(krp_vfs_write, ssize_t ret)
{
	return exit_vfs(EVENT_VFS_WRITE, ret);
}

static __always_inline int enter_fsync_fd(__u64 fd)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 tid = (__u32)id;

	if (!is_pid_tracked(tgid))
		return 0;

	struct vfs_inflight val = {};
	val.ts = bpf_ktime_get_ns();
	val.size = fd;
	val.name[0] = 'f';
	val.name[1] = 'd';
	val.name[2] = ':';

	__u64 key = ((__u64)tid << 8) | EVENT_FSYNC;
	bpf_map_update_elem(&inflight_vfs, &key, &val, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fsync")
int tp_sys_enter_fsync(struct trace_event_raw_sys_enter *ctx)
{
	return enter_fsync_fd(ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_exit_fsync")
int tp_sys_exit_fsync(struct trace_event_raw_sys_exit *ctx)
{
	return exit_vfs(EVENT_FSYNC, 0);
}

SEC("tracepoint/syscalls/sys_enter_fdatasync")
int tp_sys_enter_fdatasync(struct trace_event_raw_sys_enter *ctx)
{
	return enter_fsync_fd(ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_exit_fdatasync")
int tp_sys_exit_fdatasync(struct trace_event_raw_sys_exit *ctx)
{
	return exit_vfs(EVENT_FSYNC, 0);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kp_tcp_sendmsg, struct sock *sk)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	if (!is_pid_tracked(tgid) || !sk)
		return 0;

	struct sock_owner owner = {};
	owner.pid = tgid;
	owner.tid = (__u32)id;
	bpf_get_current_comm(&owner.comm, sizeof(owner.comm));
	__u64 sk_key = (__u64)sk;
	bpf_map_update_elem(&sock_owners, &sk_key, &owner, BPF_ANY);
	return 0;
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kp_tcp_recvmsg, struct sock *sk)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	if (!is_pid_tracked(tgid) || !sk)
		return 0;

	struct sock_owner owner = {};
	owner.pid = tgid;
	owner.tid = (__u32)id;
	bpf_get_current_comm(&owner.comm, sizeof(owner.comm));
	__u64 sk_key = (__u64)sk;
	bpf_map_update_elem(&sock_owners, &sk_key, &owner, BPF_ANY);
	return 0;
}

SEC("tracepoint/tcp/tcp_retransmit_skb")
int tp_tcp_retransmit_skb(struct trace_event_raw_tcp_retransmit_skb *ctx)
{
	__u64 sk_key = (__u64)ctx->skaddr;
	struct sock_owner *owner = bpf_map_lookup_elem(&sock_owners, &sk_key);

	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 tid = (__u32)id;

	if (owner) {
		tgid = owner->pid;
		tid = owner->tid;
	} else if (!is_pid_tracked(tgid)) {
		return 0;
	}

	if (!is_pid_tracked(tgid))
		return 0;

	__u64 srtt_ns = 0;
	if (ctx->skaddr) {
		__u32 srtt_us = BPF_CORE_READ((const struct tcp_sock *)ctx->skaddr, srtt_us);
		srtt_ns = ((__u64)(srtt_us >> 3)) * 1000ULL;
	}

	record_stat(EVENT_TCP_RETRANSMIT, srtt_ns, 0);

	struct tailtrace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->timestamp_ns = bpf_ktime_get_ns();
	e->duration_ns = srtt_ns;
	e->pid = tgid;
	e->tid = tid;
	e->stack_id = -1;
	e->type = EVENT_TCP_RETRANSMIT;
	e->family = (__u8)ctx->family;
	e->sport = ctx->sport;
	e->dport = ctx->dport;
	e->err_or_state = (__u8)ctx->state;

	if (ctx->family == AF_INET) {
		__builtin_memcpy(e->saddr, ctx->saddr, 4);
		__builtin_memcpy(e->daddr, ctx->daddr, 4);
	} else if (ctx->family == AF_INET6) {
		__builtin_memcpy(e->saddr, ctx->saddr_v6, 16);
		__builtin_memcpy(e->daddr, ctx->daddr_v6, 16);
	}

	if (owner)
		__builtin_memcpy(e->comm, owner->comm, sizeof(e->comm));
	else
		bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/sched/sched_switch")
int tp_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u64 now = bpf_ktime_get_ns();

	// Record prev going off-CPU if it belongs to a tracked process and isn't running
	__u32 prev_tid = (__u32)ctx->prev_pid;
	if (prev_tid > 0 && ctx->prev_state != TASK_RUNNING) {
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		__u32 prev_tgid = BPF_CORE_READ(task, tgid);
		if (is_pid_tracked(prev_tgid)) {
			struct offcpu_inflight val = {};
			val.ts = now;
			val.tgid = prev_tgid;
			val.stack_id = (__s32)bpf_get_stackid(ctx, &stack_traces, 0);
			bpf_map_update_elem(&inflight_offcpu, &prev_tid, &val, BPF_ANY);
		}
	}

	// Check if next was waiting off-CPU
	__u32 next_tid = (__u32)ctx->next_pid;
	if (next_tid > 0) {
		struct offcpu_inflight *val = bpf_map_lookup_elem(&inflight_offcpu, &next_tid);
		if (val) {
			__u64 dur = now > val->ts ? (now - val->ts) : 0;
			__u32 tgid = val->tgid;
			__s32 stack_id = val->stack_id;
			bpf_map_delete_elem(&inflight_offcpu, &next_tid);

			record_stat(EVENT_OFFCPU, dur, 0);

			if (passes_min_lat(dur)) {
				struct tailtrace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
				if (e) {
					__builtin_memset(e, 0, sizeof(*e));
					e->timestamp_ns = now;
					e->duration_ns = dur;
					e->pid = tgid;
					e->tid = next_tid;
					e->stack_id = stack_id;
					e->type = EVENT_OFFCPU;
					bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), ctx->next_comm);
					bpf_ringbuf_submit(e, 0);
				}
			}
		}
	}

	return 0;
}

SEC("tracepoint/block/block_rq_issue")
int tp_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	if (!is_pid_tracked(tgid))
		return 0;

	struct block_key key = {};
	key.dev = ctx->dev;
	key.sector = ctx->sector;

	struct block_inflight val = {};
	val.ts = bpf_ktime_get_ns();
	val.bytes = ctx->bytes;
	val.pid = tgid;
	val.tid = (__u32)id;
	bpf_probe_read_kernel_str(val.comm, sizeof(val.comm), ctx->comm);
	__builtin_memcpy(val.rwbs, ctx->rwbs, sizeof(val.rwbs));

	bpf_map_update_elem(&inflight_block, &key, &val, BPF_ANY);
	return 0;
}

SEC("tracepoint/block/block_rq_complete")
int tp_block_rq_complete(struct trace_event_raw_block_rq_completion *ctx)
{
	struct block_key key = {};
	key.dev = ctx->dev;
	key.sector = ctx->sector;

	struct block_inflight *val = bpf_map_lookup_elem(&inflight_block, &key);
	if (!val)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 dur = now > val->ts ? (now - val->ts) : 0;

	record_stat(EVENT_BLOCK_IO, dur, val->bytes);

	if (passes_min_lat(dur)) {
		struct tailtrace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->timestamp_ns = now;
			e->duration_ns = dur;
			e->bytes = val->bytes;
			e->sector = ctx->sector;
			e->pid = val->pid;
			e->tid = val->tid;
			e->dev = ctx->dev;
			e->stack_id = -1;
			e->type = EVENT_BLOCK_IO;
			__builtin_memcpy(e->comm, val->comm, sizeof(e->comm));
			__builtin_memcpy(e->name, val->rwbs, sizeof(val->rwbs));
			bpf_ringbuf_submit(e, 0);
		}
	}

	bpf_map_delete_elem(&inflight_block, &key);
	return 0;
}

SEC("tracepoint/filemap/mm_filemap_add_to_page_cache")
int tp_page_cache_miss(struct trace_event_raw_mm_filemap_op_page_cache *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	if (!is_pid_tracked(tgid))
		return 0;

	record_stat(EVENT_PAGE_CACHE_MISS, 0, 4096);
	return 0;
}

package profiler

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/deepak/tailtrace/internal/discovery"
	ebpfgen "github.com/deepak/tailtrace/internal/ebpf"
)

// EventType mirrors enum event_type in bpf/tailtrace.c.
type EventType uint8

const (
	EventVFSRead        EventType = 1
	EventVFSWrite       EventType = 2
	EventFsync          EventType = 3
	EventTCPRetransmit  EventType = 4
	EventOffCPU         EventType = 5
	EventBlockIO        EventType = 6
	EventPageCacheMiss  EventType = 7
)

const (
	afInet  = 2
	afInet6 = 10
)

func (t EventType) String() string {
	switch t {
	case EventVFSRead:
		return "vfs_read"
	case EventVFSWrite:
		return "vfs_write"
	case EventFsync:
		return "fsync"
	case EventTCPRetransmit:
		return "tcp_retransmit"
	case EventOffCPU:
		return "off_cpu"
	case EventBlockIO:
		return "block_io"
	case EventPageCacheMiss:
		return "page_cache_miss"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// RawEvent matches struct tailtrace_event in bpf/tailtrace.c (136 bytes with 8-byte alignment).
type RawEvent struct {
	TimestampNs uint64
	DurationNs  uint64
	Bytes       uint64
	Sector      uint64
	PID         uint32
	TID         uint32
	Dev         uint32
	Sport       uint16
	Dport       uint16
	Type        uint8
	Family      uint8
	ErrOrState  uint8
	Pad         uint8
	Saddr       [16]byte
	Daddr       [16]byte
	Comm        [16]byte
	Name        [32]byte
	TrailingPad [4]byte
}

// Event is the decoded, enriched latency event.
type Event struct {
	Timestamp  time.Time `json:"timestamp"`
	Type       EventType `json:"type_id"`
	TypeName   string    `json:"type"`
	DurationNs uint64    `json:"duration_ns"`
	DurationMs float64   `json:"duration_ms"`
	PID        uint32    `json:"pid"`
	TID        uint32    `json:"tid"`
	Comm       string    `json:"comm"`
	Target     string    `json:"target"`
	Bytes      uint64    `json:"bytes,omitempty"`
	Details    string    `json:"details,omitempty"`
}

// StatSummary holds aggregated per-event-type statistics from kernel per-CPU maps.
type StatSummary struct {
	Type     EventType `json:"type_id"`
	TypeName string    `json:"type"`
	Count    uint64    `json:"count"`
	TotalNs  uint64    `json:"total_ns"`
	MaxNs    uint64    `json:"max_ns"`
	AvgNs    uint64    `json:"avg_ns"`
	Bytes    uint64    `json:"bytes"`
}

// ReportData is the complete output of a profiling session.
type ReportData struct {
	StartedAt  time.Time              `json:"started_at"`
	EndedAt    time.Time              `json:"ended_at"`
	Duration   string                 `json:"duration"`
	Target     string                 `json:"target"`
	Processes  []discovery.ProcessInfo `json:"processes"`
	TopN       int                    `json:"top_n"`
	TopEvents  map[string][]Event     `json:"top_events"`
	Stats      []StatSummary          `json:"stats"`
}

// TopNTracker keeps the top K slowest events per EventType.
type TopNTracker struct {
	mu     sync.Mutex
	limit  int
	events map[EventType][]Event
}

func NewTopNTracker(limit int) *TopNTracker {
	if limit <= 0 {
		limit = 3
	}
	return &TopNTracker{
		limit:  limit,
		events: make(map[EventType][]Event),
	}
}

func (t *TopNTracker) Add(ev Event) {
	t.mu.Lock()
	defer t.mu.Unlock()

	list := append(t.events[ev.Type], ev)
	sort.Slice(list, func(i, j int) bool {
		if list[i].DurationNs == list[j].DurationNs {
			return list[i].Timestamp.After(list[j].Timestamp)
		}
		return list[i].DurationNs > list[j].DurationNs
	})
	if len(list) > t.limit {
		list = list[:t.limit]
	}
	t.events[ev.Type] = list
}

func (t *TopNTracker) Snapshot() map[string][]Event {
	t.mu.Lock()
	defer t.mu.Unlock()

	out := make(map[string][]Event, len(t.events))
	for k, v := range t.events {
		cp := make([]Event, len(v))
		copy(cp, v)
		out[k.String()] = cp
	}
	return out
}

// Options configures a profiling run.
type Options struct {
	Target      discovery.TargetKind
	PIDs        []uint32
	Duration    time.Duration
	MinLatency  time.Duration
	TopN        int
	AllProcs    bool
	OnEvent     func(Event)
}

// Run attaches eBPF probes, collects events until ctx is cancelled, and returns the report.
func Run(ctx context.Context, opts Options) (*ReportData, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs ebpfgen.TailtraceObjects
	if err := ebpfgen.LoadTailtraceObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()

	var procs []discovery.ProcessInfo
	pidSet := make(map[uint32]struct{})
	for _, p := range opts.PIDs {
		pidSet[p] = struct{}{}
	}

	if !opts.AllProcs && len(pidSet) == 0 {
		discovered, err := discovery.FindDBProcesses(opts.Target)
		if err != nil {
			return nil, fmt.Errorf("discover DB processes: %w", err)
		}
		procs = discovered
		for _, p := range discovered {
			pidSet[p.PID] = struct{}{}
		}
	}

	// Write config_map
	cfg := ebpfgen.TailtraceTailtraceConfig{
		MinLatNs: uint64(opts.MinLatency.Nanoseconds()),
	}
	if !opts.AllProcs {
		cfg.FilterPids = 1
	}
	var zero uint32
	if err := objs.ConfigMap.Put(&zero, &cfg); err != nil {
		return nil, fmt.Errorf("update config_map: %w", err)
	}

	// Populate target_pids
	one := uint8(1)
	for pid := range pidSet {
		if err := objs.TargetPids.Put(&pid, &one); err != nil {
			return nil, fmt.Errorf("add pid %d to target_pids: %w", pid, err)
		}
	}

	links, err := attachProbes(&objs)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	defer rd.Close()

	// Periodically refresh DB child PIDs when auto-discovering
	if !opts.AllProcs && len(opts.PIDs) == 0 {
		go refreshTargetPIDs(ctx, opts.Target, &objs, pidSet)
	}

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	startedAt := time.Now()
	tracker := NewTopNTracker(opts.TopN)
	fdCache := make(map[uint32]map[string]string)

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				break
			}
			continue
		}

		var raw RawEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}

		ev := decodeEvent(&raw, fdCache)
		tracker.Add(ev)
		if opts.OnEvent != nil {
			opts.OnEvent(ev)
		}
	}

	endedAt := time.Now()
	stats := readStats(&objs)

	targetLabel := string(opts.Target)
	if opts.AllProcs {
		targetLabel = "all-processes"
	} else if len(opts.PIDs) > 0 {
		targetLabel = fmt.Sprintf("pids:%v", opts.PIDs)
	}

	return &ReportData{
		StartedAt: startedAt,
		EndedAt:   endedAt,
		Duration:  endedAt.Sub(startedAt).Round(time.Millisecond).String(),
		Target:    targetLabel,
		Processes: procs,
		TopN:      opts.TopN,
		TopEvents: tracker.Snapshot(),
		Stats:     stats,
	}, nil
}

func attachProbes(objs *ebpfgen.TailtraceObjects) ([]link.Link, error) {
	type probeSpec struct {
		name string
		fn   func() (link.Link, error)
	}
	specs := []probeSpec{
		{"kprobe/vfs_read", func() (link.Link, error) { return link.Kprobe("vfs_read", objs.KpVfsRead, nil) }},
		{"kretprobe/vfs_read", func() (link.Link, error) { return link.Kretprobe("vfs_read", objs.KrpVfsRead, nil) }},
		{"kprobe/vfs_write", func() (link.Link, error) { return link.Kprobe("vfs_write", objs.KpVfsWrite, nil) }},
		{"kretprobe/vfs_write", func() (link.Link, error) { return link.Kretprobe("vfs_write", objs.KrpVfsWrite, nil) }},
		{"kprobe/vfs_fsync_range", func() (link.Link, error) { return link.Kprobe("vfs_fsync_range", objs.KpVfsFsync, nil) }},
		{"kretprobe/vfs_fsync_range", func() (link.Link, error) { return link.Kretprobe("vfs_fsync_range", objs.KrpVfsFsync, nil) }},
		{"kprobe/tcp_sendmsg", func() (link.Link, error) { return link.Kprobe("tcp_sendmsg", objs.KpTcpSendmsg, nil) }},
		{"kprobe/tcp_recvmsg", func() (link.Link, error) { return link.Kprobe("tcp_recvmsg", objs.KpTcpRecvmsg, nil) }},
		{"tp/tcp_retransmit_skb", func() (link.Link, error) { return link.Tracepoint("tcp", "tcp_retransmit_skb", objs.TpTcpRetransmitSkb, nil) }},
		{"tp/sched_switch", func() (link.Link, error) { return link.Tracepoint("sched", "sched_switch", objs.TpSchedSwitch, nil) }},
		{"tp/block_rq_issue", func() (link.Link, error) { return link.Tracepoint("block", "block_rq_issue", objs.TpBlockRqIssue, nil) }},
		{"tp/block_rq_complete", func() (link.Link, error) { return link.Tracepoint("block", "block_rq_complete", objs.TpBlockRqComplete, nil) }},
		{"tp/mm_filemap_add_to_page_cache", func() (link.Link, error) {
			return link.Tracepoint("filemap", "mm_filemap_add_to_page_cache", objs.TpPageCacheMiss, nil)
		}},
	}

	var links []link.Link
	for _, s := range specs {
		l, err := s.fn()
		if err != nil {
			for _, prev := range links {
				_ = prev.Close()
			}
			return nil, fmt.Errorf("attach %s: %w", s.name, err)
		}
		links = append(links, l)
	}
	return links, nil
}

func refreshTargetPIDs(ctx context.Context, target discovery.TargetKind, objs *ebpfgen.TailtraceObjects, known map[uint32]struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	one := uint8(1)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			procs, err := discovery.FindDBProcesses(target)
			if err != nil {
				continue
			}
			for _, p := range procs {
				if _, ok := known[p.PID]; !ok {
					known[p.PID] = struct{}{}
					_ = objs.TargetPids.Put(&p.PID, &one)
				}
			}
		}
	}
}

func readStats(objs *ebpfgen.TailtraceObjects) []StatSummary {
	types := []EventType{
		EventVFSRead,
		EventVFSWrite,
		EventFsync,
		EventTCPRetransmit,
		EventOffCPU,
		EventBlockIO,
		EventPageCacheMiss,
	}

	var out []StatSummary
	for _, t := range types {
		key := uint32(t)
		var perCPU []ebpfgen.TailtraceTailtraceStat
		if err := objs.StatsMap.Lookup(&key, &perCPU); err != nil {
			continue
		}
		var sum StatSummary
		sum.Type = t
		sum.TypeName = t.String()
		for _, c := range perCPU {
			sum.Count += c.Count
			sum.TotalNs += c.TotalNs
			sum.Bytes += c.Bytes
			if c.MaxNs > sum.MaxNs {
				sum.MaxNs = c.MaxNs
			}
		}
		if sum.Count > 0 {
			sum.AvgNs = sum.TotalNs / sum.Count
		}
		out = append(out, sum)
	}
	return out
}

func decodeEvent(raw *RawEvent, fdCache map[uint32]map[string]string) Event {
	evType := EventType(raw.Type)
	comm := cString(raw.Comm[:])
	name := cString(raw.Name[:])

	ev := Event{
		Timestamp:  time.Now(),
		Type:       evType,
		TypeName:   evType.String(),
		DurationNs: raw.DurationNs,
		DurationMs: float64(raw.DurationNs) / 1e6,
		PID:        raw.PID,
		TID:        raw.TID,
		Comm:       comm,
		Bytes:      raw.Bytes,
	}

	switch evType {
	case EventVFSRead, EventVFSWrite, EventFsync:
		ev.Target = resolveName(raw.PID, name, fdCache)
		if raw.Bytes > 0 {
			ev.Details = fmt.Sprintf("%d B", raw.Bytes)
		}
	case EventTCPRetransmit:
		src := formatIP(raw.Family, raw.Saddr)
		dst := formatIP(raw.Family, raw.Daddr)
		ev.Target = fmt.Sprintf("%s:%d -> %s:%d", src, raw.Sport, dst, raw.Dport)
		ev.Details = fmt.Sprintf("srtt=%.2fms state=%d", float64(raw.DurationNs)/1e6, raw.ErrOrState)
	case EventOffCPU:
		ev.Target = fmt.Sprintf("tid=%d (%s)", raw.TID, comm)
		ev.Details = "scheduler/lock wait"
	case EventBlockIO:
		major := raw.Dev >> 20
		minor := raw.Dev & ((1 << 20) - 1)
		ev.Target = fmt.Sprintf("dev(%d:%d) %s", major, minor, name)
		ev.Details = fmt.Sprintf("sector=%d bytes=%d", raw.Sector, raw.Bytes)
	}

	return ev
}

func resolveName(pid uint32, dentryName string, fdCache map[uint32]map[string]string) string {
	if dentryName == "" {
		return "<unknown>"
	}
	files, ok := fdCache[pid]
	if !ok {
		files = discovery.ResolveOpenFiles(pid)
		fdCache[pid] = files
	}
	if full, found := files[dentryName]; found {
		return full
	}
	return dentryName
}

func formatIP(family uint8, addr [16]byte) string {
	switch family {
	case afInet:
		return netip.AddrFrom4([4]byte(addr[:4])).String()
	case afInet6:
		return netip.AddrFrom16(addr).String()
	default:
		return "?"
	}
}

func cString(b []byte) string {
	idx := bytes.IndexByte(b, 0)
	if idx == -1 {
		return strings.TrimSpace(string(b))
	}
	return strings.TrimSpace(string(b[:idx]))
}

package profiler

import (
	"testing"
	"time"
)

func TestTopNTracker(t *testing.T) {
	tracker := NewTopNTracker(3)

	durations := []uint64{100, 500, 200, 900, 50, 750}
	for i, d := range durations {
		tracker.Add(Event{
			Timestamp:  time.Now().Add(time.Duration(i) * time.Millisecond),
			Type:       EventVFSRead,
			TypeName:   EventVFSRead.String(),
			DurationNs: d,
			DurationMs: float64(d) / 1e6,
			PID:        100,
			Comm:       "postgres",
			Target:     "base/16384",
		})
	}

	snap := tracker.Snapshot()
	top := snap[EventVFSRead.String()]
	if len(top) != 3 {
		t.Fatalf("expected 3 events, got %d", len(top))
	}
	if top[0].DurationNs != 900 || top[1].DurationNs != 750 || top[2].DurationNs != 500 {
		t.Fatalf("unexpected top 3 order: %+v", top)
	}
}

func TestFormatIP(t *testing.T) {
	var v4 [16]byte
	copy(v4[:4], []byte{127, 0, 0, 1})
	if got := formatIP(afInet, v4); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1, got %s", got)
	}
}

func TestComputePercentileNs(t *testing.T) {
	hist := make([]uint64, 64)
	// 50 samples in bucket 10 ([1024, 2047])
	hist[10] = 50
	// 45 samples in bucket 12 ([4096, 8191])
	hist[12] = 45
	// 5 samples in bucket 20 ([1048576, 2097151])
	hist[20] = 5

	p50 := ComputePercentileNs(hist, 100, 0.50)
	if p50 < 1024 || p50 > 2047 {
		t.Fatalf("expected p50 in [1024, 2047], got %d", p50)
	}
	p95 := ComputePercentileNs(hist, 100, 0.95)
	if p95 < 4096 || p95 > 8191 {
		t.Fatalf("expected p95 in [4096, 8191], got %d", p95)
	}
	p99 := ComputePercentileNs(hist, 100, 0.99)
	if p99 < 1048576 || p99 > 2097151 {
		t.Fatalf("expected p99 in [1048576, 2097151], got %d", p99)
	}
}

func TestIsIdleWaitStack(t *testing.T) {
	if !isIdleWaitStack([]string{"__schedule+0x6f2", "do_epoll_wait+0x534"}) {
		t.Fatal("expected do_epoll_wait stack to be classified as idle wait")
	}
	if isIdleWaitStack([]string{"__schedule+0x6f2", "futex_wait_queue+0x60"}) {
		t.Fatal("did not expect futex_wait_queue stack to be classified as idle wait")
	}
}

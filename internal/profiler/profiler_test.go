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

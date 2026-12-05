package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/deepak/tailtrace/internal/profiler"
)

// FormatDurationNs formats nanoseconds into a human-readable string.
func FormatDurationNs(ns uint64) string {
	switch {
	case ns >= 1_000_000_000:
		return fmt.Sprintf("%.2fs", float64(ns)/1e9)
	case ns >= 1_000_000:
		return fmt.Sprintf("%.2fms", float64(ns)/1e6)
	case ns >= 1_000:
		return fmt.Sprintf("%.1fµs", float64(ns)/1e3)
	default:
		return fmt.Sprintf("%dns", ns)
	}
}

// FormatBytes formats a byte count into a human-readable string.
func FormatBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// PrintLiveEvent prints a single event in real-time streaming mode.
func PrintLiveEvent(w io.Writer, ev profiler.Event) {
	ts := ev.Timestamp.Format("15:04:05.000")
	lat := FormatDurationNs(ev.DurationNs)
	if ev.Type == profiler.EventTCPRetransmit {
		lat = "srtt=" + lat
	}
	sess := ""
	if ev.Session != "" {
		sess = " [" + ev.Session + "]"
	}
	fmt.Fprintf(w, "[%s] %-14s %-9s pid=%-6d comm=%-15s target=%s %s%s\n",
		ts, ev.TypeName, lat, ev.PID, ev.Comm, ev.Target, ev.Details, sess)
}

// PrintDashboard clears the terminal and renders a live refreshing report snapshot.
func PrintDashboard(w io.Writer, data *profiler.ReportData) {
	fmt.Fprint(w, "\033[H\033[2J")
	PrintTerminal(w, data)
}

// PrintTerminal renders a clean, readable summary report.
func PrintTerminal(w io.Writer, data *profiler.ReportData) {
	sep := strings.Repeat("=", 96)
	sub := strings.Repeat("-", 96)

	fmt.Fprintln(w, sep)
	fmt.Fprintf(w, "TAILTRACE DATABASE LATENCY REPORT\n")
	fmt.Fprintln(w, sep)
	fmt.Fprintf(w, "Window   : %s -> %s (%s)\n",
		data.StartedAt.Format(time.RFC3339),
		data.EndedAt.Format(time.RFC3339),
		data.Duration,
	)
	fmt.Fprintf(w, "Target   : %s (Top %d slowest per category)\n", data.Target, data.TopN)

	if len(data.Processes) > 0 {
		fmt.Fprintf(w, "Attached : %d DB process(es)\n", len(data.Processes))
		limit := len(data.Processes)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			p := data.Processes[i]
			fmt.Fprintf(w, "  - pid=%-6d engine=%-10s comm=%s\n", p.PID, p.Engine, p.Comm)
		}
		if len(data.Processes) > limit {
			fmt.Fprintf(w, "  ... and %d more\n", len(data.Processes)-limit)
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "SIGNAL SUMMARY")
	fmt.Fprintln(w, sub)
	fmt.Fprintf(w, "%-16s %9s %10s %10s %10s %10s %10s %11s\n",
		"SIGNAL", "COUNT", "AVG", "P50", "P95", "P99", "MAX", "VOLUME")
	for _, s := range data.Stats {
		avg, p50, p95, p99, maxLat, vol := "-", "-", "-", "-", "-", "-"
		if s.Count > 0 && s.Type != profiler.EventPageCacheMiss {
			avg = FormatDurationNs(s.AvgNs)
			p50 = FormatDurationNs(s.P50Ns)
			p95 = FormatDurationNs(s.P95Ns)
			p99 = FormatDurationNs(s.P99Ns)
			maxLat = FormatDurationNs(s.MaxNs)
		}
		if s.Bytes > 0 {
			vol = FormatBytes(s.Bytes)
		}
		fmt.Fprintf(w, "%-16s %9d %10s %10s %10s %10s %10s %11s\n",
			s.TypeName, s.Count, avg, p50, p95, p99, maxLat, vol)
	}

	order := []profiler.EventType{
		profiler.EventVFSRead,
		profiler.EventTCPRetransmit,
		profiler.EventFsync,
		profiler.EventVFSWrite,
		profiler.EventBlockIO,
		profiler.EventOffCPU,
	}

	for _, t := range order {
		name := t.String()
		events := data.TopEvents[name]
		fmt.Fprintln(w)
		fmt.Fprintf(w, "TOP %d SLOWEST: %s\n", data.TopN, strings.ToUpper(name))
		fmt.Fprintln(w, sub)
		if len(events) == 0 {
			fmt.Fprintln(w, "  (no events recorded)")
			continue
		}
		for i, ev := range events {
			latLabel := FormatDurationNs(ev.DurationNs)
			if ev.Type == profiler.EventTCPRetransmit {
				latLabel = "srtt=" + latLabel
			}
			fmt.Fprintf(w, "  #%d  %-10s  pid=%-6d  comm=%-15s  target=%s",
				i+1, latLabel, ev.PID, ev.Comm, ev.Target)
			if ev.Details != "" {
				fmt.Fprintf(w, "  (%s)", ev.Details)
			}
			if ev.Session != "" {
				fmt.Fprintf(w, "  [%s]", ev.Session)
			}
			fmt.Fprintln(w)
			if len(ev.Stack) > 0 {
				fmt.Fprintf(w, "      kstack: %s\n", strings.Join(ev.Stack, " <- "))
			}
		}
	}
	fmt.Fprintln(w, sep)
}

// PrintJSON writes the report as pretty-printed JSON.
func PrintJSON(w io.Writer, data *profiler.ReportData) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(data)
}

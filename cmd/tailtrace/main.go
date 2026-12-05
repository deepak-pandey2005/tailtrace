package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/deepak/tailtrace/internal/discovery"
	"github.com/deepak/tailtrace/internal/profiler"
	"github.com/deepak/tailtrace/internal/report"
	"github.com/deepak/tailtrace/internal/workload"
)

func main() {
	var (
		targetFlag       = flag.String("target", "all", "Database target to auto-discover: postgres, clickhouse, or all")
		pidsFlag         = flag.String("pid", "", "Comma-separated list of PIDs to trace (overrides --target auto-discovery)")
		allProcsFlag     = flag.Bool("all-procs", false, "Trace all processes on the host (useful for testing without a DB)")
		durationFlag     = flag.Duration("duration", 15*time.Second, "Capture duration (e.g. 15s, 5m, 15m); 0 runs until Ctrl+C")
		minLatFlag       = flag.Duration("min-latency", 10*time.Microsecond, "Minimum event latency to stream to userspace")
		topFlag          = flag.Int("top", 3, "Number of slowest events to report per category")
		liveFlag         = flag.Bool("live", false, "Stream events to stdout in real time while capturing")
		intervalFlag     = flag.Duration("interval", 0, "Refresh Top-N live dashboard every interval (e.g. 2s) instead of streaming raw events")
		jsonFlag         = flag.Bool("json", false, "Output final report as JSON to stdout")
		jsonOutFlag      = flag.String("json-out", "", "Optional file path to also write JSON report")
		workloadFlag     = flag.String("workload", "", "Optional temporary workload while profiling: temp (local I/O) or db (temporary DB table)")
		dsnFlag          = flag.String("dsn", "", "Database connection string for --workload=db (postgres://... or http://localhost:8123)")
		workloadRowsFlag = flag.Int("workload-rows", 10000, "Rows per batch for --workload=db")
		workloadSizeFlag = flag.Int("workload-size", 16, "Temporary file size in MiB for --workload=temp")
	)
	flag.Parse()

	pids, err := parsePIDs(*pidsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --pid: %v\n", err)
		os.Exit(2)
	}

	target := discovery.TargetKind(strings.ToLower(strings.TrimSpace(*targetFlag)))
	switch target {
	case discovery.TargetAll, discovery.TargetPostgres, discovery.TargetClickHouse:
	default:
		fmt.Fprintf(os.Stderr, "invalid --target %q: must be postgres, clickhouse, or all\n", *targetFlag)
		os.Exit(2)
	}

	wMode := workload.Mode(strings.ToLower(strings.TrimSpace(*workloadFlag)))
	if wMode == workload.ModeTemp && !*allProcsFlag && len(pids) == 0 {
		// Trace the self-workload process when no DB PIDs were specified
		pids = []uint32{uint32(os.Getpid())}
	}

	if !*allProcsFlag && len(pids) == 0 {
		found, err := discovery.FindDBProcesses(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error discovering DB processes: %v\n", err)
			os.Exit(1)
		}
		if len(found) == 0 {
			fmt.Fprintf(os.Stderr, "no %s processes found. Start Postgres/ClickHouse, pass --pid, --workload temp, or --all-procs.\n", target)
			os.Exit(1)
		}
		if !*jsonFlag {
			fmt.Fprintf(os.Stderr, "tailtrace: discovered %d %s process(es); profiling", len(found), target)
			if *durationFlag > 0 {
				fmt.Fprintf(os.Stderr, " for %s", *durationFlag)
			}
			fmt.Fprintln(os.Stderr, " (Ctrl+C to stop early)...")
		}
	} else if !*jsonFlag {
		fmt.Fprintf(os.Stderr, "tailtrace: starting eBPF profiler")
		if *durationFlag > 0 {
			fmt.Fprintf(os.Stderr, " for %s", *durationFlag)
		}
		fmt.Fprintln(os.Stderr, " (Ctrl+C to stop early)...")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *durationFlag > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *durationFlag)
		defer cancel()
	}

	if wMode != workload.ModeNone {
		logf := func(format string, args ...any) {
			if !*jsonFlag {
				fmt.Fprintf(os.Stderr, format+"\n", args...)
			}
		}
		cleanupWorkload, err := workload.Start(ctx, workload.Config{
			Mode:   wMode,
			DSN:    *dsnFlag,
			Rows:   *workloadRowsFlag,
			SizeMB: *workloadSizeFlag,
			Logf:   logf,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to start workload: %v\n", err)
			os.Exit(1)
		}
		defer cleanupWorkload()
	}

	opts := profiler.Options{
		Target:     target,
		PIDs:       pids,
		Duration:   *durationFlag,
		MinLatency: *minLatFlag,
		TopN:       *topFlag,
		AllProcs:   *allProcsFlag,
		Interval:   *intervalFlag,
	}
	if !*jsonFlag {
		if *intervalFlag > 0 {
			opts.OnSnapshot = func(snap *profiler.ReportData) {
				report.PrintDashboard(os.Stdout, snap)
			}
		} else if *liveFlag {
			opts.OnEvent = func(ev profiler.Event) {
				report.PrintLiveEvent(os.Stdout, ev)
			}
		}
	}

	data, err := profiler.Run(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tailtrace failed: %v\n", err)
		os.Exit(1)
	}

	if *jsonOutFlag != "" {
		f, err := os.Create(*jsonOutFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create %s: %v\n", *jsonOutFlag, err)
			os.Exit(1)
		}
		if err := report.PrintJSON(f, data); err != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "failed to write JSON: %v\n", err)
			os.Exit(1)
		}
		_ = f.Close()
	}

	if *jsonFlag {
		if err := report.PrintJSON(os.Stdout, data); err != nil {
			fmt.Fprintf(os.Stderr, "failed to encode JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *intervalFlag > 0 {
		report.PrintDashboard(os.Stdout, data)
		return
	}
	if *liveFlag {
		fmt.Println()
	}
	report.PrintTerminal(os.Stdout, data)
}

func parsePIDs(s string) ([]uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad pid %q: %w", p, err)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

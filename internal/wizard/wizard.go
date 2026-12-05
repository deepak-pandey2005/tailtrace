package wizard

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/deepak/tailtrace/internal/discovery"
	"github.com/deepak/tailtrace/internal/workload"
)

// Selection holds all options chosen in the interactive wizard.
type Selection struct {
	Target       discovery.TargetKind
	PIDs         []uint32
	AllProcs     bool
	Duration     time.Duration
	MinLatency   time.Duration
	TopN         int
	Live         bool
	Interval     time.Duration
	JSON         bool
	JSONOut      string
	Workload     workload.Mode
	DSN          string
	WorkloadRows int
	WorkloadSize int
}

// RunInteractive prompts the user step-by-step on r/w and returns the chosen Selection.
func RunInteractive(r io.Reader, w io.Writer) (Selection, error) {
	sc := bufio.NewScanner(r)
	sel := Selection{
		Target:       discovery.TargetAll,
		Duration:     15 * time.Second,
		MinLatency:   10 * time.Microsecond,
		TopN:         3,
		WorkloadRows: 10000,
		WorkloadSize: 16,
	}

	pgProcs, _ := discovery.FindDBProcesses(discovery.TargetPostgres)
	chProcs, _ := discovery.FindDBProcesses(discovery.TargetClickHouse)

	fmt.Fprintln(w, "================================================================")
	fmt.Fprintln(w, "  tailtrace — Interactive Database Latency Profiler Setup")
	fmt.Fprintln(w, "================================================================")
	fmt.Fprintf(w, "Detected running DBs: %d postgres, %d clickhouse\n\n", len(pgProcs), len(chProcs))

	// Step 1: Target
	fmt.Fprintln(w, "Step 1/5: What would you like to profile?")
	fmt.Fprintln(w, "  [1] Auto-discover Postgres & ClickHouse (default)")
	fmt.Fprintln(w, "  [2] PostgreSQL only")
	fmt.Fprintln(w, "  [3] ClickHouse only")
	fmt.Fprintln(w, "  [4] Specific PID(s)")
	fmt.Fprintln(w, "  [5] All host processes")
	fmt.Fprintln(w, "  [6] Self-test with temporary local I/O workload (no DB needed)")
	choice := prompt(sc, w, "Choose [1-6]", "1")

	switch choice {
	case "1", "":
		sel.Target = discovery.TargetAll
	case "2":
		sel.Target = discovery.TargetPostgres
	case "3":
		sel.Target = discovery.TargetClickHouse
	case "4":
		rawPIDs := prompt(sc, w, "Enter comma-separated PID(s)", "")
		pids, err := parsePIDs(rawPIDs)
		if err != nil || len(pids) == 0 {
			return sel, fmt.Errorf("invalid PIDs %q", rawPIDs)
		}
		sel.PIDs = pids
	case "5":
		sel.AllProcs = true
	case "6":
		sel.Workload = workload.ModeTemp
		sel.PIDs = []uint32{uint32(os.Getpid())}
		szStr := prompt(sc, w, "Temporary file size in MiB", "16")
		if sz, err := strconv.Atoi(szStr); err == nil && sz > 0 {
			sel.WorkloadSize = sz
		}
	default:
		return sel, fmt.Errorf("invalid target choice %q", choice)
	}

	// Step 2: Optional temporary workload (if not already ModeTemp)
	if sel.Workload == workload.ModeNone {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Step 2/5: Generate temporary workload while profiling?")
		fmt.Fprintln(w, "  [1] No — observe existing traffic only (default)")
		fmt.Fprintln(w, "  [2] Yes — temporary database table (auto-dropped on exit)")
		fmt.Fprintln(w, "  [3] Yes — temporary local file I/O")
		wChoice := prompt(sc, w, "Choose [1-3]", "1")
		switch wChoice {
		case "1", "":
			sel.Workload = workload.ModeNone
		case "2":
			sel.Workload = workload.ModeDB
			defaultDSN := "postgres://postgres:postgres@localhost:5432/postgres"
			if sel.Target == discovery.TargetClickHouse {
				defaultDSN = "http://localhost:8123"
			}
			sel.DSN = prompt(sc, w, "Database DSN (postgres://... or http://localhost:8123)", defaultDSN)
			rowsStr := prompt(sc, w, "Temporary rows per batch", "10000")
			if rows, err := strconv.Atoi(rowsStr); err == nil && rows > 0 {
				sel.WorkloadRows = rows
			}
		case "3":
			sel.Workload = workload.ModeTemp
			szStr := prompt(sc, w, "Temporary file size in MiB", "16")
			if sz, err := strconv.Atoi(szStr); err == nil && sz > 0 {
				sel.WorkloadSize = sz
			}
		default:
			return sel, fmt.Errorf("invalid workload choice %q", wChoice)
		}
	} else {
		fmt.Fprintln(w, "\nStep 2/5: Temporary local I/O workload already selected.")
	}

	// Step 3: Duration
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Step 3/5: How long should we profile?")
	fmt.Fprintln(w, "  [1] 15 seconds (default)")
	fmt.Fprintln(w, "  [2] 1 minute")
	fmt.Fprintln(w, "  [3] 15 minutes")
	fmt.Fprintln(w, "  [4] Until Ctrl+C")
	fmt.Fprintln(w, "  [5] Custom duration (e.g. 30s, 5m)")
	dChoice := prompt(sc, w, "Choose [1-5]", "1")
	switch dChoice {
	case "1", "":
		sel.Duration = 15 * time.Second
	case "2":
		sel.Duration = 1 * time.Minute
	case "3":
		sel.Duration = 15 * time.Minute
	case "4":
		sel.Duration = 0
	case "5":
		rawDur := prompt(sc, w, "Enter duration (e.g. 30s, 2m)", "30s")
		d, err := time.ParseDuration(rawDur)
		if err != nil {
			return sel, fmt.Errorf("invalid duration %q: %w", rawDur, err)
		}
		sel.Duration = d
	default:
		return sel, fmt.Errorf("invalid duration choice %q", dChoice)
	}

	// Step 4: Top-N
	fmt.Fprintln(w)
	topStr := prompt(sc, w, "Step 4/5: How many slowest events per signal to report?", "3")
	if topN, err := strconv.Atoi(topStr); err == nil && topN > 0 {
		sel.TopN = topN
	}

	// Step 5: Output mode
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Step 5/5: Choose output mode:")
	fmt.Fprintln(w, "  [1] Summary report at the end (default)")
	fmt.Fprintln(w, "  [2] Refreshing live Top-N dashboard (every 2s)")
	fmt.Fprintln(w, "  [3] Stream every slow event in real time")
	fmt.Fprintln(w, "  [4] JSON output")
	oChoice := prompt(sc, w, "Choose [1-4]", "1")
	switch oChoice {
	case "1", "":
	case "2":
		sel.Interval = 2 * time.Second
	case "3":
		sel.Live = true
	case "4":
		sel.JSON = true
		sel.JSONOut = prompt(sc, w, "Optional JSON file path (leave empty for stdout)", "")
		if sel.JSONOut != "" {
			sel.JSON = false
		}
	default:
		return sel, fmt.Errorf("invalid output choice %q", oChoice)
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "Equivalent CLI: %s\n\n", sel.FormatCommand())
	return sel, nil
}

// FormatCommand returns the equivalent non-interactive CLI invocation.
func (s Selection) FormatCommand() string {
	parts := []string{"sudo tailtrace"}
	if s.AllProcs {
		parts = append(parts, "--all-procs")
	} else if len(s.PIDs) > 0 {
		pidStrs := make([]string, len(s.PIDs))
		for i, p := range s.PIDs {
			pidStrs[i] = strconv.FormatUint(uint64(p), 10)
		}
		parts = append(parts, "--pid", strings.Join(pidStrs, ","))
	} else if s.Target != discovery.TargetAll && s.Target != "" {
		parts = append(parts, "--target", string(s.Target))
	}

	parts = append(parts, "--duration", s.Duration.String())
	if s.TopN != 3 {
		parts = append(parts, "--top", strconv.Itoa(s.TopN))
	}
	if s.Interval > 0 {
		parts = append(parts, "--interval", s.Interval.String())
	} else if s.Live {
		parts = append(parts, "--live")
	}
	if s.JSON {
		parts = append(parts, "--json")
	}
	if s.JSONOut != "" {
		parts = append(parts, "--json-out", s.JSONOut)
	}
	if s.Workload != workload.ModeNone {
		parts = append(parts, "--workload", string(s.Workload))
		if s.Workload == workload.ModeDB && s.DSN != "" {
			parts = append(parts, "--dsn", fmt.Sprintf("%q", s.DSN))
			parts = append(parts, "--workload-rows", strconv.Itoa(s.WorkloadRows))
		}
		if s.Workload == workload.ModeTemp {
			parts = append(parts, "--workload-size", strconv.Itoa(s.WorkloadSize))
		}
	}
	return strings.Join(parts, " ")
}

func prompt(sc *bufio.Scanner, w io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(w, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(w, "%s: ", label)
	}
	if !sc.Scan() {
		return def
	}
	val := strings.TrimSpace(sc.Text())
	if val == "" {
		return def
	}
	return val
}

func parsePIDs(s string) ([]uint32, error) {
	parts := strings.Split(s, ",")
	var out []uint32
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

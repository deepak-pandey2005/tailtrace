package wizard

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/deepak/tailtrace/internal/discovery"
	"github.com/deepak/tailtrace/internal/workload"
)

func TestRunInteractiveDefaults(t *testing.T) {
	// Press Enter through all 5 prompts
	in := strings.NewReader("\n\n\n\n\n")
	var out bytes.Buffer

	sel, err := RunInteractive(in, &out)
	if err != nil {
		t.Fatalf("RunInteractive failed: %v", err)
	}
	if sel.Target != discovery.TargetAll || sel.Duration != 15*time.Second || sel.TopN != 3 {
		t.Fatalf("unexpected default selection: %+v", sel)
	}
}

func TestRunInteractiveCustomFlow(t *testing.T) {
	// Step 1: 2 (postgres), Step 2: 2 (db workload), DSN, rows, Step 3: 3 (15m), Step 4: 5, Step 5: 2 (dashboard)
	in := strings.NewReader("2\n2\npostgres://localhost/db\n5000\n3\n5\n2\n")
	var out bytes.Buffer

	sel, err := RunInteractive(in, &out)
	if err != nil {
		t.Fatalf("RunInteractive failed: %v", err)
	}
	if sel.Target != discovery.TargetPostgres {
		t.Fatalf("expected postgres target, got %s", sel.Target)
	}
	if sel.Workload != workload.ModeDB || sel.DSN != "postgres://localhost/db" || sel.WorkloadRows != 5000 {
		t.Fatalf("unexpected workload config: %+v", sel)
	}
	if sel.Duration != 15*time.Minute || sel.TopN != 5 || sel.Interval != 2*time.Second {
		t.Fatalf("unexpected timing/output config: %+v", sel)
	}
	cmd := sel.FormatCommand()
	if !strings.Contains(cmd, "--target postgres") || !strings.Contains(cmd, "--duration 15m0s") || !strings.Contains(cmd, "--interval 2s") {
		t.Fatalf("unexpected formatted command: %s", cmd)
	}
}

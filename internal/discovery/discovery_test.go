package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyAndFindDBProcesses(t *testing.T) {
	root := t.TempDir()

	// Create fake postgres process
	pgDir := filepath.Join(root, "1234")
	if err := os.MkdirAll(pgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pgDir, "comm"), []byte("postgres\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pgDir, "cmdline"), []byte("postgres: walwriter\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(pgDir, "stat"), []byte("1234 (postgres) S 1000 1234\n"), 0o644)

	// Create fake clickhouse process (comm truncated to 15 chars by Linux)
	chDir := filepath.Join(root, "5678")
	if err := os.MkdirAll(chDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(chDir, "comm"), []byte("clickhouse-serv\n"), 0o644)
	_ = os.WriteFile(filepath.Join(chDir, "cmdline"), []byte("/usr/bin/clickhouse-server\x00--config-file=/etc/clickhouse-server/config.xml\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(chDir, "stat"), []byte("5678 (clickhouse-serv) S 1 5678\n"), 0o644)

	// Create unrelated process
	otherDir := filepath.Join(root, "9999")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(otherDir, "comm"), []byte("bash\n"), 0o644)
	_ = os.WriteFile(filepath.Join(otherDir, "cmdline"), []byte("bash\x00"), 0o644)

	all, err := findDBProcessesInProc(root, TargetAll)
	if err != nil {
		t.Fatalf("findDBProcessesInProc failed: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 processes, got %d: %+v", len(all), all)
	}

	pgOnly, err := findDBProcessesInProc(root, TargetPostgres)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgOnly) != 1 || pgOnly[0].PID != 1234 || pgOnly[0].PPID != 1000 {
		t.Fatalf("unexpected postgres filter result: %+v", pgOnly)
	}

	chOnly, err := findDBProcessesInProc(root, TargetClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	if len(chOnly) != 1 || chOnly[0].PID != 5678 {
		t.Fatalf("unexpected clickhouse filter result: %+v", chOnly)
	}
}

func TestParseKallsymsAndResolve(t *testing.T) {
	sample := `
ffffffff81001000 T startup_64
ffffffff81100000 t futex_wait_queue
ffffffff81100200 T schedule
0000000000000000 T restricted_sym
`
	ks := ParseKallsyms(strings.NewReader(sample))
	if got := ks.Resolve(0xffffffff81100040); got != "futex_wait_queue+0x40" {
		t.Fatalf("expected futex_wait_queue+0x40, got %s", got)
	}
	if got := ks.Resolve(0xffffffff81100200); got != "schedule" {
		t.Fatalf("expected schedule, got %s", got)
	}
	stack := ks.ResolveStack([]uint64{0xffffffff81100040, 0xffffffff81100200, 0}, 5)
	if len(stack) != 2 || stack[0] != "futex_wait_queue+0x40" || stack[1] != "schedule" {
		t.Fatalf("unexpected resolved stack: %+v", stack)
	}
}

func TestParseSessionCmdline(t *testing.T) {
	s1 := ParseSessionCmdline("postgres: deepak orders_db 127.0.0.1(54321) SELECT")
	if s1.User != "deepak" || s1.Database != "orders_db" || s1.Command != "SELECT" || s1.Label != "deepak@orders_db:SELECT" {
		t.Fatalf("unexpected backend session: %+v", s1)
	}

	s2 := ParseSessionCmdline("postgres: walwriter")
	if s2.Role != "walwriter" || s2.Label != "walwriter" {
		t.Fatalf("unexpected worker session: %+v", s2)
	}

	s3 := ParseSessionCmdline("/usr/bin/clickhouse-server --config-file=/etc/clickhouse-server/config.xml")
	if s3.Role != "clickhouse-server" {
		t.Fatalf("unexpected clickhouse session: %+v", s3)
	}
}

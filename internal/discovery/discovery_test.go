package discovery

import (
	"os"
	"path/filepath"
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

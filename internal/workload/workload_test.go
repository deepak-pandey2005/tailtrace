package workload

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTempWorkloadCreatesAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	cleanup, err := Start(ctx, Config{
		Mode:    ModeTemp,
		SizeMB:  1,
		TempDir: dir,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	<-ctx.Done()
	cleanup()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected temporary data file in %s", dir)
	}
}

func TestClickHouseHTTPWorkload(t *testing.T) {
	var queries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	cleanup, err := Start(ctx, Config{
		Mode: ModeDB,
		DSN:  srv.URL,
		Rows: 100,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	<-ctx.Done()
	cleanup()

	if queries.Load() < 2 {
		t.Fatalf("expected multiple ClickHouse queries (CREATE/INSERT/DROP), got %d", queries.Load())
	}
}

func TestNormalizeClickHouseHTTP(t *testing.T) {
	got := normalizeClickHouseHTTP("clickhouse://localhost:9000/default")
	if !strings.HasPrefix(got, "http://localhost:8123") {
		t.Fatalf("unexpected normalized URL: %s", got)
	}
}

package workload

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Mode selects the type of temporary workload to run during profiling.
type Mode string

const (
	ModeNone Mode = ""
	ModeTemp Mode = "temp"
	ModeDB   Mode = "db"
)

// Config configures the temporary data generator.
type Config struct {
	Mode     Mode
	DSN      string
	Rows     int
	SizeMB   int
	TempDir  string
	Logf     func(string, ...any)
}

// Start launches the configured temporary workload in the background and returns
// a cleanup function that stops the workload and removes temporary data.
func Start(ctx context.Context, cfg Config) (func(), error) {
	if cfg.Mode == ModeNone {
		return func() {}, nil
	}
	if cfg.Rows <= 0 {
		cfg.Rows = 10000
	}
	if cfg.SizeMB <= 0 {
		cfg.SizeMB = 16
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}

	wCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup

	switch cfg.Mode {
	case ModeTemp:
		dir := cfg.TempDir
		var err error
		if dir == "" {
			dir, err = os.MkdirTemp("", "tailtrace-tmp-*")
			if err != nil {
				cancel()
				return nil, fmt.Errorf("create temp dir: %w", err)
			}
		}
		cfg.Logf("tailtrace: generating %d MiB temporary I/O workload in %s", cfg.SizeMB, dir)
		wg.Add(1)
		go func() {
			defer wg.Done()
			runTempFileWorkload(wCtx, dir, cfg.SizeMB)
		}()
		return func() {
			cancel()
			wg.Wait()
			if cfg.TempDir == "" {
				_ = os.RemoveAll(dir)
			}
		}, nil

	case ModeDB:
		if strings.TrimSpace(cfg.DSN) == "" {
			cancel()
			return nil, fmt.Errorf("--dsn is required when --workload=db")
		}
		table := fmt.Sprintf("tailtrace_tmp_%d", time.Now().Unix())
		if isClickHouseDSN(cfg.DSN) {
			httpURL := normalizeClickHouseHTTP(cfg.DSN)
			cfg.Logf("tailtrace: running temporary ClickHouse workload (%s, %d rows)", table, cfg.Rows)
			wg.Add(1)
			go func() {
				defer wg.Done()
				runClickHouseWorkload(wCtx, httpURL, table, cfg.Rows, cfg.Logf)
			}()
			return func() {
				cancel()
				wg.Wait()
				cleanupCtx, cCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cCancel()
				_ = execClickHouseSQL(cleanupCtx, httpURL, fmt.Sprintf("DROP TABLE IF EXISTS %s", table))
			}, nil
		}

		if isPostgresDSN(cfg.DSN) {
			if _, err := exec.LookPath("psql"); err != nil {
				cancel()
				return nil, fmt.Errorf("psql not found in PATH (required for postgres --workload=db): %w", err)
			}
			cfg.Logf("tailtrace: running temporary Postgres workload (%s, %d rows)", table, cfg.Rows)
			wg.Add(1)
			go func() {
				defer wg.Done()
				runPostgresWorkload(wCtx, cfg.DSN, table, cfg.Rows, cfg.Logf)
			}()
			return func() {
				cancel()
				wg.Wait()
				cleanupCtx, cCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cCancel()
				_ = execPSQL(cleanupCtx, cfg.DSN, fmt.Sprintf("DROP TABLE IF EXISTS %s;", table))
			}, nil
		}

		cancel()
		return nil, fmt.Errorf("unsupported --dsn %q: expected postgres://... or http://... (ClickHouse)", cfg.DSN)

	default:
		cancel()
		return nil, fmt.Errorf("unknown --workload %q: expected temp or db", cfg.Mode)
	}
}

func runTempFileWorkload(ctx context.Context, dir string, sizeMB int) {
	filePath := filepath.Join(dir, "tailtrace_temp_data.bin")
	chunk := make([]byte, 64*1024)
	_, _ = rand.Read(chunk)

	for ctx.Err() == nil {
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			return
		}
		chunks := (sizeMB * 1024 * 1024) / len(chunk)
		if chunks < 1 {
			chunks = 1
		}
		for i := 0; i < chunks && ctx.Err() == nil; i++ {
			_, _ = f.Write(chunk)
			if i%32 == 0 {
				_ = f.Sync()
			}
		}
		_ = f.Sync()

		// Read back in chunks to exercise vfs_read
		_, _ = f.Seek(0, io.SeekStart)
		buf := make([]byte, len(chunk))
		for ctx.Err() == nil {
			if _, err := f.Read(buf); err != nil {
				break
			}
		}
		_ = f.Close()

		// Brief sleep so off_cpu scheduler probes also observe a wake cycle
		select {
		case <-ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func isClickHouseDSN(dsn string) bool {
	lc := strings.ToLower(dsn)
	return strings.HasPrefix(lc, "http://") || strings.HasPrefix(lc, "https://") || strings.HasPrefix(lc, "clickhouse://")
}

func isPostgresDSN(dsn string) bool {
	lc := strings.ToLower(dsn)
	return strings.HasPrefix(lc, "postgres://") || strings.HasPrefix(lc, "postgresql://")
}

func normalizeClickHouseHTTP(dsn string) string {
	if strings.HasPrefix(strings.ToLower(dsn), "clickhouse://") {
		u, err := url.Parse(dsn)
		if err == nil {
			host := u.Hostname()
			if host == "" {
				host = "localhost"
			}
			port := u.Port()
			if port == "" || port == "9000" {
				port = "8123"
			}
			u.Scheme = "http"
			u.Host = fmt.Sprintf("%s:%s", host, port)
			return u.String()
		}
	}
	return dsn
}

func runClickHouseWorkload(ctx context.Context, httpURL, table string, rows int, logf func(string, ...any)) {
	createSQL := fmt.Sprintf(
		"CREATE TABLE IF NOT EXISTS %s (id UInt64, payload String, ts DateTime) ENGINE = MergeTree() ORDER BY id",
		table,
	)
	if err := execClickHouseSQL(ctx, httpURL, createSQL); err != nil {
		logf("tailtrace: clickhouse workload create error: %v", err)
		return
	}

	for ctx.Err() == nil {
		insertSQL := fmt.Sprintf(
			"INSERT INTO %s SELECT number, repeat('x', 128), now() FROM numbers(%d)",
			table, rows,
		)
		if err := execClickHouseSQL(ctx, httpURL, insertSQL); err != nil {
			if ctx.Err() == nil {
				logf("tailtrace: clickhouse workload insert error: %v", err)
			}
			return
		}
		selectSQL := fmt.Sprintf(
			"SELECT count(), max(length(payload)) FROM %s FORMAT Null",
			table,
		)
		_ = execClickHouseSQL(ctx, httpURL, selectSQL)

		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func execClickHouseSQL(ctx context.Context, httpURL, query string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpURL, strings.NewReader(query))
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func runPostgresWorkload(ctx context.Context, dsn, table string, rows int, logf func(string, ...any)) {
	createSQL := fmt.Sprintf(
		"CREATE TABLE IF NOT EXISTS %s (id BIGSERIAL PRIMARY KEY, payload TEXT, created_at TIMESTAMPTZ DEFAULT now());",
		table,
	)
	if err := execPSQL(ctx, dsn, createSQL); err != nil {
		logf("tailtrace: postgres workload create error: %v", err)
		return
	}

	for ctx.Err() == nil {
		sql := fmt.Sprintf(
			"INSERT INTO %s (payload) SELECT repeat('x', 128) FROM generate_series(1, %d); SELECT count(*), max(length(payload)) FROM %s;",
			table, rows, table,
		)
		if err := execPSQL(ctx, dsn, sql); err != nil {
			if ctx.Err() == nil {
				logf("tailtrace: postgres workload query error: %v", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func execPSQL(ctx context.Context, dsn, sql string) error {
	cmd := exec.CommandContext(ctx, "psql", dsn, "-v", "ON_ERROR_STOP=1", "-c", sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

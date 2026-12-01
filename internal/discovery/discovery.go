package discovery

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// TargetKind identifies the database engine to profile.
type TargetKind string

const (
	TargetAll        TargetKind = "all"
	TargetPostgres   TargetKind = "postgres"
	TargetClickHouse TargetKind = "clickhouse"
)

// ProcessInfo describes a discovered database process.
type ProcessInfo struct {
	PID     uint32     `json:"pid"`
	PPID    uint32     `json:"ppid"`
	Comm    string     `json:"comm"`
	Cmdline string     `json:"cmdline"`
	Engine  TargetKind `json:"engine"`
}

// FindDBProcesses scans /proc for running Postgres or ClickHouse processes.
func FindDBProcesses(target TargetKind) ([]ProcessInfo, error) {
	return findDBProcessesInProc("/proc", target)
}

func findDBProcessesInProc(procRoot string, target TargetKind) ([]ProcessInfo, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}

	var procs []ProcessInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		procDir := filepath.Join(procRoot, entry.Name())

		commBytes, err := os.ReadFile(filepath.Join(procDir, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))

		cmdBytes, _ := os.ReadFile(filepath.Join(procDir, "cmdline"))
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(bytes.TrimRight(cmdBytes, "\x00")), "\x00", " "))

		engine, ok := classifyProcess(comm, cmdline)
		if !ok {
			continue
		}
		if target != TargetAll && target != "" && engine != target {
			continue
		}

		ppid := readPPID(filepath.Join(procDir, "stat"))
		procs = append(procs, ProcessInfo{
			PID:     pid,
			PPID:    ppid,
			Comm:    comm,
			Cmdline: cmdline,
			Engine:  engine,
		})
	}
	return procs, nil
}

func classifyProcess(comm, cmdline string) (TargetKind, bool) {
	lcComm := strings.ToLower(comm)
	lcCmd := strings.ToLower(cmdline)

	switch {
	case lcComm == "postgres" || strings.HasPrefix(lcCmd, "postgres:") || strings.Contains(lcComm, "postmaster"):
		return TargetPostgres, true
	case lcComm == "clickhouse-serv" || lcComm == "clickhouse-server" || strings.Contains(lcCmd, "clickhouse-server"):
		return TargetClickHouse, true
	default:
		return "", false
	}
}

func readPPID(statPath string) uint32 {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	idx := bytes.LastIndexByte(b, ')')
	if idx == -1 || idx+2 >= len(b) {
		return 0
	}
	fields := strings.Fields(string(b[idx+2:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0
	}
	return uint32(ppid)
}

// ResolveOpenFiles returns a map of basename -> full path for open file descriptors of a PID.
// This enriches short kernel d_iname values (e.g. "16384" or "000000010000000000000001") with their full path.
func ResolveOpenFiles(pid uint32) map[string]string {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil || target == "" {
			continue
		}
		base := filepath.Base(target)
		if _, exists := out[base]; !exists {
			out[base] = target
		}
	}
	return out
}

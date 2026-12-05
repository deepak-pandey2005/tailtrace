package discovery

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

// SessionInfo holds parsed database session/role context from /proc/<pid>/cmdline.
type SessionInfo struct {
	Role     string `json:"role,omitempty"`
	User     string `json:"user,omitempty"`
	Database string `json:"database,omitempty"`
	Client   string `json:"client,omitempty"`
	Command  string `json:"command,omitempty"`
	Label    string `json:"label,omitempty"`
}

// ReadSessionInfo reads /proc/<pid>/cmdline and extracts DB session metadata.
func ReadSessionInfo(pid uint32) SessionInfo {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return SessionInfo{}
	}
	cmdline := strings.TrimSpace(strings.ReplaceAll(string(bytes.TrimRight(b, "\x00")), "\x00", " "))
	return ParseSessionCmdline(cmdline)
}

// ParseSessionCmdline parses Postgres backend titles and ClickHouse server cmdlines.
// Examples:
//   "postgres: deepak mydb 127.0.0.1(54321) SELECT"
//   "postgres: postgres postgres [local] idle in transaction"
//   "postgres: walwriter"
//   "/usr/bin/clickhouse-server --config-file=/etc/clickhouse-server/config.xml"
func ParseSessionCmdline(cmdline string) SessionInfo {
	cmdline = strings.TrimSpace(cmdline)
	if cmdline == "" {
		return SessionInfo{}
	}

	if strings.HasPrefix(cmdline, "postgres: ") {
		rest := strings.TrimSpace(strings.TrimPrefix(cmdline, "postgres: "))
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return SessionInfo{}
		}
		// Background worker (e.g. "walwriter", "checkpointer", "autovacuum launcher")
		if len(fields) <= 2 || !looksLikeClient(fields[2]) {
			// Check if 4+ fields with client in pos 2
			if len(fields) >= 4 && looksLikeClient(fields[2]) {
				cmd := strings.Join(fields[3:], " ")
				return SessionInfo{
					Role:     "backend",
					User:     fields[0],
					Database: fields[1],
					Client:   fields[2],
					Command:  cmd,
					Label:    fmt.Sprintf("%s@%s:%s", fields[0], fields[1], cmd),
				}
			}
			role := strings.Join(fields, " ")
			return SessionInfo{
				Role:  role,
				Label: role,
			}
		}
		cmd := strings.Join(fields[3:], " ")
		label := fmt.Sprintf("%s@%s", fields[0], fields[1])
		if cmd != "" {
			label = fmt.Sprintf("%s:%s", label, cmd)
		}
		return SessionInfo{
			Role:     "backend",
			User:     fields[0],
			Database: fields[1],
			Client:   fields[2],
			Command:  cmd,
			Label:    label,
		}
	}

	if strings.Contains(strings.ToLower(cmdline), "clickhouse-server") {
		return SessionInfo{
			Role:  "clickhouse-server",
			Label: "clickhouse-server",
		}
	}

	return SessionInfo{}
}

func looksLikeClient(s string) bool {
	return s == "[local]" || strings.Contains(s, "(") || strings.Contains(s, ".") || strings.Contains(s, ":")
}

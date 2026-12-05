package discovery

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

type ksymEntry struct {
	addr uint64
	name string
}

// KernelSymbols resolves kernel instruction addresses to symbol names.
type KernelSymbols struct {
	entries []ksymEntry
}

// LoadKernelSymbols reads /proc/kallsyms. If unreadable or restricted, returns an empty resolver.
func LoadKernelSymbols() *KernelSymbols {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return &KernelSymbols{}
	}
	defer f.Close()
	return ParseKallsyms(f)
}

// ParseKallsyms parses /proc/kallsyms format lines: "<addr> <type> <name> [module]".
func ParseKallsyms(r io.Reader) *KernelSymbols {
	var entries []ksymEntry
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		// Keep text symbols (T, t, W, w)
		symType := fields[1]
		if symType != "T" && symType != "t" && symType != "W" && symType != "w" {
			continue
		}
		entries = append(entries, ksymEntry{
			addr: addr,
			name: fields[2],
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].addr < entries[j].addr
	})
	return &KernelSymbols{entries: entries}
}

// Resolve formats a single kernel address as "symbol+0xoffset" or "0xaddr" if unknown.
func (k *KernelSymbols) Resolve(addr uint64) string {
	if addr == 0 {
		return ""
	}
	if k == nil || len(k.entries) == 0 {
		return fmt.Sprintf("0x%x", addr)
	}
	idx := sort.Search(len(k.entries), func(i int) bool {
		return k.entries[i].addr > addr
	})
	if idx == 0 {
		return fmt.Sprintf("0x%x", addr)
	}
	entry := k.entries[idx-1]
	offset := addr - entry.addr
	// Ignore implausibly large offsets (>1MB)
	if offset > 1<<20 {
		return fmt.Sprintf("0x%x", addr)
	}
	if offset == 0 {
		return entry.name
	}
	return fmt.Sprintf("%s+0x%x", entry.name, offset)
}

// ResolveStack resolves non-zero stack frame addresses into readable symbol names.
func (k *KernelSymbols) ResolveStack(addrs []uint64, maxFrames int) []string {
	if maxFrames <= 0 {
		maxFrames = 5
	}
	var out []string
	for _, addr := range addrs {
		if addr == 0 {
			break
		}
		sym := k.Resolve(addr)
		if sym == "" {
			continue
		}
		out = append(out, sym)
		if len(out) >= maxFrames {
			break
		}
	}
	return out
}

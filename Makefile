.PHONY: generate build test clean

generate:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/headers/vmlinux.h
	go generate ./internal/ebpf/...

build:
	go build -o bin/tailtrace ./cmd/tailtrace

test:
	go test -v ./...

clean:
	rm -rf bin/ internal/ebpf/tailtrace_bpfel.go internal/ebpf/tailtrace_bpfel.o

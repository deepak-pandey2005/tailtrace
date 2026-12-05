BINARY      := tailtrace
PREFIX      ?= /usr/local
BINDIR      := $(PREFIX)/bin
DISTDIR     := dist

VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE  ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

UNAME_M     := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
	BPF_ARCH := __TARGET_ARCH_x86
else ifeq ($(UNAME_M),aarch64)
	BPF_ARCH := __TARGET_ARCH_arm64
else
	BPF_ARCH := __TARGET_ARCH_x86
endif

.DEFAULT_GOAL := all

.PHONY: all generate build test vet install uninstall release clean help

all: vet test build

help:
	@echo "tailtrace build targets:"
	@echo "  make all        - Run vet, tests, and build bin/$(BINARY)"
	@echo "  make generate   - Dump BTF vmlinux.h and compile eBPF bytecode"
	@echo "  make build      - Build bin/$(BINARY) with version ldflags"
	@echo "  make test       - Run Go unit tests with race detector"
	@echo "  make vet        - Run go vet"
	@echo "  make install    - Install $(BINARY) to $(BINDIR)"
	@echo "  make uninstall  - Remove $(BINARY) from $(BINDIR)"
	@echo "  make release    - Build stripped release archive & sha256 in $(DISTDIR)/"
	@echo "  make clean      - Remove build artifacts"

generate:
	@mkdir -p bpf/headers
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/headers/vmlinux.h
	BPF_CFLAGS="-O2 -g -Wall -D$(BPF_ARCH) -I../../bpf/headers" go generate ./internal/ebpf/...

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/tailtrace

vet:
	go vet ./...

test:
	go test -race -v ./...

install: build
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 bin/$(BINARY) $(DESTDIR)$(BINDIR)/$(BINARY)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BINARY)

release: vet test
	@mkdir -p $(DISTDIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DISTDIR)/$(BINARY)-linux-amd64 ./cmd/tailtrace
	tar -C $(DISTDIR) -czf $(DISTDIR)/$(BINARY)-$(VERSION)-linux-amd64.tar.gz $(BINARY)-linux-amd64
	sha256sum $(DISTDIR)/$(BINARY)-$(VERSION)-linux-amd64.tar.gz > $(DISTDIR)/$(BINARY)-$(VERSION)-linux-amd64.tar.gz.sha256

clean:
	rm -rf bin/ $(DISTDIR)/

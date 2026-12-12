# xqlmap — Rust kernel + Go orchestrator
SHELL := /bin/bash
BIN   := bin/xqlmap
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || cat VERSION)
LDFLAGS := -s -w -X github.com/xqlmap/xqlmap/internal/cli.Version=$(VERSION) \
           -X github.com/xqlmap/xqlmap/internal/cli.BuildInfo=$(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
GOOS  ?= $(shell go env GOOS)
GOARCH?= $(shell go env GOARCH)
KERNEL_DIR := kernel
NATIVE     := internal/kernel/native/$(GOOS)/$(GOARCH)

.PHONY: all kernel kernel-lib go build test lint lint-full bench integration clean install dist portable snapshot release cross verify-release

all: build

## kernel: compile the Rust kernel and stage it for cgo
kernel:
	@echo "==> rust kernel ($(GOOS)/$(GOARCH))"
	cd $(KERNEL_DIR) && cargo build --release
	install -d $(NATIVE)
	cp "$${CARGO_TARGET_DIR:-$(KERNEL_DIR)/target}/release/libxqlmap_kernel.a" $(NATIVE)/

## build: kernel + orchestrator -> bin/xqlmap
build: kernel
	@echo "==> go orchestrator"
	CGO_ENABLED=1 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/xqlmap
	@echo "==> shy (short interface)"
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/shy ./cmd/shy
	@ls -lh $(BIN) bin/shy

## kernel-lib: only stage the already-built archive (used when Rust is absent)
kernel-lib:
	@test -f internal/kernel/native/$(GOOS)/$(GOARCH)/libxqlmap_kernel.a || \
		(echo "no staged kernel archive for $(GOOS)/$(GOARCH)"; exit 1)

## portable: build without cgo (kernel-free fallback binary)
portable:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/xqlmap-nocgo ./cmd/xqlmap
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/shy ./cmd/shy

## test: unit tests for both languages
test:
	cd $(KERNEL_DIR) && cargo test --release
	go test ./...

## integration: end-to-end against the vulnerable local target
integration:
	go test -tags integration ./internal/scan/ -run Integration -v

## bench: kernel vs python baselines
bench:
	go test -run XXX -bench . -benchmem ./bench/
	cd $(KERNEL_DIR) && cargo test --release --test perf -- --nocapture
	@command -v python3 >/dev/null && python3 bench/bench.py --repo ../sqlmap-xbibz || true

## lint: formatting, vet, and the project's structural invariants
##   `make lint` stays memory-light (safe on a small VM).
##   `make lint-full` adds clippy, which needs >2 GB and a kernel build.
lint:
	@test -z "$$(gofmt -l . )" || (gofmt -l . ; echo "gofmt needed"; exit 1)
	cd $(KERNEL_DIR) && cargo fmt --check
	go run ./scripts/gocheck
	./scripts/check-repo-hygiene.sh

lint-full: lint
	cd $(KERNEL_DIR) && cargo clippy --all-targets -- -D warnings

## verify-release: check dist/ matches what install.sh downloads
verify-release:
	./scripts/verify-release.sh dist

## install: build and install to PREFIX (default ~/.local)
install: build
	./install.sh --prefix $(if $(PREFIX),$(PREFIX),$(HOME)/.local) --from-source

## cross: stage kernel archives for every supported platform
cross:
	./scripts/build-kernel.sh all

## dist: cross-compile binaries into dist/
dist: cross
	./scripts/build-all.sh

## snapshot / release: goreleaser (needs goreleaser + docker)
snapshot:
	goreleaser release --snapshot --clean

release:
	goreleaser release --clean

clean:
	rm -rf bin dist
	cd $(KERNEL_DIR) && cargo clean

help:
	@grep -B1 -E '^## ' Makefile | sed 's/^## /  /'

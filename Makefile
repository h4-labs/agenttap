.PHONY: build test fuzz bench vet clean

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.5.0-dev)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/agenttap ./cmd/agenttap

vet:
	go vet ./...

test:
	go test -race -cover ./...

bench:
	go test -bench=. -benchmem ./internal/mcp2026 ./internal/guard ./internal/telemetry

fuzz:
	go test -fuzz=FuzzValidateStreamableRequest -fuzztime=5s ./internal/mcp2026
	go test -fuzz=FuzzAuditCIMDURL -fuzztime=5s ./internal/mcp2026
	go test -fuzz=FuzzReadOnlySQL -fuzztime=5s ./internal/guard

clean:
	rm -rf bin dist

bench-cve:
	AGENTTAP_BENCH_REPORT=$(CURDIR)/docs/cve-benchmark.md go test -v -count=1 ./bench/cve-corpus -run TestCVECorpusAndBenignScorecard

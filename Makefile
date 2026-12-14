.PHONY: build test fuzz vet clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/agenttap ./cmd/agenttap

vet:
	go vet ./...

test:
	go test -race -cover ./...

fuzz:
	go test -fuzz=FuzzValidateStreamableRequest -fuzztime=5s ./internal/mcp2026
	go test -fuzz=FuzzAuditCIMDURL -fuzztime=5s ./internal/mcp2026

clean:
	rm -rf bin dist

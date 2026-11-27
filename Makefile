SHELL := /bin/bash
ROOT := $(CURDIR)
export PATH := $(PWD)/.local/bin:$(PATH)
export GOFLAGS := -buildvcs=false
GOFILES := $(shell find . -type f -name '*.go' -not -path './.local/*' -not -path './.git/*' -print)

.PHONY: verify test build release clean

verify:
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; \
	  test -z "$$(gofmt -s -l $(GOFILES))" || (echo "gofmt failed"; exit 1)
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; go vet ./...
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; GOOS=windows GOARCH=amd64 go vet ./...
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; golangci-lint run --enable=errcheck,bodyclose,contextcheck,govet ./...
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; go test -race -count=1 ./...
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /tmp/harvester-linux-amd64 ./cmd/harvester
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /tmp/prober-windows-amd64.exe ./cmd/prober

test:
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; go test -race -count=1 ./...

build:
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; go build -trimpath -buildvcs=false ./cmd/harvester
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; go build -trimpath -buildvcs=false ./cmd/prober

release:
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o harvester-linux-amd64 ./cmd/harvester
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o prober-windows-amd64.exe ./cmd/prober

clean:
	@if [ -f .local/env.sh ]; then . .local/env.sh; fi; rm -f harvester-linux-amd64 prober-windows-amd64.exe zones.parquet harvest_*.jsonl.zst shard_*.jsonl.zst

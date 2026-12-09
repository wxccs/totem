SHELL := /bin/bash

BINARY     := totem
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_ENV  ?= $(shell go env GOOS)/$(shell go env GOARCH)
LDFLAGS     = -s -w \
	-X main.buildVersion=$(VERSION) \
	-X main.buildCommit=$(COMMIT) \
	-X main.buildTime=$(BUILD_TIME) \
	-X main.buildEnv=$(BUILD_ENV)

.PHONY: all fmt lint test test-race licenses verify-commits build run tools clean

all: fmt lint test-race licenses build

fmt:
	gofmt -w .

lint:
	go vet ./...
	golangci-lint run

test:
	go test ./...

test-race:
	go test ./... -race

licenses:
	./scripts/check-licenses.sh

verify-commits:
	./scripts/verify-commits.sh HEAD

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/totem

run: build
	./bin/$(BINARY)

tools:
	go install github.com/google/go-licenses/v2@v2.0.1

clean:
	rm -rf bin dist

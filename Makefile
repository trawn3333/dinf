# dinf — static builds for the four release targets.
BINARY := dinf
PKG := .
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
DIST := dist

.PHONY: all build test fmt build-all clean

all: test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BINARY) $(PKG)

test:
	go test ./...

fmt:
	gofmt -w cmd internal schema

build-all: test
	mkdir -p $(DIST)
	set -e; \
	for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
		os=$${pair%/*}; arch=$${pair#*/}; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go build -trimpath -ldflags '$(LDFLAGS)' \
			-o $(DIST)/dinf-$$os-$$arch $(PKG); \
	done

clean:
	rm -rf bin $(DIST)

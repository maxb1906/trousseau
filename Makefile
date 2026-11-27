# Trousseau — build and cross-compilation (CGO disabled: static binaries).
#   make            checks + Windows build (dist/trousseau.exe)
#   make test       Go tests (portable parsers, checks, report, GUI bindings)
#   make windows    full executable: frontend + resources + GUI tags

BINARY   := trousseau
PKG      := ./cmd/trousseau
DIST     := dist
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
GUI_TAGS := desktop,production

export CGO_ENABLED := 0

.PHONY: all test vet fmt-check frontend winres windows windows-arm64 cli fixtures clean

all: fmt-check vet test windows

test:
	go test ./...

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet ./...

fmt-check:
	@out=$$(gofmt -l cmd internal tools mapping frontend/assets.go); if [ -n "$$out" ]; then echo "Unformatted:"; echo "$$out"; exit 1; fi

frontend/node_modules/.package-lock.json: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund

frontend: frontend/node_modules/.package-lock.json
	cd frontend && npm run check && npm run build

winres:
	go run ./tools/winres -version $(VERSION)

## windows: the deliverable (GUI + CLI in one exe)
windows: frontend winres
	GOOS=windows GOARCH=amd64 go build -trimpath -tags $(GUI_TAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY).exe $(PKG)

windows-arm64: frontend winres
	GOOS=windows GOARCH=arm64 go build -trimpath -tags $(GUI_TAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-arm64.exe $(PKG)

## cli: command line only (as in CLAUDE.md), no frontend needed
cli:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY).exe $(PKG)

## fixtures: regenerate testdata/ from internal/testlab
fixtures:
	go run ./tools/mklab

clean:
	rm -f $(DIST)/$(BINARY)*.exe cmd/trousseau/rsrc_windows_*.syso

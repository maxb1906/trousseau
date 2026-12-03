# Trousseau — build et compilation croisée (CGO désactivé : binaires statiques).
# Même forme que les autres outils de la suite Géomètre (Aplomb, Jalon…).
#   make            contrôles + exe Windows amd64 et arm64 (dist/)
#   make test       tests Go (parseurs, contrôles, rapports, contrat suite) à partir de testdata/
#   make build-all  exe complets : interface Svelte + ressources + balises Wails

BINARY   := trousseau
PKG      := ./cmd/trousseau
DIST     := dist
VERSION  ?= $(shell git describe --tags --match 'v*' --always --dirty 2>/dev/null | sed 's/^v//' || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
GOFLAGS  := -trimpath
WINTAGS  := desktop,production

export CGO_ENABLED := 0

.PHONY: all test vet fmt fmt-check frontend winres windows build-all cli fixtures clean

all: fmt-check vet test build-all

test:
	go test ./...

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet -tags $(WINTAGS) ./...
	GOOS=windows GOARCH=arm64 go vet -tags $(WINTAGS) ./...

fmt:
	gofmt -w cmd internal tools mapping frontend/assets.go

fmt-check:
	@out=$$(gofmt -l cmd internal tools mapping frontend/assets.go); if [ -n "$$out" ]; then echo "Fichiers non formatés :"; echo "$$out"; exit 1; fi

frontend/node_modules/.package-lock.json: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund

## frontend : interface Svelte compilée dans frontend/dist (embarquée dans l'exe)
frontend: frontend/node_modules/.package-lock.json
	cd frontend && npm run check && npm run build
	touch frontend/dist/.gitkeep

## winres : icône, manifeste et version (cmd/trousseau/rsrc_windows_*.syso)
winres:
	go run ./tools/winres -version $(VERSION)

## build-all : dist/trousseau-windows-amd64.exe et dist/trousseau-windows-arm64.exe (GUI + CLI)
build-all: frontend winres
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -tags $(WINTAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-windows-amd64.exe $(PKG)
	GOOS=windows GOARCH=arm64 go build $(GOFLAGS) -tags $(WINTAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-windows-arm64.exe $(PKG)

windows: build-all

## cli : exe ligne de commande seule (sans Node.js ni interface)
cli:
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-windows-amd64.exe $(PKG)

## fixtures : régénère testdata/ depuis internal/testlab
fixtures:
	go run ./tools/mklab

clean:
	rm -rf $(DIST) cmd/trousseau/rsrc_windows_*.syso
	find frontend/dist -mindepth 1 ! -name .gitkeep -delete 2>/dev/null || true

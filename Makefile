.PHONY: build-wasm build-poc-relay build-web-terminal build-web-dashboard build-hub build-notifyd build-agent build-installer build-smart-collector build-all package-release test test-e2e-wasm test-e2e-stage4

GOROOT := $(shell go env GOROOT)
WASM_EXEC := $(firstword $(wildcard $(GOROOT)/lib/wasm/wasm_exec.js $(GOROOT)/misc/wasm/wasm_exec.js))

RELEASE_PUBKEY_FILE ?= deploy/release/release.pub
EMBED_PUBKEY ?= $(shell [ -f "$(RELEASE_PUBKEY_FILE)" ] && grep -m1 '^RW' "$(RELEASE_PUBKEY_FILE)" || true)
INSTALLER_LDFLAGS := -s -w$(if $(EMBED_PUBKEY), -X main.EmbeddedReleasePubKey=$(EMBED_PUBKEY),)
RELEASE_ARCHES ?= amd64 arm64

build-wasm:
	@test -n "$(WASM_EXEC)" || (echo "wasm_exec.js not found under $(GOROOT)" >&2; exit 1)
	mkdir -p web-terminal/public
	cp "$(WASM_EXEC)" web-terminal/public/wasm_exec.js
	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o web-terminal/public/ssh.wasm ./cmd/wasm-ssh

build-poc-relay:
	mkdir -p bin
	go build -o bin/poc-relay ./cmd/poc-relay

build-web-terminal: build-wasm
	cd web-terminal && pnpm build

build-web-dashboard:
	cd web-dashboard && pnpm build
	mkdir -p internal/hub/webui/dist
	find internal/hub/webui/dist -mindepth 1 ! -name '.gitkeep' -delete
	cp -r web-dashboard/dist/* internal/hub/webui/dist/

build-hub: build-web-dashboard
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub ./cmd/hub

build-notifyd:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub-notifyd ./cmd/notifyd

build-agent:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub-agent ./cmd/agent

build-installer:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(INSTALLER_LDFLAGS)" -o bin/server-hub-installer ./cmd/installer

build-smart-collector:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub-smart-collector ./cmd/smart-collector

build-all: build-hub build-notifyd build-agent build-installer build-smart-collector build-web-terminal build-poc-relay

package-release: build-web-dashboard build-web-terminal
	@rm -rf dist/release
	@mkdir -p dist/release
	@for ARCH in $(RELEASE_ARCHES); do \
	  echo "Building linux/$$ARCH release binaries..."; \
	  GOOS=linux GOARCH="$$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "dist/release/server-hub_linux_$$ARCH" ./cmd/hub; \
	  GOOS=linux GOARCH="$$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "dist/release/server-hub-notifyd_linux_$$ARCH" ./cmd/notifyd; \
	  GOOS=linux GOARCH="$$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "dist/release/server-hub-agent_linux_$$ARCH" ./cmd/agent; \
	  GOOS=linux GOARCH="$$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "dist/release/server-hub-smart-collector_linux_$$ARCH" ./cmd/smart-collector; \
	  GOOS=linux GOARCH="$$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="$(INSTALLER_LDFLAGS)" -o "dist/release/server-hub-installer_linux_$$ARCH" ./cmd/installer; \
	done
	tar -czf dist/release/web-terminal.tar.gz -C web-terminal/dist .
	tar -czf dist/release/systemd-units.tar.gz -C deploy/systemd .
	@if [ -f "deploy/release/install-client.sh" ]; then cp "deploy/release/install-client.sh" dist/release/install-client.sh && chmod 0755 dist/release/install-client.sh; fi
	@if [ -f "$(RELEASE_PUBKEY_FILE)" ]; then cp "$(RELEASE_PUBKEY_FILE)" dist/release/release.pub; fi
	@echo "Packaged release artifacts into dist/release/"

test:
	go test -race -timeout 120s ./...
	cd web-terminal && pnpm test
	cd web-dashboard && pnpm test

test-e2e-wasm: build-wasm build-poc-relay
	node web-terminal/scripts/e2e-wasm-test.mjs

test-e2e-stage4: build-wasm build-hub build-agent
	node web-terminal/scripts/e2e-stage4-hub-relay.mjs

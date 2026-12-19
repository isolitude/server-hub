.PHONY: build-wasm build-poc-relay build-web-terminal build-web-dashboard build-hub build-notifyd build-agent build-installer build-smart-collector build-all package-release test test-e2e-wasm test-e2e-stage4

GOROOT := $(shell go env GOROOT)
WASM_EXEC := $(firstword $(wildcard $(GOROOT)/lib/wasm/wasm_exec.js $(GOROOT)/misc/wasm/wasm_exec.js))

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
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub-installer ./cmd/installer

build-smart-collector:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server-hub-smart-collector ./cmd/smart-collector

build-all: build-hub build-notifyd build-agent build-installer build-smart-collector build-web-terminal build-poc-relay

package-release: build-all
	@rm -rf dist/release
	@mkdir -p dist/release
	@ARCH="$$(go env GOARCH)"; \
	  cp bin/server-hub "dist/release/server-hub_linux_$${ARCH}"; \
	  cp bin/server-hub-notifyd "dist/release/server-hub-notifyd_linux_$${ARCH}"; \
	  cp bin/server-hub-agent "dist/release/server-hub-agent_linux_$${ARCH}"; \
	  cp bin/server-hub-smart-collector "dist/release/server-hub-smart-collector_linux_$${ARCH}"; \
	  cp bin/server-hub-installer "dist/release/server-hub-installer_linux_$${ARCH}"
	tar -czf dist/release/web-terminal.tar.gz -C web-terminal/dist .
	tar -czf dist/release/systemd-units.tar.gz -C deploy/systemd .
	@echo "Packaged release artifacts into dist/release/"

test:
	go test -race -timeout 120s ./...
	cd web-terminal && pnpm test
	cd web-dashboard && pnpm test

test-e2e-wasm: build-wasm build-poc-relay
	node web-terminal/scripts/e2e-wasm-test.mjs

test-e2e-stage4: build-wasm build-hub build-agent
	node web-terminal/scripts/e2e-stage4-hub-relay.mjs

.PHONY: build test lint vuln demo demo-up demo-down

build:
	go build -o bin/incident-agent ./cmd/incident-agent

test:
	go test -race ./...

lint:
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# Replays an investigation. Needs no model, key or network.
demo: build
	./bin/incident-agent demo

# Starts a small shop with metrics, logs, traces and profiles.
demo-up:
	docker compose -f deploy/demo/compose.yaml up -d --build

# Switches a fault on: make fault-pool, fault-cpu, fault-harmless or fault-fix.
fault-%:
	docker compose -f deploy/demo/compose.yaml run --rm setup $*

demo-down:
	docker compose -f deploy/demo/compose.yaml --profile agent down -v

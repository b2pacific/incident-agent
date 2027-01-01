# The live demo

A small shop (`frontend`, `cart`, `ads` and a stream of customers) with Prometheus, Loki, Jaeger, pprof and a Git repository for its settings. You break it, and the agent investigates. It needs Docker with about 2 GB of memory.

```sh
make demo-up
make fault-pool     # cuts the database pool of cart, with a misleading commit message
```

Wait a minute for the alerts. Then look around by hand, without a model:

```sh
./bin/incident-agent tool -config deploy/demo/host.yaml -last 10m list_alerts
./bin/incident-agent tool -config deploy/demo/host.yaml -last 10m trace_errors
```

Or let alerts start the agent:

```sh
export ANTHROPIC_API_KEY=...            # or: export MODEL=ollama:qwen3:14b
docker compose -f deploy/demo/compose.yaml --profile agent up -d --build
```

Open http://127.0.0.1:18080 with any user name and the password `demo-token-for-local-use`.

| Fault | What happens | Where it shows |
|---|---|---|
| `make fault-pool` | cart gets 2 database connections instead of 50 | errors in logs and traces, and a commit |
| `make fault-cpu` | ads compiles its patterns for every request | latency, a CPU profile and a commit |
| `make fault-harmless` | log level changes, nothing breaks | a commit that is not the cause |
| `make fault-fix` | everything is restored | |

Switch on `harmless` and another fault together to see if the agent blames the wrong commit. `make demo-down` removes everything.

`deploy/demo/check.sh` runs the pool fault and checks every signal without a model, also while Prometheus is down. CI runs it.

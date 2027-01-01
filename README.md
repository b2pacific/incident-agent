# incident-agent

An agent that finds the root cause of a production incident, and shows proof.

It reads your Kubernetes objects, metrics, logs, traces, commits and profiles, names the cause, and quotes the evidence. Code checks that every quote is real. Then a second model tries to prove the first one wrong. If the evidence is not good enough, it says so.

## Try it

You need Go 1.27. The demo needs no model, key or network:

```sh
make demo
```

```
investigator  1  list_alerts {} -> E1
investigator  1  search_events {"warnings_only":true} -> E2
investigator  2  submit_diagnosis  -> accepted                 blames the ads service, which ran out of memory
skeptic       1  service_map {} -> E3
skeptic       1  search_logs {"min_severity":"error"} -> E4
skeptic       2  submit_verdict  -> accepted                   refuted: that was 27 minutes earlier
investigator  3  object_changes {} -> E5
investigator  4  submit_diagnosis  -> accepted                 the real cause
skeptic       2  submit_verdict  -> accepted                   upheld

shop/ConfigMap/cart-config (high confidence)
Around the time of the first errors, the database pool of cart was cut from 50 connections to 2.
  E5: data.DB_POOL_SIZE: 50 -> 2
  E4: database connection pool exhausted: 2 of 2 connections in use
```

(Shortened, with notes on the right.) The model's replies in this demo are scripted. The tools, checks and loop are the real ones.

With a real model, on your own systems:

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
make build
./bin/incident-agent investigate -config config.yaml -last 1h -question "Checkout is slow since 14:00"
```

Or on your own hardware with [Ollama](https://ollama.com): add `-model ollama:qwen3:14b`.

To break a small shop with real metrics, logs, traces and profiles, see [the live demo](docs/demo.md).

## Why trust the answer

- **It can only read.** No shell, no write calls, no Kubernetes Secrets. If someone hides instructions in a log line, the worst result is a wrong diagnosis.
- **Quotes are checked by code.** An invented quote or an entity that does not exist sends the diagnosis back.
- **A skeptic gets the last word.** It works in its own context with the same tools. A cause that it refutes with evidence is never reported.
- **"Not proven" is an answer.** It comes with the data that would settle the question.
- **It learns only from what people confirm.** Mark an answer right or wrong, and the next investigation of that alert knows. An earlier cause is a lead to test and is never accepted as proof.
- **Everything is recorded.** Each report contains every tool result, step, token and cost.

A checked quote proves that the text exists, not that the conclusion is right. Treat the answer as a well-researched lead.

## Ways to run it

| Command | |
|---|---|
| `investigate` | One incident, live or recorded |
| `serve` | Starts when Alertmanager reports an alert. Web pages, metrics, Slack |
| `mcp` | Offers the tools to Claude Code or another agent |
| `tool` | Runs one tool by hand, without a model |
| `bench` | Measures the agent on 40 public incidents |

## Results

**42% on 33 recorded incidents that it had not been tuned on** (95% interval 26% to 59%), with Claude Opus 5.6. One run took 1.3 minutes on average and cost $1.03 at API list prices.

In 12 of the 18 that scored 0, the answer key blames a feature flag that the running system appears never to have loaded. The agent found the flag in all 12 and, in 10, gave the evidence against it. [The results](docs/results.md) show that evidence, the other misses, and what the number does not prove. [The benchmark page](docs/benchmark.md) has the rules.

What is tested: every tool against recorded incidents and against real Prometheus, Loki, Jaeger, Git, pprof and Kubernetes servers, in CI and without a model.

## Documents

- [How it works](docs/architecture.md)
- [Benchmark results](docs/results.md)
- [Configuration](docs/configuration.md)
- [Security](docs/security.md)
- [Benchmark](docs/benchmark.md)
- [Live demo](docs/demo.md)

Apache-2.0. Benchmark data by the ITBench-AA authors, CC-BY-4.0, downloaded on demand and not part of this repository.

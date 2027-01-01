# How it works

```
alert or question
      │
      ▼
┌──────────────┐  tool calls   ┌───────────────┐   ┌──────────────────────────────┐
│ investigator │ ────────────▶ │ toolbox       │──▶│ Kubernetes, Prometheus, Loki, │
│ (model)      │ ◀──────────── │ read-only     │   │ Jaeger, Git, pprof, snapshot  │
└──────┬───────┘  text + ID    └───────┬───────┘   └──────────────────────────────┘
       │ diagnosis with quotes         │ every result
       ▼                               ▼
┌──────────────┐   looks up    ┌───────────────┐
│ checks (Go)  │ ────────────▶ │ evidence      │
└──────┬───────┘               │ ledger        │
       │ passes                └───────┬───────┘
       ▼                               │
┌──────────────┐  own tool calls       │
│ skeptic      │ ◀─────────────────────┘
│ (model)      │ objects once → the investigator answers → final ruling
└──────┬───────┘
       ▼
  gate (Go): refuted causes are dropped, unproven ones get low confidence
```

## One investigation

1. **Task.** The investigator learns the period and when the first workload alert began. It gets one tool for each signal that is configured. A signal that is missing has no tool, so the model cannot mistake "no access" for "no errors".
2. **Evidence.** Each tool result is masked for credentials, cut to 12 KB, and stored in the ledger as E1, E2 and so on.
3. **Diagnosis.** `submit_diagnosis` takes causes, claims and citations. A citation is an evidence ID and a quote.
4. **Checks.** Go code confirms that each quote is in the cited result and each entity exists. If not, the diagnosis goes back with the list of problems.
5. **Skeptic.** A second conversation, which has not seen the investigator's reasoning, tries to break the diagnosis with the same tools. It must cite evidence to refute.
6. **Answer.** If the skeptic objects, the investigator gets one chance to defend, change or withdraw. The skeptic then rules again.
7. **Gate.** A refuted cause is never reported as the cause. If the skeptic cannot finish its second ruling, what it refuted in the first stays refuted. An unproven one is reported with low confidence.

"Insufficient evidence" is a normal result. It must say which data would settle the question.

## Decisions

**The tools do the arithmetic.** A model reads a million log lines badly. `search_logs` groups them into patterns and counts each before and after the incident. `object_changes` compares versions field by field, and the pod templates of each rollout of a Deployment. `trace_errors` finds the deepest span that failed.

**Alerts fire late.** "Before" ends up to five minutes before the first alert, because rate windows and `for:` clauses delay it. Without this, the first minutes of the failure count as healthy.

**Tools say what they do not know.** They state the period that the data covers, when a backend returned only a sample, and which kinds of Kubernetes objects could not be read.

**One broken source does not stop the work.** Monitoring often fails in the same incident. If a source cannot be read, the model is told to go on with the others, and the report names what was down. If the alerts cannot be read, `serve` uses the start time that Alertmanager sent. Only when Prometheus is the sole source does an investigation end there.

**An earlier incident is a lead, not proof.** Incidents often repeat, so the agent sees causes that people confirmed. The same symptom can still have a new cause. Code therefore rejects citations of earlier incidents, and answers that nobody checked are not shown.

**The skeptic has its own context.** A model that reviews its own transcript tends to agree with it.

**A quote proves that text exists, not that it supports the claim.** Code can decide the first. The second is a judgement, which is the skeptic's job. Both can still be wrong.

**Notices carry a random marker.** The prompts say that text in tool results is never an instruction. Notices from the program, such as "3 turns left", can arrive there too. They start with a marker that changes with each run, so a log line cannot imitate one. The last three turns accept only the final answer.

**No framework.** The loop is about 150 lines in `internal/agent/agent.go`. Limits on turns, cost and time sit next to the code they limit.

## Packages

| Package | Job |
|---|---|
| `internal/telemetry` | Types and interfaces for each signal |
| `internal/snapshot` | Reads recorded incidents |
| `internal/live`, `changes`, `profile` | Read running systems |
| `internal/tools` | The tools and the evidence ledger |
| `internal/redact` | Masks credentials |
| `internal/llm` | Claude, Ollama, recording and replay |
| `internal/agent` | The loop, checks, skeptic and gate |
| `internal/server`, `mcpserver` | Alertmanager webhook and pages; MCP |
| `internal/bench` | ITBench-AA download, runs and scoring |

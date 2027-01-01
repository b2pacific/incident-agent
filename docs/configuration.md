# Configuration

## Live systems

`-config` names a YAML file. Leave a section out and the agent works without that signal. `${NAME}` takes a value from the environment.

```yaml
prometheus:                 # metrics and alert history; also Thanos and Mimir
  url: https://prometheus.example.com
  headers: {Authorization: "Bearer ${PROM_TOKEN}"}
loki:
  url: https://loki.example.com
  headers: {X-Scope-OrgID: prod}
  service_label: service_name   # defaults shown; change them to match your labels
  pod_label: pod
  namespace_label: namespace
jaeger:
  url: https://jaeger.example.com
kubernetes:                 # leave the values empty inside a cluster
  kubeconfig: /home/me/.kube/config
  context: prod
  namespaces: [shop, payments]  # default: all that the credentials allow
repos: [/srv/repos/shop-config, /srv/repos/cart]   # local clones; keep them up to date
profiles:                   # services with net/http/pprof
  cart: http://cart:6060
```

A live cluster keeps old versions of one thing only: the pod templates of Deployments, in their old ReplicaSets. From these the agent shows what each rollout changed, as far back as `revisionHistoryLimit` allows (10 by default). For all other objects, such as ConfigMaps and StatefulSets, it sees who last wrote which fields and when, but not the old values. A Git repository of your manifests fills that gap.

## Models

| `-model` | Needs |
|---|---|
| `claude-opus-5-6` (default) and other Claude models | `ant auth login` or `ANTHROPIC_API_KEY` |
| `claude-code:NAME`, such as `claude-code:claude-opus-5-6` | [Claude Code](https://code.claude.com), signed in |
| `ollama:NAME` | [Ollama](https://ollama.com) and a model that supports tools |

`-skeptic` picks another model for the second opinion. `-effort` sets how hard Claude thinks. If a Claude model declines a request, the API passes it on to a fallback model.

`claude-code:` runs the `claude` command with your plan. It uses up the same allowance as your other work in Claude Code. The costs shown are what the tokens would cost at list price. Claude Code gets only the investigation tools, none of its own, and does not load your settings or `CLAUDE.md`. Use it for yourself. For a server that others rely on, use an API key.

For Ollama, `-context` must fit in memory. When a conversation gets too long, old tool results are shortened, and the model can read them again by ID.

## Limits

| Flag | Default | |
|---|---|---|
| `-max-turns` | 40 | turns of the investigator |
| `-max-cost` | 5 | US dollars for one investigation, checked before each turn |
| `-timeout` (serve) | 20m | time for one investigation |
| `-daily-cost` (serve) | 50 | US dollars in 24 hours |
| `-queue`, `-workers` (serve) | 20, 1 | waiting and running investigations |
| `-cooldown` (serve) | 30m | repeats of an alert group are ignored for this long |
| `-keep` (serve) | 0 | finished investigations are deleted after this long, such as `2160h`; 0 keeps them |

## Alertmanager

```yaml
receivers:
  - name: incident-agent
    webhook_configs:
      - url: http://incident-agent.incident-agent:8080/webhook/alertmanager
        send_resolved: false
        http_config: {authorization: {credentials_file: /etc/alertmanager/incident-agent-token}}
```

The server reads its token from `INCIDENT_AGENT_TOKEN` and an optional Slack address from `SLACK_WEBHOOK_URL`. `deploy/kubernetes.yaml` runs it in a cluster.

## Past incidents

Incidents repeat. Each report on the server asks if the answer was right, and what fixed the problem. When the same alert comes back:

- The Slack message and the report say how often it was investigated before, and show the last cause that a person confirmed, with their note.
- The agent gets the tool `past_incidents`. It shows confirmed causes, answers that were wrong, and notes. An answer that nobody checked is not shown, so a mistake cannot spread by itself.
- An earlier cause is only a lead. Code rejects a diagnosis that cites it as evidence.

"The same alert" means the same Alertmanager group, or the same alert name with the same `namespace`, `service`, `service_name` and `job`.

To review from a script, send a form:

```sh
curl -H "Authorization: Bearer $INCIDENT_AGENT_TOKEN" https://incident-agent.example.com/investigations/ID/review \
  --data-urlencode verdict=right --data-urlencode "note=Reverted the pool size"
```

`/metrics` counts right and wrong answers, which shows how good the agent is on your incidents. Reviews are deleted together with their investigation after `-keep`.

## Other agents

`incident-agent mcp` offers the same tools over MCP. For Claude Code:

```sh
claude mcp add incident -- incident-agent mcp -config /path/to/config.yaml -last 2h
```

The period moves along during a session: `-last 2h` always means the two hours before the call.

# Security

The agent reads production data and sends parts of it to a model. This page says what limits the damage and what does not.

## What an attacker can try

**Instructions hidden in logs.** Anyone who can make a service log text can put words in front of the model.

- Every tool only reads. There is no shell, no write call and no tool that sends data to an address the model chooses. A successful injection can therefore cause a wrong diagnosis or wasted turns, not a change to your systems.
- The prompts mark tool results as data, and the skeptic reads the evidence again in a separate conversation. This makes manipulation harder. It does not rule it out.
- Reports escape all evidence, and pages load nothing from other hosts.

**Credentials in telemetry.** Tool results pass through a filter that masks common key formats, passwords in URLs, and values under names such as `password` or `token`. If such a value changes, the agent learns that it did, but not the values. Kubernetes Secrets are never requested. The filter works on patterns, so it will miss a secret that looks like ordinary text. Keep secrets out of logs.

**The web server.** Everything except `/healthz` needs the token. Bodies are limited to 4 MB, repeats of an alert group are ignored, the queue has a limit, and `-daily-cost` stops an alert storm from running up a bill. Forms sent from other websites are refused. The server does not speak TLS, so put it behind something that does.

**Watched repositories.** Git runs with fixed arguments, without external diff programs or text converters, and commit hashes are checked.

## What leaves your network

- Notes that people add to a report go to the model when the same alert or a matching search comes up, and the last confirmed one goes to Slack. Credentials are masked first, as in tool results.
- Tool results go to the model provider you choose. With `ollama:` they stay on your machine.
- Slack messages contain the alert name, the answer and its summary, but no quotes. The summary is written by the model and can repeat details from logs. If an investigation fails, the message says only that; the reason is on the web page.
- Claude Opus 5.6 needs 30-day data retention at Anthropic. Without that, choose another model with `-model`.

## Access to give it

`deploy/kubernetes.yaml` has a role that can only list. If a resource is forbidden, the agent carries on without it. Give the other backends read-only credentials too: the agent only sends GET requests, but a credential can be stolen.

A CPU profile costs the target a few percent of one core for five seconds. List only services under `profiles` where that is acceptable.

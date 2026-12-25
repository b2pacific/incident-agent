# Benchmark

[ITBench-AA](https://huggingface.co/datasets/ArtificialAnalysis/ITBench-AA) has 40 public recordings of Kubernetes incidents: alerts, events, objects, logs, traces and metrics. Each has a list of the entities that really caused it. The data is licensed CC-BY-4.0 by its authors.

```sh
incident-agent bench fetch -scenarios dev          # 13 MB to 1.3 GB for each scenario, 31 GB for all
incident-agent bench run   -scenarios dev -model claude-opus-5-6
incident-agent bench report
```

An interrupted run continues where it stopped. Finished runs are never repeated, so a bad result cannot be rerolled by accident.

## Rules

**Score.** An answer that misses a root cause gets 0. One that finds them all gets its precision: correct entities divided by all entities it named. This is the dataset's main measure. The report also shows how often the agent named an innocent entity and how often it gave no answer.

**Repeats.** `-repeats 3` runs each scenario three times. Repeats are averaged within a scenario. The 95% interval comes from resampling scenarios, because repeats of one scenario are not independent.

**Missing causes.** Some recordings do not contain the object that caused the incident. In dev scenarios 26 and 27 its name appears in no file. The honest answer there is "insufficient evidence", which scores 0. The report therefore has a second score, for the scenarios whose causes were recorded.

This check only looks for the object, not for the change to it. In dev scenario 3 the truth is a feature flag that was switched on in `flagd-config`, but every recorded version of that object shows the flag off. Read the details of a wrong answer before you blame the agent.

**Only the object counts.** The score does not check the explanation. In dev scenario 40 the agent got full marks for naming the `valkey-cart` Deployment, but did not find that a sidecar had filled its storage.

**Failures count.** A run that crashes or times out scores 0 and is listed.

**Two splits.** Scenarios 1, 3, 26, 27, 35, 37 and 40 are the dev split, used while building the tools. The other 33 are held out. Their answers were not read during development. Quote only the held-out score as a result. If you tune prompts or tools on it, it stops being held out.

The held-out set was run once, on 25 December 2026. [The results](results.md) include an analysis of its answers, so for later versions of the agent it is no longer unseen.

**No leaks.** The download puts answers in `data/truth`, outside the directory that the tools can read, and skips other files that hint at the answer. The agent sees the incident as "Recorded incident", without its number.

## How the score differs from the published one

Do not put these numbers next to the public leaderboard. Its scorer uses a language model to match the names in an answer to the entities in the truth. This one uses the patterns in the dataset, so that the same answer always gets the same score. Three rules fill the gaps:

- A Deployment, StatefulSet, DaemonSet or ReplicaSet counts as its pods, and the other way round. The part of this rule for patterns that are written for pods was added after the held-out run. It raised two scenarios.
- A Chaos Mesh Schedule counts as the experiments it launches, if its name and namespace fit. It does not work the other way round. This rule was added after dev scenario 35, where the agent named the Schedule and the truth names the experiment. It raised that run from 0 to 1. No held-out scenario had been run.
- If a name fits several entities, a root cause wins.

The agent also uses its own tools and prompts, not the leaderboard's shell.

Claude Code adds its own handling of long conversations and retries, so report `claude-code:` runs separately from runs through the API.

## Does the skeptic help?

Measure it. The same model with and without the second opinion:

```sh
incident-agent bench run -scenarios held-out -repeats 3
incident-agent bench run -scenarios held-out -repeats 3 -no-skeptic
incident-agent bench report
```

The skeptic should lower "Named an innocent" by more than it lowers "Found every cause". If it does not, it is not worth its cost.

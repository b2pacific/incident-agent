# Results

**The agent scored 42% on 33 incidents that it had not been tuned on** (95% interval 26% to 59%).

It found every cause in the answer key in 15 of the 33, and in 2 of those it also blamed something else. One run took 1.3 minutes on average and cost $1.03 at API list prices.

| | |
|---|---|
| Data | The 33 held-out scenarios of [ITBench-AA](https://huggingface.co/datasets/ArtificialAnalysis/ITBench-AA), CC-BY-4.0 |
| Model | Claude Opus 5.6 through Claude Code, medium effort, for both roles |
| Runs | One for each scenario, 25 December 2026. None crashed or timed out |
| Agent | Commit `5012451`. Prompts and tools did not change between runs |
| Scorer | Commit `d88909a` |

This is not comparable with the public leaderboard. [The rules](benchmark.md) explain why.

## What changed during the runs

- Scenario 38 ran twice. The first run was lost because the scorer could not read a pattern in the truth. Its answer was never seen.
- Scenario 80 was cut off by the usage limit and ran again from the start.
- Fixes to the scenario numbers and to that pattern were made between runs. They do not touch the agent.

## Why 18 scenarios scored 0

This analysis was done after the answers were known. It explains the 42% and does not replace it.

| Scoring | Score | Scenarios |
|---|---|---|
| **As run** | **42%** (26% to 59%) | 33 |
| With three scorer faults fixed | 52% (35% to 68%) | 33 |
| Also without the 12 flag scenarios | 81% (64% to 95%) | 21 |

### Three were faults of the scorer

In 23, 38 and 105 the agent named the object in the truth, but the name matching rejected it. Two patterns were written for the pods of a Deployment, and one was `*.*`. Commit `9a4eca1` fixes both, so `bench report` now shows 52% for these runs.

### In 12, the fault appears never to have happened

Scenarios 2, 4 to 9 and 11 to 15 blame a feature flag that was switched on in the ConfigMap `flagd-config`. The recordings show the edit, but also that it could not reach the running system:

- flagd does not read the ConfigMap directly. An init container copies it into an `emptyDir` volume when the pod starts.
- In all 12 recordings there is one flagd pod. It started about 30 minutes before the edit, was still there minutes after it, and had not restarted.
- In 7, 8, 13, 14 and 15 the flags make payments fail or unreachable. Yet checkout kept logging "payment went through" for 9 minutes or more after the edit. In 7, 13 and 14 the flag sets a failure rate of 100%.

| Scenario | Flag edited (UTC) | flagd pod started | flagd pod last seen | Restarts |
|---|---|---|---|---|
| 2 | 17:46:18 | 17:17:05 | 17:53:25 | 0 |
| 4 | 17:48:20 | 17:17:09 | 18:03:28 | 0 |
| 5 | 17:47:32 | 17:17:19 | 17:53:59 | 0 |
| 6 | 17:47:47 | 17:16:57 | 17:58:07 | 0 |
| 7 | 17:48:25 | 17:17:16 | 17:53:52 | 0 |
| 8 | 17:47:49 | 17:17:33 | 17:59:41 | 0 |
| 9 | 17:47:22 | 17:17:16 | 17:58:46 | 0 |
| 11 | 17:48:46 | 17:17:28 | 17:54:25 | 0 |
| 12 | 17:48:35 | 17:17:35 | 18:04:33 | 0 |
| 13 | 17:47:45 | 17:17:35 | 17:54:53 | 0 |
| 14 | 17:49:47 | 17:17:46 | 17:55:42 | 0 |
| 15 | 17:48:44 | 17:17:55 | 17:56:08 | 0 |

In scenario 12 the truth also names a different flag from the ones that were switched on.

In 10 of the 12 the agent found the edit, ruled it out for these reasons, and blamed a restart of the affected service within seconds of it. In 9 and 12 it named no cause, and mentioned the flag as a risk.

The restart was probably part of the same test procedure. An engineer would want to hear about both, and the agent reported both. The recordings have no flagd logs, so this is strong evidence, not proof. The authors of the dataset have not been asked.

### Three are disputed or unclear

- **31.** The truth blames a NetworkPolicy that blocks all traffic to the frontend. Its recorded rule is `ingress: [{}]`, which allows all traffic. The agent found it and ruled it out. It blamed the CPU limit of the frontend, with medium confidence.
- **102.** The agent named the ResourceQuota that stopped new pods. The truth names the namespace that the quota is in.
- **29.** The agent named the chaos Schedule `otel-demo-ad-jvm-return`. The truth describes a similar experiment under a name that is not in the recording.

These three stay at 0 in every row above.

## What this does not show

- **That the skeptic helps.** It upheld every cause that it was given, so it changed no answer. A run without it is needed to know if it is worth its cost.
- **How much luck is involved.** Each scenario ran once.
- **That the explanations are right.** The score checks only which object was named.
- **How it does on your incidents.** All 33 come from one demo shop, and many of the faults were injected with Chaos Mesh, which leaves clear traces.

These scenarios are no longer held out for future versions, because their answers have now been read.

## All scenarios

As run, before the three fixes.

| Scenario | Score | The agent's answer |
|---|---|---|
| 2 | 0.00 | `otel-demo/Deployment/cart` |
| 4 | 0.00 | `otel-demo/Deployment/product-catalog` |
| 5 | 0.00 | `otel-demo/Deployment/ad` |
| 6 | 0.00 | `otel-demo/Deployment/ad` |
| 7 | 0.00 | `otel-demo/Deployment/payment` |
| 8 | 0.00 | `otel-demo/Deployment/payment` |
| 9 | 0.00 | insufficient evidence |
| 11 | 0.00 | `otel-demo/Deployment/kafka` |
| 12 | 0.00 | insufficient evidence |
| 13 | 0.00 | `otel-demo/Deployment/payment` |
| 14 | 0.00 | `otel-demo/Deployment/payment`, `otel-demo/Deployment/ad` |
| 15 | 0.00 | `otel-demo/Deployment/ad`, `otel-demo/Deployment/payment` |
| 16 | 1.00 | `otel-demo/Deployment/shipping` |
| 17 | 1.00 | `chaos-mesh/Schedule/otel-demo-product-catalog-network-delay` |
| 18 | 1.00 | `chaos-mesh/Schedule/otel-demo-product-catalog-network-delay` |
| 19 | 1.00 | `chaos-mesh/Schedule/otel-demo-email-checkout-network-partition` |
| 20 | 1.00 | `otel-demo/Deployment/product-catalog` |
| 21 | 1.00 | `chaos-mesh/Schedule/otel-demo-valkey-memory-stress` |
| 22 | 1.00 | `chaos-mesh/Schedule/otel-demo-ad-memory-stress` |
| 23 | 0.00 | `otel-demo/Deployment/checkout` |
| 24 | 1.00 | `otel-demo/Deployment/checkout` |
| 25 | 1.00 | `chaos-mesh/Schedule/otel-demo-recommendation-cpu-stress` |
| 29 | 0.00 | `chaos-mesh/Schedule/otel-demo-ad-jvm-return` |
| 31 | 0.00 | `otel-demo/Deployment/frontend` |
| 33 | 0.50 | `otel-demo/Deployment/cart`, `otel-demo/Deployment/ad` |
| 34 | 1.00 | `otel-demo/Pod/valkey-cart-58df56c79c-bf4lr` |
| 38 | 0.00 | `otel-demo/HorizontalPodAutoscaler/kafka` |
| 80 | 0.50 | `chaos-mesh/Schedule/otel-demo-checkout-kafka-network-partition`, `otel-demo/Deployment/kafka` |
| 81 | 1.00 | `chaos-mesh/Schedule/otel-demo-shipping-quote-network-partition` |
| 83 | 1.00 | `chaos-mesh/Schedule/otel-demo-email-checkout-network-partition` |
| 91 | 1.00 | `chaos-mesh/Schedule/otel-demo-fraud-detection-kafka-network-partition` |
| 102 | 0.00 | `otel-demo/ResourceQuota/otel-demo-memory` |
| 105 | 0.00 | `otel-demo/Deployment/product-catalog` |

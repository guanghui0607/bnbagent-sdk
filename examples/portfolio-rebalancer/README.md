# Portfolio Rebalancer — sample BNBAgent

A small ERC-8004 agent that proposes a portfolio rebalance for a BSC wallet.

The interesting bit is the *deployment* path, not the trading logic: this
example shows how an agent's source directory is shipped through the BNBAgent
deploy SDK to AWS, exercising the Tier-1 service set
(`AgentCoreRuntime + Bedrock + WalletKMS + GatewayInboundRole + CloudWatchLogs`).

## Files

| File | What it is |
| --- | --- |
| `agent.py` | Job handler: `process_task(job)` returns `(body, metadata)` |
| `requirements.txt` | `boto3` for the Bedrock fallback path |
| `Dockerfile` | Lambda-style image used when shipped as a container artefact |

Notably absent: there is **no `agent.json`**. The deploy SDK runs Bedrock
Claude over `agent.py` + `Dockerfile` + `requirements.txt` and synthesises
the typed `AgentInfraRequirements` itself — the developer never hand-writes
the infra spec.

## Behaviour

- **With `BEDROCK_MODEL_ID` set** — calls Bedrock Claude to reason about
  volatility/correlation and propose USD deltas.
- **Without** — deterministic mean-variance lite: tilt target weights by
  inverse 30-day volatility, compute deltas, drop dust trades.

The deterministic path is what tests and `examples/deploy_real.py` use; the
Bedrock path activates after `bnbagent deploy apply` provisions the runtime.

## Smoke test

```bash
cd examples/portfolio-rebalancer
python agent.py
```

## Deploy via the SDK

```bash
# Source-dir artefact:
bnbagent deploy plan \
  --artefact "$(pwd)" \
  --build-dir /tmp/portfolio-rebalancer-build \
  --planner-endpoint https://planner.bnbagent.example/plan \
  --manifest path/to/sdk-manifest.json

bnbagent deploy apply --build-dir /tmp/portfolio-rebalancer-build
```

End-to-end driver (no real planner needed) lives at
`../deploy_real.py` — see that script for the full flow.

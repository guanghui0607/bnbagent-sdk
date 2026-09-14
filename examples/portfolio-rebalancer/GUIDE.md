# Portfolio Rebalancer — End-to-End Deploy Guide

This walks a developer all the way from "I have an `agent.py`" to a live
AgentCore Runtime in their AWS account, then back to a clean teardown. Every
step uses real components — real Bedrock Claude for the requirements
extraction, real `aws-cdk-lib` constructs for the synthesised stack, real
`AWS::BedrockAgentCore::Runtime` for the deployed agent.

The local driver in `../deploy_real.py` runs the BNB control-plane logic (the
extractor + skeleton renderer + Ed25519 signer) in-process so you can exercise
the full SDK against your own AWS account without depending on a hosted BNB
control plane.

---

## 0. Prerequisites

You need:

| Requirement | Why |
| --- | --- |
| Python 3.11+, `uv` (or pip) | Run the SDK and CLI |
| AWS account + `AWS_PROFILE` configured | Target account for the deploy |
| Bedrock model entitlement for `anthropic.claude-3-5-haiku-20241022-v1:0` in `us-west-2` | The extractor calls it |
| Bedrock AgentCore enabled in the target region | Real runtime construct |
| `npm i -g aws-cdk` | Need the `cdk` CLI on PATH |
| `cdk bootstrap aws://<acct>/<region>` already run | Real `cdk deploy` requires it |
| Docker Desktop running | `AgentRuntimeArtifact.from_asset` builds an OCI image during deploy |

Verify:

```bash
aws sts get-caller-identity --profile dev
cdk --version          # 2.257+
docker info > /dev/null && echo ok
```

---

## 1. Write the agent

The agent lives in **its own directory**. Everything in that directory becomes
the deployable artefact: source files, `requirements.txt`, `Dockerfile`. The
`examples/portfolio-rebalancer/` directory in this repo is the canonical shape.

```
portfolio-rebalancer/
├── agent.py            # job handler: process_task(job) -> (body, metadata)
├── requirements.txt    # pip deps the container needs
├── Dockerfile          # container image (FROM public.ecr.aws/lambda/python:3.12)
└── README.md
```

`agent.py` exposes a `process_task(job: dict) -> tuple[str, dict]` entrypoint
— that's the single contract the AgentCore container invokes per job.

**There is no `agent.json` to write.** The deploy SDK's BNB-side extractor
runs Bedrock Claude over `agent.py` + `Dockerfile` + `requirements.txt` and
synthesises the typed `AgentInfraRequirements` itself — Bedrock model IDs
come from the `boto3.client("bedrock-runtime").invoke_model(modelId=...)`
literals it finds in your code; KMS / IAM / Logs defaults come from the
schema. If you ever do want to pin specific values (memory, retention,
specific contract purposes), drop in an `agent.json` and the extractor will
treat it as an override — but it is not part of the normal workflow.

---

## 2. Smoke-test the agent locally

```bash
cd bnbagent-sdk/examples/portfolio-rebalancer
uv run python agent.py
```

Expected: a JSON document with `actions[]` and `rationale`. No AWS calls; this
runs the deterministic vol-tilt fallback path.

---

## 3. Dry-run the extractor (offline, no Bedrock entitlement needed)

The extractor has an AST-based fallback for reviewers without Bedrock access.
Run the full driver with the offline switch to confirm the wire-up before you
spend any Bedrock tokens:

```bash
cd bnbagent-sdk
BNBAGENT_OFFLINE_EXTRACTOR=1 BNBAGENT_KEEP_BUILD=1 \
  uv run python examples/deploy_real.py
```

Expected last lines:

```
[plan] bundle verified
[plan]   skeleton manifest: 71e9247f31a7… (version v1.0.0)
[plan]   extractor: anthropic.claude-3-5-haiku-20241022-v1:0 prompt v1
[synth] cdk.out: /var/folders/.../build/cdk.out
[synth] stacks: PortfolioRebalancerStack
```

The driver logs the temp build dir (`BNBAGENT_KEEP_BUILD=1` keeps it). Inspect
the synthesised CFN to confirm the Tier-1 resource set:

```bash
python3 -c "import json,sys;t=json.load(open(sys.argv[1]));[print(r,t['Resources'][r]['Type']) for r in t['Resources']]" \
  /var/folders/.../build/cdk.out/PortfolioRebalancerStack.template.json
```

You should see exactly:

```
LogEncryptionKey…           AWS::KMS::Key
AgentLogs…                  AWS::Logs::LogGroup
WalletSigningKey…           AWS::KMS::Key
AgentExecutionRole…         AWS::IAM::Role
AgentExecutionRoleDefault…  AWS::IAM::Policy
GatewayInboundRole…         AWS::IAM::Role
GatewayInboundRoleDefault…  AWS::IAM::Policy
AgentRuntime…               AWS::BedrockAgentCore::Runtime
```

`AWS::BedrockAgentCore::Runtime` is the real GA construct from
`aws-cdk-lib>=2.257` — same resource a hand-written CDK app would emit.

---

## 4. Run the real extractor against Bedrock

Drop the offline flag. The driver now calls real Claude Haiku via Bedrock to
read your source files and produce the typed `AgentInfraRequirements`:

```bash
AWS_PROFILE=dev AWS_REGION=us-west-2 \
  uv run python examples/deploy_real.py
```

Cost is well under \$0.001 per run (~6 KB of source, single invocation).

If Bedrock returns malformed JSON or fails schema validation, the driver
re-raises `ExtractorError` with the raw response truncated to 1 KB so you can
see what the model emitted. Fix the source (or `agent.json`) until the
extractor produces all five Tier-1 services and the schema validates.

---

## 5. Review the inferred infra spec

This is the step the developer most cares about. After `[plan] bundle
verified`, the SDK prints a summary of what Claude inferred from your source
and writes the full structured spec to `build/agent.inferred.json`:

```
[plan] inferred infrastructure (review before apply):
[plan]   estimated_concurrency: 3
[plan]   runtime: memory=512MB timeout=60s image=public.ecr.aws/lambda/python:3.12
[plan]   bedrock models: anthropic.claude-3-5-haiku-20241022-v1:0
[plan]   wallet KMS purposes: erc8004 (sign-only ECC_SECG_P256K1)
[plan]   log retention: 30 days (CMK-encrypted)
[plan]   tier-2 services inferred: agentcore_memory, agentcore_gateway
```

Read `build/agent.inferred.json` end-to-end. **If anything looks wrong, fix
the source code and re-plan**, not the JSON — the spec is derived from your
code, so editing the source is the source-of-truth way to change it:

| Want to change | Edit |
| --- | --- |
| Bedrock model list | `agent.py` — the `modelId="…"` literals |
| Memory / timeout | Add real workload signals (e.g. larger pandas frames → bigger memory) |
| Wallet contract purposes | The contract address constants in `agent.py` |
| Log retention | (Currently defaults to 30; pin via the override path below) |

If you really need to **pin** a value the model can't infer, drop a top-level
`agent.json` next to `agent.py` with just the keys you want to override:

```json
{ "memory_mb": 1024, "needs": { "logs": { "retention_days": 90 } } }
```

The extractor treats `agent.json` as a strong override. This is the escape
hatch — not the default workflow.

## 6. Inspect the generated infra (CloudFormation or CDK)

The SDK can present the generated infra in two formats. Pick whichever you
prefer with `--format` on `bnbagent deploy plan`:

| `--format` | Build-dir layout | Who it's for |
| --- | --- | --- |
| `cloudformation` (default) | `template.json` at the top, CDK hidden under `.cdk-internal/` | Devs who don't want to learn CDK — read a single CFN template, run `aws cloudformation deploy` if they want to bypass `bnbagent deploy apply` |
| `cdk` | Rendered `app.py` + `cdk.json` + `src/` at the top | Devs already comfortable with CDK who want to inspect or extend the L2 constructs |

`bnbagent deploy apply` works the same in both modes — it locates the CDK
working dir automatically.

### CloudFormation layout (default)

```
build/
├── template.json           # synthesised CFN — read THIS to review infra
├── agent.inferred.json     # structured spec Claude inferred
├── .bnbagent-plan.json     # signed plan metadata
└── .cdk-internal/          # CDK source hidden here (don't edit)
    ├── app.py
    ├── cdk.json
    ├── requirements.txt
    ├── src/                # agent source consumed by from_asset
    └── cdk.out/            # synth output
```

The `template.json` references CDK's bootstrap qualifier (`hnb659fds`) for
the asset bucket / image repo — that's why `cdk bootstrap` is a one-time
prereq even in CFN mode.

### CDK layout (opt-in)

```
build/
├── app.py                  # rendered CDK app — readable Python
├── cdk.json                # cdk entrypoint
├── requirements.txt        # cdk python deps
├── agent.inferred.json     # what Claude inferred (review this)
├── .bnbagent-plan.json     # signed plan metadata
├── src/                    # the agent source dir, used by from_asset
│   ├── agent.py
│   ├── Dockerfile
│   └── requirements.txt
└── cdk.out/                # synth output (after `apply`)
```

`app.py` is regular CDK Python — open it. The interesting parts:

```python
wallet_key = kms.Key(self, "WalletSigningKey",
    key_spec=kms.KeySpec.ECC_SECG_P256K1,        # ERC-8004 wallet
    key_usage=kms.KeyUsage.SIGN_VERIFY,
    removal_policy=RemovalPolicy.RETAIN)

execution_role.add_to_policy(iam.PolicyStatement(
    actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
    resources=[f"arn:aws:bedrock:…::foundation-model/{model_id}" for …]))

agent_artifact = agentcore.AgentRuntimeArtifact.from_asset('./src')
runtime = agentcore.Runtime(self, "AgentRuntime",
    runtime_name='portfolio_rebalancer',
    agent_runtime_artifact=agent_artifact,
    execution_role=execution_role,
    environment_variables={…})
```

That's the production-shape topology: BedrockAgentCore Runtime + scoped IAM
+ sign-only KMS for the ERC-8004 wallet + encrypted log group.

---

## 7. Real deploy + destroy (creates real AWS resources)

Set the deploy flag to actually `cdk deploy` then `cdk destroy`:

```bash
BNBAGENT_REAL_DEPLOY=1 \
AWS_PROFILE=dev AWS_REGION=us-west-2 \
  uv run python examples/deploy_real.py
```

What happens:

1. CDK builds the agent Docker image from `build/src/Dockerfile` and pushes it
   to your CDK assets ECR repo.
2. CFN creates the KMS keys, IAM roles, log group, and the AgentCore Runtime
   pointing at the freshly-pushed container.
3. Driver logs every CFN output — `RuntimeArn`, `RuntimeId`, `WalletKeyArn`,
   `ExecutionRoleArn`, `GatewayRoleArn`, `LogGroupName`.
4. `cdk destroy` runs immediately. The `WalletSigningKey` has
   `RemovalPolicy.RETAIN`, so it stays scheduled for deletion (7-day window) —
   everything else is torn down.

If destroy fails (rare; usually a hung CFN stack), the driver logs the error
and exits non-zero. Clean up by hand with:

```bash
cdk destroy --app cdk.out PortfolioRebalancerStack \
  --profile dev --region us-west-2 --force
```

---

## 8. Verify the live runtime — call it from a second agent

`call_runtime.py` (next to this guide) is a minimal caller agent that invokes
the deployed runtime via `bedrock-agentcore.invoke_agent_runtime`. It either
takes the ARN from `RUNTIME_ARN` or auto-discovers it from
`<build_dir>/cdk-outputs.json`.

```bash
# A) ARN explicit (copy from the [deploy] CFN output):
AWS_REGION=us-west-2 \
RUNTIME_ARN=arn:aws:bedrock-agentcore:us-west-2:<acct>:runtime/portfolio_rebalancer-XXXX \
  uv run python examples/portfolio-rebalancer/call_runtime.py

# B) Auto-discover from build dir:
AWS_REGION=us-west-2 BUILD_DIR=/path/to/build \
  uv run python examples/portfolio-rebalancer/call_runtime.py
```

Expected output (the JSON `process_task` returned, decoded):

```json
{
  "actions": [
    {"symbol": "BNB",  "delta_usd": -1234.56, "target_weight": 0.378},
    {"symbol": "BTCB", "delta_usd":   456.78, "target_weight": 0.412},
    {"symbol": "ETH",  "delta_usd":   777.78, "target_weight": 0.210}
  ],
  "rationale": "Tilted 3 target weights by inverse 30-day volatility …"
}
```

The invocation routes through your `process_task`, exercises the full
container path including the Bedrock invoke (because `BEDROCK_MODEL_ID` is set
on the runtime by the rendered stack).

For a CLI-only sanity check without the caller agent:

```bash
aws bedrock-agentcore-control list-agent-runtimes --region us-west-2
```

---

## 9. Troubleshooting

**`extractor JSON failed schema validation`**
Claude returned JSON that doesn't fit `AgentInfraRequirements`. The driver
prints the raw response. Usually means the model picked an out-of-enum value
(e.g. `memory_mb=900`, retention=`45 days`). Re-run — Claude is non-zero
temperature on retries, but the driver pins `temperature=0.0` so this is
typically a prompt/schema gap rather than a flake. File a bug if reproducible.

**`Bedrock invoke_model failed for … in us-west-2`**
Most common: the AWS account doesn't have model invocation entitlement for
Claude Haiku. Either request access in the Bedrock console, switch
`BEDROCK_MODEL_ID` to a model you have, or set
`BNBAGENT_OFFLINE_EXTRACTOR=1` to use the AST fallback.

**`signature verification failed` / `skeleton manifest hash not in allowlist`**
The pre-rendered hash in the dev-side manifest drifted from what the planner
emitted. The driver computes both deterministically; if you edited
`bnbagent/deploy/skeleton.py` between the seed step and the actual call, the
seeded hash is stale. Re-run the driver — `_seed_skeleton_hash` will
recompute.

**`cdk deploy` hangs at "Building Docker image"**
Docker Desktop isn't running, or the daemon is unreachable. `docker info`
should print without error before you set `BNBAGENT_REAL_DEPLOY=1`.

**`WAF: Container URI validation skipped`**
Not an error. CDK can't resolve the asset URI until deploy time because the
URI contains CFN tokens. The asset still gets built and pushed correctly.

**Stuck stack after a failed deploy**
```bash
aws cloudformation delete-stack --stack-name PortfolioRebalancerStack \
  --profile dev --region us-west-2
aws cloudformation wait stack-delete-complete \
  --stack-name PortfolioRebalancerStack --profile dev --region us-west-2
```

---

## What this guide demonstrates end-to-end

- **No mocks.** Real extractor (Bedrock Claude Haiku), real skeleton
  (aws-cdk-lib L2 constructs), real synthesis (`cdk synth`), real deploy
  (`cdk deploy`), real teardown (`cdk destroy`).
- **Real resource set.** `AWS::BedrockAgentCore::Runtime` + scoped Bedrock
  invoke IAM + sign-only KMS for ERC-8004 wallet keys + encrypted log group.
- **Reproducible.** The skeleton renderer is deterministic; same input →
  same bytes → same hash → bundle verifies. Edit the source, re-run the
  driver, re-verify.

# `bnbagent.deploy` — LLM-direct infrastructure generation

Generates the AWS infrastructure (CDK / CloudFormation) to deploy an agent,
**written directly by an LLM** and gated by a **deterministic policy-as-code
linter** with a bounded regenerate-on-failure loop. There is no hand-authored
skeleton library and no human security reviewer in the per-agent path — the
trust root is the signed linter rule pack, not a person.

## Why

Most agent developers are not AWS specialists. Hand-writing secure IaC is where
they reliably go wrong — `Action:"*"`, `Resource:"*"` on Bedrock, unencrypted
log groups, no log retention, wrong wallet-KMS settings. A capable LLM with a
pinned prompt makes none of these mistakes consistently, and a deterministic
linter catches the ones it does. The bar is not "is the LLM perfect" but "is the
LLM + gate consistently better than the median developer, and reproducibly so."

## Mechanism

```mermaid
flowchart TD
    subgraph BNB["BNB control plane"]
      A[Agent source] --> D1["AST: detect boto3 services<br/>+ build resource graph"]
      D1 --> D2["Inject per-service best-practices<br/>+ IAM scoping into prompt"]
      D2 --> B["LLM generate<br/>Haiku 4.5, temp=0, prompt v13<br/>structured output"]
      B --> C["requirements + cdk_files"]
      C --> S["cdk synth<br/>→ CloudFormation template"]
      S --> F["Policy gate<br/>cdk-nag + cfn-nag + checkov<br/>+ agent invariants (rule pack v6)"]
      F -->|pass| K["Sign + cache<br/>plan bundle"]
      F -->|fail, retries left| B
      F -->|exhausted| I["Return findings to dev"]
    end

    subgraph DEV["Dev machine"]
      L[Verify signature + hashes] --> N["cdk deploy<br/>(dev's profile)"]
      I --> G["Fix agent source"]
      G -->|re-submit| A
    end

    K --> L

    classDef llm fill:#ede7f6,stroke:#512da8,color:#000
    classDef gate fill:#ffebee,stroke:#d32f2f,color:#000
    classDef dev fill:#fff3e0,stroke:#ef6c00,color:#000
    class B llm
    class F,I,K gate
    class L,N,G dev
```

| Stage | Module | What it does |
|---|---|---|
| Generate | `generator.py` | One pinned LLM call (Claude Haiku 4.5, `temp=0`, prompt `v13`) emits `requirements` (closed schema) + `cdk_files` (free-form CDK Python). Deterministic AST passes inject **per-service best-practices** and a **resource graph** (named external resources + access direction) into the prompt so IAM is scoped to exact ARNs. |
| Synthesise | caller / `applier.py` | `cdk synth` turns the CDK into a CloudFormation template. |
| Gate | `linter.py` | The hard veto — see below. |
| Fix loop | `generator.generate_plan_with_fix_loop` | On a blocking finding, re-invoke the LLM with the findings appended and **regenerate** (not patch). ≤ 2 retries (3 attempts total). |
| Sign / verify | `bundle.py`, `verifier.py` | Package the passing plan into a `SignedPlanBundle`; the dev SDK verifies the signature + each file hash + rule-pack version before `cdk deploy`. |
| Apply | `applier.py`, `cli.py` | `cdk deploy` under the dev's AWS profile. |

### The gate (`linter.py`, rule pack `v6` / `168c747d8863`)

Four scanners compose; **HIGH** is an unconditional reject:

1. **cdk-nag** (synth-time CDK Aspect) — AWS Solutions rules.
2. **cfn-nag** (native CLI or pinned Docker image).
3. **checkov** (CloudFormation framework).
4. **Agent invariants** (this module) — the least-privilege rules the
   off-the-shelf scanners don't cover: wallet-KMS settings (ECC_SECG_P256K1,
   SIGN_VERIFY, Retain, rotation off), log-CMK symmetric + rotation on + grants
   the CloudWatch Logs service principal, Bedrock IAM scoped to a concrete
   `foundation-model/<id>` ARN, no wildcard trust principals, runtime present,
   and `cdk_files` rendering every declared service.

**Reconciliation, single source of truth.** Off-the-shelf scanners flag
wildcards the AgentCore L2 construct emits unavoidably (xray / logs / ecr /
`PutMetricData` / agentcore-token) and settings the SDK mandates (wallet-KMS
rotation off). These are reconciled in code against `_AWS_REQUIRED_WILDCARDS`
(cdk-nag IAM5, cfn-nag W12) and the wallet-KMS rule (cfn-nag F19), so the four
scanners never contradict each other. The whitelist is **code, not an operator
file** — covered by `rule_pack_hash()`, so relaxing it is a reviewable change.

The rule-pack hash is embedded in every signed bundle, so a verifier can prove
exactly which rules gated a generation.

## Guideline

### Generate a plan (library)

```python
from bnbagent.deploy import GeneratorConfig, generate_plan_with_fix_loop, lint, LinterConfig

sources = {"agent.py": b"...", "Dockerfile": b"...", "requirements.txt": b"..."}

def on_attempt(n, plan):
    # caller synthesises plan.cdk_files with `cdk synth`, then:
    result = lint(plan, cfn_template=cfn, config=LinterConfig(run_external=True))
    findings = [f.__dict__ for f in result.findings]
    return result.passed, findings

r = generate_plan_with_fix_loop(sources, config=GeneratorConfig(region="us-east-1"),
                                agent_name="my-agent", on_attempt=on_attempt, max_retries=2)
# r.final_status ∈ {passed_first_shot, passed_after_fix, saturated, errored}
```

### Dev-facing CLI

```bash
bnbagent deploy plan   --artefact image:repo:v1 --build-dir ./build --planner-endpoint <url> --manifest manifest.json
bnbagent deploy apply  --build-dir ./build      # cdk deploy under the dev's profile
bnbagent deploy destroy --build-dir ./build
```

### Prerequisites

- Python 3.12 + this SDK; Node.js + AWS CDK v2 on `PATH`.
- For `bedrock` mode: AWS creds with Bedrock access (pinned model lives in
  `us-east-1`). Agent `agent.py` must use an **ACTIVE inference profile**
  (`us.`/`global.` prefix), never a bare or EOL model id.
- The gate's external scanners need **checkov** on `PATH` and **cfn-nag** (the
  `cfn_nag_scan` gem or Docker running for the pinned image). If a scanner is
  unreachable the linter silently skips it — the eval driver pre-flights and
  warns, but check `scanners active:` before trusting any result.

## Evaluation

Reproducible eval lives in [`evals/iac_generation/`](../../evals/iac_generation/)
(`run_eval.py` for synth+lint, `run_phase_b_deploy.py` for real deploy). Corpus:
50 agents across six tiers by AWS service count (T0=3 … T5=14–18 services),
× 5 seeds = 250 generations.

### Results

- **Phase A (synth + lint, 4-scanner gate, rule pack v6):** ~**60%** overall.
  But the right way to read it is **against the real-world distribution of
  agents** — the last column maps a mainnet snapshot (2,799 real agents) onto
  the same service-count tiers, so each tier's pass rate is weighted by how many
  agents actually live there:

  | Tier | Services | 2-shot pass | Saturated | Real agents (mainnet) |
  |---|---|---:|---:|---:|
  | **T0** | 3 | **100%** | 0% | **87.8%** (955) |
  | **T1** | 4–5 | **~100%** | 0% | **10.8%** (117) |
  | T2 | 6 | ~50% | ~36% | 0.5% (5) |
  | T3 | 7–9 | ~47% | ~53% | 1.0% (11) |
  | T4 | 10–13 | ~38% | ~62% | **0%** (0) |
  | T5 | 14–18 | 0% | 100% | **0%** (0) |

  **98.6% of real agents are T0/T1 (≤5 services) — exactly the band where the
  generator is ~100% pass and 0% saturated.** No sampled mainnet agent reaches
  T4/T5. Weighting each tier's pass rate by its real share gives a
  **demand-weighted readiness ≈ 99%**: the system already covers the
  overwhelming majority of agents that actually exist. The raw 60% is low only
  because the corpus deliberately over-samples the high tiers (35 of 50
  fixtures) where bugs were hunted — those tiers represent ~1.5% of real demand.

- **Phase B (real `cdk deploy --all` + invoke, T0/T1 band):** **deploy 6/6,
  invoke 6/6.** Real deploy caught a class of bug synth cannot — a log-CMK whose
  key policy didn't grant the CloudWatch Logs service principal (CREATE_FAILED
  at deploy, invisible to synth+lint); now gated (`agent.log_cmk.logs_service_grant`).

### How to read these numbers

- **T5 (14–18 services) is the monolithic generator's ceiling** (0%), and it
  corresponds to **zero current mainnet agents**. Divide-and-conquer
  decomposition is the experimental path for it (`run_eval_divide.py`), not on
  the critical path.
- **synth+lint ≠ deployable.** The Phase B real-deploy number is the honest
  measure of the generator; synth+lint is only a paper check, which is why the
  real `cdk deploy` pass on the T0/T1 band matters most.
- **Mainnet caveat.** The tier distribution infers services from agent
  *descriptions*, not deployed infrastructure — it is a demand estimate. The
  load-bearing shape (heavy T0/T1, empty T4/T5) is robust; exact per-tier counts
  are approximate.

The eval driver, fixtures, and committed result snapshots live under
[`evals/iac_generation/`](../../evals/iac_generation/) — run it yourself with
the recipe in that directory's `README.md`.

## Module map

| File | Role |
|---|---|
| `generator.py` | LLM-direct CDK generation + fix loop + AST prompt injection |
| `linter.py` | Policy-as-code gate (4 scanners + reconciliation), rule pack |
| `schemas.py` | `AgentInfraRequirements` (closed `ServiceKind` union), `GeneratedPlan`, `LintResult` |
| `bundle.py` / `verifier.py` | Signed plan bundle + verification checklist |
| `planner_client.py` | Client for the BNB plan-as-a-service endpoint |
| `applier.py` / `cli.py` | `cdk synth`/`deploy`/`destroy` under the dev's profile |
| `artefact.py` / `module.py` | Source-artefact packaging + module wiring |

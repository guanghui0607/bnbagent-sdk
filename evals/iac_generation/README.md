# IaC-generation eval — how to run

This is the reproducible evaluation of `bnbagent.deploy`: the LLM **directly
generates** the CDK infrastructure for an agent, and a deterministic
policy-as-code linter (cdk-nag + cfn-nag + checkov + agent-specific
least-privilege invariants) is the hard gate. A bounded fix-loop regenerates on
a lint failure. There is no hand-authored skeleton and no human reviewer in the
loop — see [`docs/01-design/12-llm-generated-deployment.md`](../../../docs/01-design/12-llm-generated-deployment.md).

The eval has **two phases**, measuring two different things:

| Phase | Driver | What it measures | Cost |
|---|---|---|---|
| **A — synth + lint** | `run_eval.py` | Does the generated CDK **synth** and **pass the full gate**? (paper check, no AWS resources created) | Bedrock calls only |
| **B — deploy + invoke** | `run_phase_b_deploy.py` | Does a lint-passing plan actually `cdk deploy` to AWS and answer an `invoke`? (synth ≠ deployable) | Real AWS resources (created + destroyed) |

`run_eval_divide.py` is a third, experimental driver (divide-and-conquer
decomposition for high-tier agents); it is **not** part of the headline result.

---

## 1. Prerequisites

- **Python 3.12** + the SDK installed: `uv sync --project bnbagent-sdk` (or
  `pip install -e bnbagent-sdk/`).
- **Node.js + AWS CDK v2** on `PATH` (`cdk --version` works).
- **checkov**: `pipx install checkov` (or `pip install checkov`).
- **cfn-nag**: either the `cfn_nag_scan` gem on `PATH`, or **Docker** running
  (the linter falls back to the pinned `stelligent/cfn_nag` image). cdk-nag runs
  in-process via the generated app's CDK Aspect — no separate install.
- **AWS credentials** with **Bedrock access** for Phase A, and additionally
  **CloudFormation / IAM / KMS / CloudWatch / AgentCore** permissions for Phase
  B (it really deploys). The pinned generator model is **Claude Haiku 4.5**
  via an inference profile, available in `us-east-1`.

### Configure the environment

Account and region are **never hard-coded** — they come from the environment
(or a `.env` file, which is gitignored). Copy the template and fill in your
values:

```bash
cd bnbagent-sdk
cp .env.example .env
# edit .env:
#   AWS_REGION=us-east-1
#   AWS_ACCOUNT_ID=<your-account-id>
```

`.env` is gitignored; `.env.example` (placeholder `123456789012`) is the
committed template. With the placeholder, fixtures still parse and Phase A runs;
a real Phase B `cdk deploy` needs your actual account id. Export the values
(`set -a; source .env; set +a`) or pass them inline as shown below.

---

## 2. Corpus distribution

`corpus/` holds **50 agents across six tiers**, named by **AWS service count**
(the eval's complexity axis). Each is real, parseable Python — `agent.py`
(entrypoint `process_task(job) -> (body, meta)`), `Dockerfile`,
`requirements.txt`. These are **eval corpus, not pytest fixtures** — there are
no tests in this directory; `run_eval.py` consumes them as generation inputs.

| Tier | Services | Corpus count | Shape |
|---|---|---:|---|
| T0 | 3      | 6  | bedrock + runtime + logs |
| T1 | 4–5    | 9  | + wallet KMS / one tool |
| T2 | 6      | 10 | + one Tier-2 service (one per service kind) |
| T3 | 7–9    | 12 | multi-service |
| T4 | 10–13  | 8  | poly-tooled / pipelines |
| T5 | 14–18  | 5  | kitchen-sink |
| **Total** | | **50** | |

`generations = fixtures × seeds`. The headline run is 50 × 5 = **250
generations**.

### Corpus vs. real mainnet distribution

The corpus **deliberately over-samples high tiers** — that is where the gate
bugs lived, so that is where coverage was needed. It is **not** drawn to match
real demand. Mapping the mainnet agent snapshot to the same service-count tiers
(doc 15a §9; classifier infers services from agent descriptions, so it is a
demand estimate, not a deployed-infra census):

| Tier | Services | Corpus | % of corpus | Real mainnet | % of real agents |
|---|---|---:|---:|---:|---:|
| T0 | ≤3     | 6  | 12% | 955 | **87.8%** |
| T1 | 4–5    | 9  | 18% | 117 | **10.8%** |
| T2 | 6      | 10 | 20% | 5   | 0.5% |
| T3 | 7–9    | 12 | 24% | 11  | 1.0% |
| T4 | 10–13  | 8  | 16% | 0   | **0%** |
| T5 | 14–18  | 5  | 10% | 0   | **0%** |

**98.6% of real agents are T0+T1 (≤5 services)** — the single most common real
shape is the 3-service generic cloud agent (Bedrock + AgentCore Runtime +
Memory, 87.7%). The most complex real agent observed is 8 services (T3); **no
sampled agent reaches T4 or T5.** Implication: the raw 50-fixture pass rate
**understates** real-world readiness, because 35 of 50 fixtures (T2–T5) cover
~1.5% of real agents. Weighting per-tier pass by the real distribution gives a
**demand-weighted ≈ 99%** (see §5).

---

## 3. Phase A — synth + lint (the 250-generation eval)

From the repo root:

```bash
# Headline run: all 50 fixtures × 5 seeds, real Bedrock, full gate.
set -a; source bnbagent-sdk/.env; set +a
uv run --project bnbagent-sdk python bnbagent-sdk/evals/iac_generation/run_eval.py \
    --mode bedrock --seeds 5 --workers 10 --max-retries 2 \
    --region "$AWS_REGION" \
    --out-dir docs/evidence/best-practice-<UTC-date>/
```

Useful flags (`--help` for the full list):

| Flag | Default | Purpose |
|---|---|---|
| `--mode` | `bedrock` | `bedrock` (real LLM) or `offline` (AST fallback, no AWS) |
| `--seeds` | `5` | independent generations per fixture |
| `--workers` | `10` | thread pool size |
| `--max-retries` | `2` | fix-loop retries (total attempts = retries + 1) |
| `--region` | `us-east-1` | Bedrock region |
| `--model-id` | pinned Haiku 4.5 | override for the hybrid-model ablation (e.g. `us.anthropic.claude-sonnet-4-6`) |
| `--only-tier` | all | comma list, e.g. `t0,t1` |
| `--out-dir` | tmp | set to `docs/evidence/best-practice-<date>/` to regenerate evidence |
| `--keep-workdir` | off | keep per-attempt build dirs for debugging |

Quick smoke test (no AWS): `--mode offline --only-tier t0`.

**Output** under `--out-dir`:

```
per_attempt.jsonl   one record per (fixture, seed, attempt)
per_seed.json       per-seed final_status
per_fixture.json    per-fixture rollup (pass rates, top findings)
per_tier.json       per-tier rollup
scorecard.md / .csv human + plot-ready
```

"Pass" = the synthesised CloudFormation clears the full gate. A seed's
`final_status` is one of `passed_first_shot` / `passed_after_fix` / `saturated`
(loop exhausted) / `errored` (network/infra, not a generation verdict).

---

## 4. Phase B — real deploy + invoke

Phase A is synth + lint only; it cannot see deploy-time failures (e.g. a KMS
key policy that synth accepts but CloudFormation rejects at create time). Phase
B runs the layer synth can't: a real `cdk deploy --all`, an
`invoke_agent_runtime`, then `cdk destroy`. It samples the T0/T1 band.

```bash
set -a; source bnbagent-sdk/.env; set +a
PATH="$(ruby -e 'print Gem.bindir' 2>/dev/null):$PATH" \
uv run --project bnbagent-sdk python \
    bnbagent-sdk/evals/iac_generation/run_phase_b_deploy.py
```

It prints, per fixture, `lint` / `deploy` / `invoke` and a final tally. A
fixture is **deploy-pass** iff `cdk deploy` succeeds; **invoke-pass** iff the
runtime returns 2xx.

> ⚠️ Phase B creates real AWS resources in `$AWS_ACCOUNT_ID`. It destroys them
> at the end of each fixture, **except the wallet KMS key**, which is
> `DeletionPolicy=Retain` by design. A failed run can leave a stack in
> `DELETE_FAILED` (the retained key blocks deletion); re-running `cdk destroy`
> or deleting the stack manually clears it before the next run.

**Attribution rule — read this before trusting the invoke number.** The
**deploy** rate measures the generator. The **invoke** rate additionally
exercises the hand-authored fixture `agent.py` and the probe harness, so an
invoke failure is usually fixture-side, not a generation defect. Always read the
runtime log (`/aws/bedrock-agentcore/runtimes/<name>-DEFAULT`, the
`POST /invocations` stream) before blaming the generator. Known fixture-side
causes already handled: a bare/EOL Bedrock model id (needs an ACTIVE inference
profile), and a probe payload that doesn't match a handler's expected JSON
(per-fixture probes live in `_PROBE_PAYLOADS`).

---

## 5. Results (2026-06-01 final)

Generator prompt v13, rule-pack v4 (`d797fbd6804d`), Claude Haiku 4.5, fix-loop
≤ 2 retries, full gate.

### Phase A — synth + lint: 190/250 (76%)

142 first-shot + 48 after-fix; 60 saturated; 0 errored. Per tier (columns are
cumulative — *k*-shot = passed within *k* attempts):

| Tier | Services | 1-shot | 2-shot | 3-shot | Saturated |
|---|---|---:|---:|---:|---:|
| T0 | 3      | 77% | 100% | 100% | **0%** |
| T1 | 4–5    | 89% | 100% | 100% | **0%** |
| T2 | 6      | 44% | 70%  | 72%  | 28% |
| T3 | 7–9    | 47% | 67%  | 75%  | 25% |
| T4 | 10–13  | 72% | 78%  | 85%  | 15% |
| T5 | 14–18  | 0%  | 0%   | 0%   | **100%** |

- **T0/T1 (98.6% of real agents): 0% saturated**, ~100% pass within 2 shots.
- **T5: 100% saturated** — the monolithic generator's ceiling (one service's
  synth error fails the whole template). Corresponds to **zero current mainnet
  agents**; divide-and-conquer (experimental, see `run_eval_divide.py`) is the
  capability for future T4/T5, not a blocker today.
- The fix-loop matters: T2–T4 gain 20–30 points from 1-shot to 3-shot.

**Demand-weighted ≈ 99%.** Weighting per-tier pass by the real mainnet
distribution (§2): `0.878·~1.0 + 0.108·1.0 + 0.005·0.72 + 0.010·0.75 ≈ 0.99`.
The raw 76% reflects the deliberate high-tier over-sampling; weighted by what
agents actually exist, readiness is ~99%.

### Phase B — real deploy + invoke: 6/6 (T0/T1)

`deploy 6/6 · invoke 6/6`. Synth ≠ deployable: the first Phase B pass deployed
**0/6** (every plan synth-passed but `cdk deploy` failed at `AWS::Logs::LogGroup
CREATE_FAILED — KMS key not allowed`); fixed by gating the log-CMK→Logs-service
grant (rule-pack v4) + prompt v13 → **0/6 → 6/6**. The invoke failures seen
along the way were all fixture-side (bare/EOL model id, probe-payload mismatch),
not generator defects (see §4 attribution rule).

Committed snapshot: [`docs/evidence/best-practice-2026-06-01-final/`](../../../docs/evidence/best-practice-2026-06-01-final/)
(`README.md` + `phase_b_deploy_results.json` + `scorecard.md`/`.csv` +
`per_*.json`). Full investigation log:
[`docs/01-design/15a-deploy-eval-findings.md`](../../../docs/01-design/15a-deploy-eval-findings.md).

---

## 6. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `errored` seeds in Phase A | Bedrock throttling / network — transient, re-run; not a generation verdict |
| `saturated` on a fixture | Gate kept finding a HIGH after 3 attempts; the finding is in `per_attempt.jsonl` |
| cfn-nag findings missing | Neither `cfn_nag_scan` nor Docker available — install one |
| Phase B deploy `DELETE_FAILED` | Prior run's retained wallet KMS blocks stack delete — clear the stack, re-run |
| Phase B invoke 500 | Fixture-side (see §4) — check CloudWatch before blaming the generator |
| `ValidationException ... on-demand throughput` | Fixture uses a bare model id; needs `us.`/`global.` inference profile |

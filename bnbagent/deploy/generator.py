"""LLM-direct CDK generator (BNB control-plane stage 1).

Implements docs/01-design/12-llm-generated-deployment.md §3.1: a single
structured-output call to Claude (via AWS Bedrock) that emits both:

  * ``requirements: AgentInfraRequirements`` — closed-schema service set used
    by moderation and dispute evidence.
  * ``cdk_files: list[CdkFileSource]`` — the CDK Python source the dev will
    eventually ``cdk deploy``.

Determinism: ``temperature=0.0`` + a pinned prompt + a pinned model id.
The prompt is the security review surface (doc 12 §4) and is bumped via
``DEFAULT_PROMPT_VERSION`` whenever its content changes.

Failure: ``GeneratorError`` if Bedrock is unreachable, the model returns
malformed JSON, or the JSON fails schema validation. The fix loop is the
caller's concern — ``generate_plan`` is a single LLM call.

Offline fallback: ``BNBAGENT_OFFLINE_GENERATOR=1`` (or the legacy
``BNBAGENT_OFFLINE_EXTRACTOR=1``) takes a deterministic AST-and-template
shortcut that produces a minimum-viable plan. **Not for production.**
"""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from pydantic import ValidationError

from .schemas import (
    AgentCoreRuntimeSpec,
    AgentInfraRequirements,
    BedrockSpec,
    CdkFileSource,
    CloudWatchLogsSpec,
    GatewayInboundRoleSpec,
    GeneratedPlan,
    WalletKmsSpec,
)

logger = logging.getLogger(__name__)


DEFAULT_MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
DEFAULT_PROMPT_VERSION = "v13"


class GeneratorError(Exception):
    """Bedrock unreachable, model output malformed, or schema validation failed."""


# Backwards-compatible alias retained so callers that imported the old name
# don't break before tooling around them is updated.
ExtractorError = GeneratorError


@dataclass(frozen=True)
class GeneratorConfig:
    """Where Bedrock lives and how aggressively to retry it."""

    model_id: str = DEFAULT_MODEL_ID
    region: str = "us-east-1"
    prompt_version: str = DEFAULT_PROMPT_VERSION
    max_tokens: int = 12000
    temperature: float = 0.0
    # Bedrock invoke read timeout. Default 300s leaves headroom for large
    # models (Opus) emitting long CDK from a big prompt; the boto3 default of
    # 60s prematurely fails those as if generation had errored.
    read_timeout_seconds: int = 300


# Backwards-compatible alias.
ExtractorConfig = GeneratorConfig


# --------------------------------------------------------------------------- #
# Public API                                                                   #
# --------------------------------------------------------------------------- #


def generate_plan(
    sources: dict[str, bytes],
    *,
    config: GeneratorConfig | None = None,
    agent_name: str = "agent",
) -> GeneratedPlan:
    """Run the LLM generator on a packed source directory.

    ``sources`` keys are POSIX-style relative paths. The model derives the
    full plan (``AgentInfraRequirements`` + ``cdk_files``) from the source
    code alone (``agent.py``, ``Dockerfile``, ``requirements.txt``). If a
    top-level ``agent.json`` happens to be present it is treated as an
    optional override; not required, not recommended.
    """
    cfg = config or GeneratorConfig()
    if _offline_mode():
        logger.warning(
            "Offline generator path active — using deterministic AST + "
            "template fallback. Not for production."
        )
        return _offline_plan(sources, agent_name=agent_name)
    return _bedrock_plan(sources, cfg, agent_name=agent_name)


def extract_requirements(
    sources: dict[str, bytes],
    *,
    config: GeneratorConfig | None = None,
) -> AgentInfraRequirements:
    """Compatibility shim: returns just the requirements half of the plan.

    Existing callers that only consume the structured side keep working;
    new callers should use :func:`generate_plan` and read both halves.
    """
    return generate_plan(sources, config=config).requirements


# --------------------------------------------------------------------------- #
# Fix loop (docs §3.3)                                                         #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FixLoopAttempt:
    """One LLM call inside :func:`generate_plan_with_fix_loop`.

    ``plan`` is ``None`` when the Bedrock invocation itself failed (boto3 error,
    malformed JSON, schema validation). ``lint_passed`` is ``None`` in the same
    case — there is nothing to lint. ``lint_findings`` is always a list of
    serialised LintFinding-equivalent dicts so this record is JSON-friendly.
    """

    attempt: int  # 1-indexed
    plan: GeneratedPlan | None
    duration_ms: int
    tokens_input: int | None
    tokens_output: int | None
    lint_passed: bool | None
    lint_findings: list[dict] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class FixLoopResult:
    """Outcome of :func:`generate_plan_with_fix_loop`.

    ``final_status`` is one of:
      * ``"passed_first_shot"`` — attempt 1 lint clean.
      * ``"passed_after_fix"``  — a later attempt lint clean.
      * ``"saturated"``         — every allowed attempt linted dirty.
      * ``"errored"``           — Bedrock call failed before any attempt could
        be evaluated, or all attempts errored at the LLM call layer.
    """

    final_status: str
    passed_attempt: int | None
    attempts: list[FixLoopAttempt]
    rule_pack_hash: str


def generate_plan_with_fix_loop(
    sources: dict[str, bytes],
    *,
    config: GeneratorConfig | None = None,
    agent_name: str = "agent",
    on_attempt: Callable[[int, GeneratedPlan], tuple[bool, list[dict]]],
    max_retries: int = 2,
) -> FixLoopResult:
    """Run the generator with a bounded regenerate-on-fail fix loop.

    The contract follows docs/01-design/12-llm-generated-deployment.md §3.3:

    * Attempt 1 is a vanilla ``generate_plan`` call.
    * If ``on_attempt(attempt_number, plan)`` returns ``(True, _)`` the loop
      exits; the caller has decided the plan is clean enough to ship.
    * If it returns ``(False, findings)`` and we have retries left, the next
      attempt regenerates from scratch with a findings appendix appended to
      the same prompt template — same model id, same temperature, no patching.
    * After ``max_retries`` failed attempts the loop returns
      ``final_status="saturated"``.
    * If Bedrock errors at any attempt the loop records an attempt with
      ``plan=None`` and ``error=<label>`` and continues into the next retry.
      If every attempt errored the loop returns ``final_status="errored"``.

    ``on_attempt`` is the caller's hook. The driver typically does
    ``cdk synth`` + ``linter.lint`` inside it and returns
    ``(result.passed, [finding.dict() for finding in result.findings])``.
    The fix-loop is deliberately agnostic to *how* the lint happens.
    """
    cfg = config or GeneratorConfig()
    rph = _rule_pack_hash_safe()

    attempts: list[FixLoopAttempt] = []
    passed_attempt: int | None = None
    prior_findings: list[dict] | None = None

    total_attempts = max_retries + 1
    for attempt_idx in range(1, total_attempts + 1):
        t0 = time.monotonic()
        plan: GeneratedPlan | None = None
        meta: dict = {}
        err_label: str | None = None
        try:
            if _offline_mode():
                plan = _offline_plan(sources, agent_name=agent_name)
            else:
                plan, meta = _bedrock_plan_with_meta(
                    sources,
                    cfg,
                    agent_name=agent_name,
                    prior_findings=prior_findings,
                )
        except GeneratorError as e:
            err_label = _short_error_label(e)
        except Exception as e:  # noqa: BLE001 — last-resort safety net
            err_label = _short_error_label(e)

        duration_ms = int((time.monotonic() - t0) * 1000)

        if plan is None:
            attempts.append(
                FixLoopAttempt(
                    attempt=attempt_idx,
                    plan=None,
                    duration_ms=duration_ms,
                    tokens_input=meta.get("tokens_input"),
                    tokens_output=meta.get("tokens_output"),
                    lint_passed=None,
                    lint_findings=[],
                    error=err_label,
                )
            )
            # Bedrock errors don't carry findings to feed back; we just retry.
            prior_findings = None
            continue

        try:
            lint_passed, lint_findings = on_attempt(attempt_idx, plan)
        except Exception as e:  # noqa: BLE001 — caller bug shouldn't crash loop
            attempts.append(
                FixLoopAttempt(
                    attempt=attempt_idx,
                    plan=plan,
                    duration_ms=duration_ms,
                    tokens_input=meta.get("tokens_input"),
                    tokens_output=meta.get("tokens_output"),
                    lint_passed=None,
                    lint_findings=[],
                    error=f"on_attempt:{_short_error_label(e)}",
                )
            )
            prior_findings = None
            continue

        attempts.append(
            FixLoopAttempt(
                attempt=attempt_idx,
                plan=plan,
                duration_ms=duration_ms,
                tokens_input=meta.get("tokens_input"),
                tokens_output=meta.get("tokens_output"),
                lint_passed=bool(lint_passed),
                lint_findings=list(lint_findings or []),
                error=None,
            )
        )

        if lint_passed:
            passed_attempt = attempt_idx
            break

        # Lint failed; feed findings into the next regeneration.
        prior_findings = list(lint_findings or [])

    final_status = _classify_final_status(attempts, passed_attempt)
    return FixLoopResult(
        final_status=final_status,
        passed_attempt=passed_attempt,
        attempts=attempts,
        rule_pack_hash=rph,
    )


def _classify_final_status(
    attempts: list[FixLoopAttempt], passed_attempt: int | None
) -> str:
    if passed_attempt == 1:
        return "passed_first_shot"
    if passed_attempt is not None:
        return "passed_after_fix"
    # Nothing passed. If any attempt actually got to lint (plan is not None),
    # the loop saturated; otherwise every attempt errored at the LLM layer.
    if any(a.plan is not None for a in attempts):
        return "saturated"
    return "errored"


def _short_error_label(exc: Exception) -> str:
    """Compact, log-safe error label (max ~200 chars, single line)."""
    msg = f"{type(exc).__name__}: {exc}"
    msg = msg.replace("\n", " ").replace("\r", " ")
    return msg[:200]


def _rule_pack_hash_safe() -> str:
    """Return the linter rule-pack hash, or an empty string if unavailable.

    The fix loop sits in the generator module, but the linter module owns the
    canonical hash. We import lazily so an import-time loop in the linter
    module (e.g. during refactors) doesn't break generation.
    """
    try:
        from .linter import rule_pack_hash  # local import avoids cycle

        return rule_pack_hash()
    except Exception:  # noqa: BLE001 — best effort
        return ""


def _model_accepts_temperature(model_id: str) -> bool:
    """Whether a Bedrock model id accepts the `temperature` sampling param.

    Opus 4.8 (and later models that follow it) deprecate `temperature` and
    raise ValidationException if it is set. Everything we currently target
    (Haiku 4.5, Sonnet 4.6, earlier Opus) still accepts it. Match on the model
    family substring so inference-profile / global / regional prefixes all work.
    """
    mid = model_id.lower()
    _NO_TEMPERATURE = ("claude-opus-4-8",)
    return not any(tok in mid for tok in _NO_TEMPERATURE)


def _offline_mode() -> bool:
    return (
        os.getenv("BNBAGENT_OFFLINE_GENERATOR") == "1"
        or os.getenv("BNBAGENT_OFFLINE_EXTRACTOR") == "1"
    )


# --------------------------------------------------------------------------- #
# Bedrock path                                                                 #
# --------------------------------------------------------------------------- #

_PROMPT_TEMPLATE = """\
You are the BNBAgent deploy generator. You read the source files of a Python
agent project and produce a JSON object that conforms exactly to the
GeneratedPlan schema below.

The JSON object MUST contain:
  - "requirements" — an AgentInfraRequirements value declaring which AWS
    services the agent needs (closed schema, see below).
  - "cdk_files" — a list of {{path, content}} CDK Python source files. The
    rendered app, when synthesised with `cdk synth`, must provision exactly
    the services declared in "requirements".
  - "notes" — a short list of strings describing notable choices you made.

CDK VERSION — THIS IS THE #1 CAUSE OF FAILURE, READ CAREFULLY:
You MUST emit AWS CDK **v2** (aws-cdk-lib 2.x). CDK v1 is end-of-life and
WILL NOT import. The single most common mistake is writing v1-style imports.

- NEVER write `from aws_cdk import core`. The `core` module DOES NOT EXIST in
  CDK v2. There is no `aws_cdk.core`, no `core.Stack`, no `core.Construct`,
  no `core.Duration`, no `core.RemovalPolicy`, no `core.CfnOutput`.
- In CDK v2 everything that used to live in `aws_cdk.core` is now at the TOP
  LEVEL of `aws_cdk`: `Stack`, `App`, `Duration`, `RemovalPolicy`, `CfnOutput`,
  `Tags`, `Aws`, `Fn`, `Arn` all come from `aws_cdk` directly.
- `Construct` comes from the separate `constructs` package, NOT from aws_cdk.
- Service modules are `aws_cdk.aws_<service>` (e.g. `aws_cdk.aws_iam`,
  `aws_cdk.aws_kms`, `aws_cdk.aws_logs`). The AgentCore module is
  `aws_cdk.aws_bedrockagentcore`.

Your app.py imports MUST follow exactly this shape (add/remove service modules
as the agent needs, but keep the top-level + constructs imports verbatim):

    import aws_cdk as cdk
    from aws_cdk import (
        App,
        CfnOutput,
        Duration,
        RemovalPolicy,
        Stack,
        aws_bedrockagentcore as agentcore,
        aws_iam as iam,
        aws_kms as kms,
        aws_logs as logs,
        # ...only the service modules this agent actually provisions...
    )
    from constructs import Construct

The Stack subclass MUST inherit from `Stack` (the top-level one), and its
__init__ signature is `def __init__(self, scope: Construct, construct_id: str,
**kwargs) -> None: super().__init__(scope, construct_id, **kwargs)`.

Use the L2 `agentcore.Runtime` construct for the AgentCore runtime; do NOT
hand-roll an `AWS::BedrockAgentCore::Runtime` CfnResource. The construct's
API is NEWER than your training data — use EXACTLY these argument names, do
not guess or abbreviate them:

    runtime = agentcore.Runtime(
        self,
        "AgentRuntime",
        runtime_name="{runtime_slug}",
        agent_runtime_artifact=agentcore.AgentRuntimeArtifact.from_asset("."),
        execution_role=execution_role,
        environment_variables={{"BEDROCK_MODEL_ID": "<primary-model-id>"}},
    )

Key facts you will otherwise get wrong:
- The artifact kwarg is `agent_runtime_artifact` (NOT `artifact`, NOT `code`,
  NOT `runtime_artifact`).
- `AgentRuntimeArtifact.from_asset(directory)` takes the build directory as a
  positional string; pass `"."` (the agent sources sit beside app.py).
- The execution role kwarg is `execution_role`; pass an `iam.Role` whose
  `assumed_by` is `iam.ServicePrincipal("bedrock-agentcore.amazonaws.com")`.
- Read runtime outputs via `runtime.agent_runtime_arn`,
  `runtime.agent_runtime_id`, `runtime.agent_runtime_name`.

Hard rules:
- Output ONLY a single JSON object. No prose, no code fences, no markdown.
- Every field name must match the schema exactly. Closed schema: extra fields
  cause rejection.
- The CDK app you emit MUST satisfy these least-privilege invariants:
  1. Wallet KMS key uses ECC_SECG_P256K1, KeyUsage=SIGN_VERIFY,
     DeletionPolicy=Retain, EnableKeyRotation=False.
  2. A symmetric KMS CMK with rotation on encrypts the CloudWatch log group;
     the LogGroup carries KmsKeyId pointing at that key. The CMK's key policy
     MUST grant the CloudWatch Logs service principal use of the key — call
     `log_key.grant_encrypt_decrypt(iam.ServicePrincipal(f"logs.{{Aws.REGION}}.amazonaws.com"))`
     (NOT just the execution role — the log group is encrypted by the Logs
     service, so granting only the role fails at deploy with AccessDenied).
  3. Every IAM policy that includes bedrock:InvokeModel /
     bedrock:InvokeModelWithResponseStream is scoped to a specific
     foundation-model ARN, never "*" or a wildcard.
     IMPORTANT — cross-region inference profiles: when the source code calls a
     model id that begins with a region prefix (`us.`, `eu.`, `apac.` — e.g.
     `us.anthropic.claude-haiku-4-5-20251001-v1:0`), that id is an *inference
     profile*, not a bare foundation model. Invoking it requires
     bedrock:InvokeModel on BOTH:
       (a) the inference-profile ARN
           `arn:aws:bedrock:<region>:<account>:inference-profile/<id>`, and
       (b) the underlying foundation-model ARN in EACH region the profile
           routes to: `arn:aws:bedrock:<region>::foundation-model/<base-id>`
           where <base-id> is the id with the region prefix stripped (e.g.
           `anthropic.claude-haiku-4-5-20251001-v1:0`).
     Emit a single PolicyStatement whose `resources` list contains every one of
     those ARNs. The statement MUST include at least one foundation-model ARN
     (the linter requires it). Do NOT use a wildcard to cover the regions —
     list them explicitly (a us.* profile fans out to us-east-1, us-east-2,
     us-west-2; use those three unless the source pins a region).
  4. IAM trust policies use ServicePrincipal — never Principal:"*".
  5. AWS::BedrockAgentCore::Runtime is present and uses the agent's
     execution role.
  6. Resource:"*" is allowed ONLY for the four AWS-documented exceptions:
     * xray telemetry (4 actions, no Condition required)
     * cloudwatch:PutMetricData (must carry a Condition)
     * ecr:GetAuthorizationToken (no Condition required)
     * sts:TagSession (must carry a Condition)
  7. Every CloudWatch log group has a finite retention setting.
- Default Bedrock model invocation to the model IDs the source code calls.
- For wallet_kms.contract_purposes, choose from {{erc8004, erc8183, tool}}
  based on which contract the agent talks to. Default to ["erc8004"].
- For gateway_inbound_role.moderation_record_id, emit a placeholder of the
  form "mr-pending-{agent_name}" — moderation will assign the real ID later.
- For agentcore_runtime.memory_mb, pick the smallest valid value (256, 512,
  1024, 2048, 4096) that fits the workload you see in the source.
- For agentcore_runtime.timeout_seconds, infer from the slowest external
  call you can identify; default to 60.
- For cloudwatch_logs.retention_days, pick from {{7, 14, 30, 60, 90, 180,
  365, 730}}; default to 30.
- estimated_concurrency: pick a small integer (1..10) appropriate for the
  agent's described workload.
- If you find evidence of an AWS service that is NOT in the ServiceKind
  enum, add it to unsupported_service_signals — do NOT invent a kind value.
- access_mode (on lambda/dynamodb/eventbridge/step_functions/s3/secrets_manager/
  bedrock_kb): decide whether the agent CREATES the resource or REFERENCES an
  external one, and emit BOTH the matching requirements entry AND the matching
  CDK:
    * "create" (default): the agent owns this resource. Declare it in
      requirements AND provision the construct in app.py (e.g. the agent's own
      cache table, its own bucket). IAM scopes to that construct's ARN.
    * "reference": the agent only reads/writes a PRE-EXISTING resource it did
      not create — the tell is a hard-coded external name with no creation call
      (`get_secret_value(SecretId="api-key")`, `put_item(TableName="trades")`
      where nothing in the source creates "api-key"/"trades"). Then:
        - set access_mode="reference" on that service spec,
        - do NOT emit a CDK construct for it (no AWS::SecretsManager::Secret,
          no AWS::DynamoDB::Table),
        - DO emit the IAM grant, scoped to the resource-name ARN of the
          external resource (e.g. `secret:api-key-*`, `table/trades`).
  Getting this wrong is a hard failure: declaring "create" without rendering
  the construct trips agent.requirements.cdk_mismatch; rendering a construct
  for an external resource provisions the wrong infrastructure.

CDK packaging rules:
- The CDK app entrypoint MUST be at path "app.py".
- Include "cdk.json" pointing at "python3 app.py".
- Include "requirements.txt" pinning aws-cdk-lib>=2.257.0, constructs>=10, and
  cdk-nag>=2.38.
- The Stack class name is "{stack_pascal}Stack".
- The AgentCore Runtime resource uses runtime_name="{runtime_slug}" and
  AgentRuntimeArtifact.from_asset({source_dir!r}).

cdk-nag (MANDATORY — the BNB control plane will reject any app.py that omits
it):
- app.py MUST attach the AwsSolutions rule pack to the app so cdk-nag runs at
  synth time. Add these two lines exactly:

      from cdk_nag import AwsSolutionsChecks
      cdk.Aspects.of(app).add(AwsSolutionsChecks(verbose=True))

  (import at the top with the other imports; the Aspects line goes right after
  you construct `app = App()` and before `app.synth()`.)
- You MUST NOT add ANY cdk-nag suppressions. Do not call
  `NagSuppressions.add_*`, do not add `cdk-nag` Metadata blocks, do not pass
  `suppressions=`. The gate must see every finding. Suppressing a finding is
  treated as a hard failure, worse than the finding itself.
- Instead of suppressing, write the infrastructure so cdk-nag has nothing to
  flag: least-privilege IAM (no Aws managed policies, no `*` actions/resources
  beyond the four documented exceptions), KMS-encrypted resources, no public
  access, retention set, TLS enforced where applicable.
{service_best_practices}{resource_graph}
Schema (JSON Schema for GeneratedPlan):
```json
{schema}
```

Source files (path → contents):
{files}

agent.json declaration (if present):
{declaration}
{findings_appendix}"""


_FINDINGS_APPENDIX_TEMPLATE = """
Your previous output failed the linter with these findings:
{findings}
Re-emit the GeneratedPlan from scratch, fixing these issues. Do not patch the
prior output; produce a fresh JSON object that conforms to the schema and
satisfies every invariant above.
"""


def _bedrock_plan(
    sources: dict[str, bytes],
    cfg: GeneratorConfig,
    *,
    agent_name: str,
    prior_findings: list[dict] | None = None,
) -> GeneratedPlan:
    plan, _meta = _bedrock_plan_with_meta(
        sources, cfg, agent_name=agent_name, prior_findings=prior_findings
    )
    return plan


def _bedrock_plan_with_meta(
    sources: dict[str, bytes],
    cfg: GeneratorConfig,
    *,
    agent_name: str,
    prior_findings: list[dict] | None = None,
) -> tuple[GeneratedPlan, dict]:
    """Like ``_bedrock_plan`` but also returns ``{tokens_input, tokens_output}``.

    Used by the fix-loop driver to record per-attempt token counts. The
    primary entrypoint stays :func:`generate_plan` for backwards compatibility.
    """
    try:
        import boto3  # type: ignore[import-not-found]
        from botocore.config import Config  # type: ignore[import-not-found]
    except ImportError as e:
        raise GeneratorError(
            "boto3 is required for the Bedrock generator. "
            "Install it (`uv pip install boto3`) or set "
            "BNBAGENT_OFFLINE_GENERATOR=1 to use the offline fallback."
        ) from e

    prompt = _build_prompt(
        sources, agent_name=agent_name, prior_findings=prior_findings
    )

    # Larger models (Opus) generating long CDK from a big prompt can take well
    # over the boto3 default 60s read timeout; a premature client-side timeout
    # looks like a generation failure when the model was simply still working.
    # Give it room and let botocore retry transient errors.
    client = boto3.client(
        "bedrock-runtime",
        region_name=cfg.region,
        config=Config(
            read_timeout=cfg.read_timeout_seconds,
            connect_timeout=10,
            retries={"max_attempts": 3, "mode": "adaptive"},
        ),
    )
    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": cfg.max_tokens,
        "messages": [{"role": "user", "content": prompt}],
    }
    # Newer models (Opus 4.8+) deprecate the `temperature` sampling parameter
    # and reject any request that sets it. Only send it to models that accept
    # it; determinism on those newer models comes from the pinned prompt alone.
    if _model_accepts_temperature(cfg.model_id):
        body["temperature"] = cfg.temperature
    try:
        resp = client.invoke_model(
            modelId=cfg.model_id,
            contentType="application/json",
            accept="application/json",
            body=json.dumps(body),
        )
    except Exception as e:
        raise GeneratorError(
            f"Bedrock invoke_model failed for {cfg.model_id} in {cfg.region}: {e}"
        ) from e

    try:
        payload = json.loads(resp["body"].read())
        text = payload["content"][0]["text"]
    except (KeyError, IndexError, json.JSONDecodeError) as e:
        raise GeneratorError(
            f"Bedrock response did not contain a text completion: {e}"
        ) from e

    usage = payload.get("usage") or {}
    meta = {
        "tokens_input": usage.get("input_tokens"),
        "tokens_output": usage.get("output_tokens"),
    }

    raw_json = _strip_to_json(text)
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as e:
        raise GeneratorError(
            f"generator returned non-JSON content (model={cfg.model_id}): {e}\n"
            f"--- raw ---\n{text[:1500]}"
        ) from e

    try:
        return GeneratedPlan.model_validate(parsed), meta
    except ValidationError as e:
        raise GeneratorError(
            f"generator JSON failed schema validation:\n{e}\n"
            f"--- raw ---\n{json.dumps(parsed, indent=2)[:3000]}"
        ) from e


def _build_prompt(
    sources: dict[str, bytes],
    *,
    agent_name: str,
    prior_findings: list[dict] | None = None,
) -> str:
    schema_json = json.dumps(GeneratedPlan.model_json_schema(), indent=2)
    declaration = _extract_declaration_text(sources)
    files_text = _format_sources_for_prompt(sources)
    runtime_slug = _runtime_slug(agent_name)
    stack_pascal = _pascal(agent_name)
    appendix = _format_findings_appendix(prior_findings)
    best_practices = _service_best_practices_block(sources)
    resource_graph = _resource_graph_block(sources)
    return _PROMPT_TEMPLATE.format(
        schema=schema_json,
        files=files_text,
        declaration=declaration or "(no agent.json provided)",
        agent_name=agent_name,
        runtime_slug=runtime_slug,
        stack_pascal=stack_pascal,
        source_dir=".",
        findings_appendix=appendix,
        service_best_practices=best_practices,
        resource_graph=resource_graph,
    )


# --------------------------------------------------------------------------- #
# Targeted per-service best-practice injection (keeps the base prompt short).  #
#                                                                              #
# The failed v5/v7 prompts inlined every service's Well-Architected guidance   #
# unconditionally, so a secrets-only agent was polluted with Lambda/DLQ advice #
# and adding a DLQ then tripped the DLQ's own SQS checks (cascade). Instead we  #
# AST-detect which AWS services the agent's source actually uses and inject     #
# ONLY those snippets — each written COMPLETE (incl. the cascade, e.g. a DLQ's  #
# SQS queue encryption) so a targeted snippet can be thorough without bloating  #
# the prompt for agents that don't use that service.                           #
# --------------------------------------------------------------------------- #

# boto3 client name → best-practice snippet. Each snippet lists every scanner
# knob that construct (and anything it transitively creates) needs, so the LLM
# sets them all in one pass and avoids the "fix one, trip two" cascade.
_SERVICE_BEST_PRACTICES: dict[str, str] = {
    "lambda": (
        "Lambda (you call boto3.client(\"lambda\") or create a Function):\n"
        "  - runtime: latest only (PYTHON_3_13 / NODEJS_20) [AwsSolutions-L1].\n"
        "  - tracing=Tracing.ACTIVE [observability].\n"
        "  - encrypt env vars with the agent's CMK [CKV_AWS_173].\n"
        "  - If you add a dead-letter queue, its SQS queue MUST itself be hardened\n"
        "    (this cascade is the common trap): encryption_master_key=<CMK> (KMS)\n"
        "    [SQS encryption/AwsSolutions-SQS3] AND enforce_ssl=True\n"
        "    [AwsSolutions-SQS4/CKV_AWS_27]. If you cannot harden the DLQ's queue,\n"
        "    do NOT add a DLQ at all — an unencrypted DLQ is worse than none."
    ),
    "dynamodb": (
        "DynamoDB (boto3.client(\"dynamodb\") / Table):\n"
        "  - point_in_time_recovery=True [AwsSolutions-DDB3 / CKV_AWS_28].\n"
        "  - encryption=TableEncryption.CUSTOMER_MANAGED with the agent's CMK."
    ),
    "s3": (
        "S3 (boto3.client(\"s3\") / Bucket):\n"
        "  - block_public_access=BlockPublicAccess.BLOCK_ALL.\n"
        "  - enforce_ssl=True [AwsSolutions-S10].\n"
        "  - encryption=BucketEncryption.KMS with the agent's CMK.\n"
        "  - server_access_logs or a documented reason [AwsSolutions-S1].\n"
        "  - scope object IAM to a key prefix ARN (bucket/prefix/*), never *."
    ),
    "sqs": (
        "SQS (boto3.client(\"sqs\") / Queue, incl. any DLQ you create):\n"
        "  - encryption_master_key=<CMK> [AwsSolutions-SQS3].\n"
        "  - enforce_ssl=True [AwsSolutions-SQS4 / CKV_AWS_27]."
    ),
    "stepfunctions": (
        "Step Functions (boto3.client(\"stepfunctions\") / StateMachine):\n"
        "  - logs=LogOptions(destination=<log group>, level=LogLevel.ALL)\n"
        "    [AwsSolutions-SF1].\n"
        "  - tracing_enabled=True [AwsSolutions-SF2]."
    ),
    "sns": (
        "SNS (boto3.client(\"sns\") / Topic):\n"
        "  - master_key=<CMK> for at-rest encryption [AwsSolutions-SNS2].\n"
        "  - enforce_ssl=True [AwsSolutions-SNS3]."
    ),
    "apigateway": (
        "API Gateway:\n"
        "  - request validation + a WAF or IAM/Cognito authorizer\n"
        "    [AwsSolutions-APIG1/APIG4]; access logging on the stage."
    ),
    "secretsmanager": (
        "Secrets Manager (boto3.client(\"secretsmanager\")):\n"
        "  - If you CREATE the secret: KMS-encrypt with the agent's CMK and add a\n"
        "    rotation schedule [AwsSolutions-SMG4].\n"
        "  - If you only READ an external secret (access_mode=reference): do NOT\n"
        "    create a Secret; grant secretsmanager:GetSecretValue scoped to the\n"
        "    resource-name prefix ARN (secret:<name>-*)."
    ),
    "opensearchserverless": (
        "OpenSearch Serverless: encryption + network security policies at rest;\n"
        "  scope data-access policy to the collection ARN."
    ),
}

# Map boto3 client name → best-practice key (some clients share guidance).
_CLIENT_TO_BP: dict[str, str] = {
    "lambda": "lambda",
    "dynamodb": "dynamodb",
    "s3": "s3",
    "sqs": "sqs",
    "sfn": "stepfunctions",
    "stepfunctions": "stepfunctions",
    "sns": "sns",
    "apigateway": "apigateway",
    "apigatewayv2": "apigateway",
    "secretsmanager": "secretsmanager",
    "opensearchserverless": "opensearchserverless",
    "aoss": "opensearchserverless",
}


def _detect_boto3_clients(sources: dict[str, bytes]) -> set[str]:
    """AST-harvest the boto3 client names the agent source instantiates.

    Matches ``boto3.client("name")`` / ``boto3.resource("name")`` string
    literals. Deterministic, no LLM — the same harvest style as
    :func:`_harvest_bedrock_model_ids`.
    """
    found: set[str] = set()
    for path, data in sources.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(data.decode("utf-8"))
        except (UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr in ("client", "resource")
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "boto3"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                found.add(node.args[0].value)
    return found


# boto3 call kwargs that name a concrete resource the agent touches, mapped to
# the ServiceKind-ish service the name belongs to. The kwarg value (a literal
# or a module constant) is the resource NAME the IAM grant must be scoped to.
_RESOURCE_NAME_KWARGS: dict[str, str] = {
    "SecretId": "secretsmanager",
    "TableName": "dynamodb",
    "Bucket": "s3",
    "FunctionName": "lambda",
    "stateMachineArn": "stepfunctions",
    "knowledgeBaseId": "bedrock-kb",
    "EventBusName": "eventbridge",
    "QueueUrl": "sqs",
    "TopicArn": "sns",
    # OpenSearch Serverless: batch_get_collection(ids=[COLLECTION_ID]) — the
    # agent queries a pre-existing collection by id, so it's a reference.
    "ids": "opensearch_serverless",
    "collectionId": "opensearch_serverless",
}

# Some kwargs above are generic enough to appear on UNRELATED APIs — `ids=` is
# used by ec2.describe_instances, batch APIs, etc. Mapping those blindly to
# opensearch produced false edges that injected a WRONG IAM scope (e.g.
# treating `ec2.describe_instances(ids=[...])` as an OpenSearch collection).
# These kwargs only count when the method name corroborates the service, so we
# require a method-name fragment match before harvesting them.
_AMBIGUOUS_KWARG_METHOD_HINTS: dict[str, tuple[str, ...]] = {
    "ids": ("collection",),       # batch_get_collection / list_collections
    "collectionId": ("collection",),
}

# boto3 method-name fragments → access verb. Anything not matched defaults to
# "access" (we still scope, we just don't claim a direction).
_WRITE_METHOD_HINTS = (
    "put", "create", "update", "delete", "write", "start_execution",
    "send", "publish", "invoke", "batch_write",
)
_READ_METHOD_HINTS = ("get", "describe", "list", "query", "scan", "retrieve", "batch_get")


def _resolve_str_constants(tree: ast.AST) -> dict[str, object]:
    """Module-level `NAME = "literal"` / `NAME = ["a","b"]` assignments.

    Fixtures name resources via module constants (TABLE = "TradeJournal");
    resolving them turns a kwarg `TableName=TABLE` into the real name.
    """
    consts: dict[str, object] = {}
    for node in ast.iter_child_nodes(tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        tgt = node.targets[0]
        if not isinstance(tgt, ast.Name):
            continue
        v = node.value
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            consts[tgt.id] = v.value
        elif isinstance(v, (ast.List, ast.Tuple)):
            items = [e.value for e in v.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if items:
                consts[tgt.id] = items
    return consts


def _arn_resource_name(value: str) -> str:
    """If value is already an ARN, take its trailing resource name; else as-is."""
    if value.startswith("arn:"):
        tail = value.split(":")[-1]
        return tail.split("/")[-1] if "/" in tail else tail
    return value


def _detect_resource_graph(sources: dict[str, bytes]) -> list[dict]:
    """Harvest (service, resource_name, access) edges the agent's code implies.

    Deterministic AST pass: for every call ``something.METHOD(Kwarg=VALUE)``
    where Kwarg is a resource-naming kwarg (TableName, SecretId, …), resolve
    VALUE (literal or module constant, possibly a list) to concrete names and
    classify METHOD as read/write. The result is the agent→resource graph the
    prompt injects so the LLM scopes IAM to the *named* resource instead of
    guessing (and decides create-vs-reference correctly).
    """
    edges: dict[tuple[str, str], set[str]] = {}
    for path, data in sources.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(data.decode("utf-8"))
        except (UnicodeDecodeError, SyntaxError):
            continue
        consts = _resolve_str_constants(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            method = node.func.attr
            mlow = method.lower()
            for kw in node.keywords:
                if kw.arg not in _RESOURCE_NAME_KWARGS:
                    continue
                # Generic kwargs (ids/collectionId) only count when the method
                # name corroborates the service — otherwise an unrelated API
                # (ec2.describe_instances(ids=...)) is mis-harvested and the LLM
                # gets a wrong IAM scope.
                hints = _AMBIGUOUS_KWARG_METHOD_HINTS.get(kw.arg)
                if hints is not None and not any(h in mlow for h in hints):
                    continue
                svc = _RESOURCE_NAME_KWARGS[kw.arg]
                # resolve the value: literal, Name → module constant, or a
                # list/tuple of either (e.g. ids=[COLLECTION_ID]).
                vals: list[str] = []
                for v in (
                    kw.value.elts
                    if isinstance(kw.value, (ast.List, ast.Tuple))
                    else [kw.value]
                ):
                    if isinstance(v, ast.Constant) and isinstance(v.value, str):
                        vals.append(v.value)
                    elif isinstance(v, ast.Name) and v.id in consts:
                        c = consts[v.id]
                        vals.extend(c if isinstance(c, list) else [c])
                if not vals:
                    continue
                if any(h in mlow for h in _WRITE_METHOD_HINTS):
                    access = "write"
                elif any(h in mlow for h in _READ_METHOD_HINTS):
                    access = "read"
                else:
                    access = "access"
                for raw in vals:
                    name = _arn_resource_name(raw)
                    key = (svc, name)
                    edges.setdefault(key, set()).add(access)
    out: list[dict] = []
    for (svc, name), accesses in sorted(edges.items()):
        out.append({"service": svc, "resource": name, "access": sorted(accesses)})
    return out


def _resource_graph_block(sources: dict[str, bytes]) -> str:
    """Render the harvested resource graph as a prompt block.

    Empty when nothing is harvested (e.g. a bedrock-only agent).
    """
    graph = _detect_resource_graph(sources)
    if not graph:
        return ""
    lines = []
    for e in graph:
        verb = "/".join(e["access"])
        lines.append(f"  - {e['service']}: resource \"{e['resource']}\" — agent {verb}s it")
    return (
        "\nResource graph harvested from the agent's source — these are EXTERNAL,\n"
        "pre-existing resources the code addresses by a hard-coded name (it does\n"
        "not create them). Scope IAM to exactly these names; do NOT emit a CDK\n"
        "construct for them:\n"
        + "\n".join(lines)
        + "\nRules — apply ONLY to the resources listed immediately above:\n"
        "  - set access_mode=\"reference\" on each listed service's spec,\n"
        "  - scope the IAM grant to the resource-name ARN (table/<name>,\n"
        "    secret:<name>-*, bucket/<name>/*, function:<name>, …),\n"
        "  - do NOT provision a CDK construct for it.\n"
        "This list is EXHAUSTIVE for reference-mode. Any OTHER service the agent\n"
        "needs that is NOT named above is the agent's OWN resource: set\n"
        "access_mode=\"create\" (the default), provision its CDK construct, and\n"
        "scope IAM to that construct's ARN. Do not mark a service reference-mode\n"
        "unless its resource name appears in the list above — an un-rendered\n"
        "\"create\" service fails the gate (agent.requirements.cdk_mismatch).\n"
    )


def _service_best_practices_block(sources: dict[str, bytes]) -> str:
    """Build the targeted best-practice section for the services in use.

    Returns an empty string when no covered service is detected, keeping the
    base prompt short for simple agents.
    """
    # Escape hatch for A/B comparison: BNBAGENT_NO_SERVICE_BP=1 reproduces the
    # pre-v8 "no targeted best-practice injection" prompt without code changes.
    if os.getenv("BNBAGENT_NO_SERVICE_BP") == "1":
        return ""
    clients = _detect_boto3_clients(sources)
    keys: list[str] = []
    for c in sorted(clients):
        bp = _CLIENT_TO_BP.get(c)
        if bp and bp not in keys:
            keys.append(bp)
    if not keys:
        return ""
    snippets = "\n".join(_SERVICE_BEST_PRACTICES[k] for k in keys)
    return (
        "\nWell-Architected knobs for the AWS services THIS agent uses (set every\n"
        "one when you CREATE the resource; they map to scanner checks you will\n"
        "otherwise fail — do not add services not listed here):\n" + snippets + "\n"
    )


def _format_findings_appendix(prior_findings: list[dict] | None) -> str:
    if not prior_findings:
        return ""
    lines: list[str] = []
    for f in prior_findings:
        sev = f.get("severity", "HIGH")
        rid = f.get("rule_id", "unknown")
        msg = f.get("message", "")
        lines.append(f"  - [{sev}] {rid} :: {msg}")
    return _FINDINGS_APPENDIX_TEMPLATE.format(findings="\n".join(lines))


def _strip_to_json(text: str) -> str:
    """Pull the generated-plan JSON object out of a model response.

    Robust to the model emitting an illustrative/example JSON fence BEFORE the
    real answer: we prefer the candidate that actually parses, widest first.
    The real plan is the largest object (it carries cdk_files with full
    source), so candidates are tried in this order:
      1. the widest span (first ``{`` … last ``}``) — the real plan in the
         common case where the response is just the object,
      2. each fenced ```json block (last one first — the answer usually follows
         any preamble examples),
      3. the widest span again as a last resort (returned even if it didn't
         json-parse, so the caller's schema validation produces the error).
    Earlier code returned the FIRST fenced block unconditionally, which picked
    an example object over the real plan.
    """
    candidates: list[str] = []
    first, last = text.find("{"), text.rfind("}")
    widest = text[first : last + 1] if (first != -1 and last > first) else None
    if widest is not None:
        candidates.append(widest)
    # Fenced blocks, last first (the real answer tends to come after examples).
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidates.extend(reversed(fenced))

    for cand in candidates:
        try:
            json.loads(cand)
            return cand
        except (json.JSONDecodeError, ValueError):
            continue

    if widest is not None:
        return widest  # let schema validation surface the precise error
    raise GeneratorError(f"generator response had no JSON object: {text[:500]}")


def _format_sources_for_prompt(sources: dict[str, bytes]) -> str:
    blocks: list[str] = []
    for path in sorted(sources):
        data = sources[path]
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            blocks.append(f"=== {path} ===\n<binary, {len(data)} bytes>")
            continue
        if len(text) > 16_000:
            text = text[:16_000] + "\n... (truncated)"
        blocks.append(f"=== {path} ===\n{text}")
    return "\n\n".join(blocks)


def _extract_declaration_text(sources: dict[str, bytes]) -> str | None:
    if "agent.json" not in sources:
        return None
    try:
        return sources["agent.json"].decode("utf-8")
    except UnicodeDecodeError:
        return None


# --------------------------------------------------------------------------- #
# Offline AST + template fallback (BNBAGENT_OFFLINE_GENERATOR=1)               #
# --------------------------------------------------------------------------- #


def _offline_plan(
    sources: dict[str, bytes],
    *,
    agent_name: str,
) -> GeneratedPlan:
    """Deterministic plan without calling Bedrock.

    Walks every ``.py`` file's AST to harvest Bedrock model IDs, reads
    ``agent.json`` if present, and produces a known-good CDK app via the
    inline template below. Used by reviewers without Bedrock entitlements
    and by the best-practice driver in CI.
    """
    declaration = _parse_declaration_json(sources)
    bedrock_models: set[str] = set()
    for path, data in sources.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(data.decode("utf-8"))
        except (UnicodeDecodeError, SyntaxError):
            continue
        bedrock_models.update(_harvest_bedrock_model_ids(tree))

    if declaration:
        for m in declaration.get("needs", {}).get("bedrock", {}).get("models", []):
            bedrock_models.add(m)
        memory_mb = declaration.get("memory_mb", 1024)
        timeout_seconds = declaration.get("timeout_seconds", 60)
        concurrency = declaration.get("estimated_concurrency", 2)
        retention_days = (
            declaration.get("needs", {}).get("logs", {}).get("retention_days", 30)
        )
        purposes = (
            declaration.get("needs", {})
            .get("wallet_kms", {})
            .get("contract_purposes", ["erc8004"])
        )
        decl_name = declaration.get("name", agent_name)
    else:
        memory_mb = 1024
        timeout_seconds = 60
        concurrency = 2
        retention_days = 30
        purposes = ["erc8004"]
        decl_name = agent_name

    if not bedrock_models:
        bedrock_models.add(DEFAULT_MODEL_ID)

    image_uri = (
        declaration.get("image_uri")
        if declaration and declaration.get("image_uri")
        else f"local/{decl_name}:offline"
    )

    requirements = AgentInfraRequirements(
        services=[
            AgentCoreRuntimeSpec(
                image_uri=image_uri,
                memory_mb=_clamp_memory(memory_mb),
                timeout_seconds=int(timeout_seconds),
            ),
            BedrockSpec(models=sorted(bedrock_models)),
            WalletKmsSpec(contract_purposes=purposes),
            GatewayInboundRoleSpec(
                moderation_record_id=f"mr-pending-{decl_name}"
            ),
            CloudWatchLogsSpec(retention_days=_clamp_retention(retention_days)),
        ],
        estimated_concurrency=max(1, min(50, int(concurrency))),
    )

    cdk_files = _render_offline_cdk_app(
        agent_name=decl_name,
        bedrock_models=sorted(bedrock_models),
        wallet_purposes=list(purposes),
        retention_days=_clamp_retention(retention_days),
        memory_mb=_clamp_memory(memory_mb),
        timeout_seconds=int(timeout_seconds),
        concurrency=max(1, min(50, int(concurrency))),
    )

    return GeneratedPlan(
        requirements=requirements,
        cdk_files=cdk_files,
        notes=["offline fallback — deterministic AST + template path"],
    )


def _parse_declaration_json(sources: dict[str, bytes]) -> dict | None:
    raw = sources.get("agent.json")
    if raw is None:
        return None
    try:
        decl = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return decl if isinstance(decl, dict) else None


def _harvest_bedrock_model_ids(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if kw.arg == "modelId" and isinstance(kw.value, ast.Constant):
                if isinstance(kw.value.value, str):
                    found.add(kw.value.value)
    return found


_VALID_MEMORIES = (256, 512, 1024, 2048, 4096)
_VALID_RETENTIONS = (7, 14, 30, 60, 90, 180, 365, 730)


def _clamp_memory(v: int) -> int:
    return min(_VALID_MEMORIES, key=lambda m: abs(m - int(v)))


def _clamp_retention(v: int) -> int:
    return min(_VALID_RETENTIONS, key=lambda r: abs(r - int(v)))


_RETENTION_ENUM = {
    7: "ONE_WEEK",
    14: "TWO_WEEKS",
    30: "ONE_MONTH",
    60: "TWO_MONTHS",
    90: "THREE_MONTHS",
    180: "SIX_MONTHS",
    365: "ONE_YEAR",
    730: "TWO_YEARS",
}


def _runtime_slug(agent_name: str) -> str:
    slug = agent_name.replace("-", "_")
    while slug and not slug[0].isalpha():
        slug = slug[1:]
    return slug.lstrip("_") or "agent"


def _pascal(s: str) -> str:
    parts: list[str] = []
    for chunk in s.replace("_", "-").split("-"):
        if chunk.isdigit():
            continue
        parts.append(chunk[:1].upper() + chunk[1:])
    return "".join(parts) or "Agent"


_OFFLINE_APP_PY = '''\
"""Offline-fallback CDK app for {agent_name}.

Generated by bnbagent.deploy.generator's offline path. The Bedrock-direct
generator emits the same shape on the production path; both go through the
linter rule pack before signing.
"""
from aws_cdk import (
    App,
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_bedrockagentcore as agentcore,
    aws_iam as iam,
    aws_kms as kms,
    aws_logs as logs,
)
from constructs import Construct


BEDROCK_MODEL_IDS = {bedrock_models!r}
WALLET_KMS_PURPOSES = {wallet_purposes!r}
MODERATION_RECORD_ID = "mr-pending-{agent_name}"
LOG_RETENTION_DAYS = {retention_days}
RUNTIME_MEMORY_MB = {memory_mb}
RUNTIME_TIMEOUT_SECONDS = {timeout_seconds}
ESTIMATED_CONCURRENCY = {concurrency}


class {stack_pascal}Stack(Stack):
    def __init__(self, scope: Construct, construct_id: str) -> None:
        super().__init__(scope, construct_id)

        log_key = kms.Key(
            self,
            "LogEncryptionKey",
            description="CMK for AgentCore CloudWatch Logs",
            enable_key_rotation=True,
            removal_policy=RemovalPolicy.DESTROY,
        )

        log_group = logs.LogGroup(
            self,
            "AgentLogs",
            retention=logs.RetentionDays.{retention_enum},
            encryption_key=log_key,
            removal_policy=RemovalPolicy.DESTROY,
        )
        log_key.grant_encrypt_decrypt(
            iam.ServicePrincipal(
                f"logs.{{self.region}}.amazonaws.com",
                conditions={{
                    "ArnLike": {{
                        "kms:EncryptionContext:aws:logs:arn":
                            f"arn:aws:logs:{{self.region}}:{{self.account}}:log-group:*",
                    }}
                }},
            )
        )

        wallet_key = kms.Key(
            self,
            "WalletSigningKey",
            description=f"Sign-only CMK for ERC-8004 wallet ({{','.join(WALLET_KMS_PURPOSES)}})",
            enable_key_rotation=False,
            key_spec=kms.KeySpec.ECC_SECG_P256K1,
            key_usage=kms.KeyUsage.SIGN_VERIFY,
            removal_policy=RemovalPolicy.RETAIN,
        )

        execution_role = iam.Role(
            self,
            "AgentExecutionRole",
            assumed_by=iam.ServicePrincipal("bedrock-agentcore.amazonaws.com"),
            description="Execution role for the AgentCore Runtime container",
        )

        log_group.grant_write(execution_role)
        log_key.grant_encrypt(execution_role)
        wallet_key.grant(execution_role, "kms:Sign", "kms:GetPublicKey")

        bedrock_arns = [
            f"arn:aws:bedrock:{{self.region}}::foundation-model/{{model_id}}"
            for model_id in BEDROCK_MODEL_IDS
        ]
        execution_role.add_to_policy(
            iam.PolicyStatement(
                actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                resources=bedrock_arns,
            )
        )

        gateway_role = iam.Role(
            self,
            "GatewayInboundRole",
            assumed_by=iam.ServicePrincipal("bedrock-agentcore.amazonaws.com"),
            description=f"Inbound role for moderation record {{MODERATION_RECORD_ID}}",
        )
        gateway_role.add_to_policy(
            iam.PolicyStatement(
                actions=["sts:TagSession"],
                resources=["*"],
                conditions={{
                    "StringEquals": {{
                        "aws:RequestTag/ModerationRecordId": MODERATION_RECORD_ID,
                    }}
                }},
            )
        )

        agent_artifact = agentcore.AgentRuntimeArtifact.from_asset(".")

        runtime = agentcore.Runtime(
            self,
            "AgentRuntime",
            runtime_name="{runtime_slug}",
            agent_runtime_artifact=agent_artifact,
            execution_role=execution_role,
            description=(
                f"BNBAgent runtime — concurrency {{ESTIMATED_CONCURRENCY}}, "
                f"memory {{RUNTIME_MEMORY_MB}}MB, timeout {{RUNTIME_TIMEOUT_SECONDS}}s"
            ),
            environment_variables={env_vars!r},
        )

        CfnOutput(self, "RuntimeArn", value=runtime.agent_runtime_arn)
        CfnOutput(self, "RuntimeId", value=runtime.agent_runtime_id)
        CfnOutput(self, "RuntimeName", value=runtime.agent_runtime_name)
        CfnOutput(self, "WalletKeyArn", value=wallet_key.key_arn)
        CfnOutput(self, "ExecutionRoleArn", value=execution_role.role_arn)
        CfnOutput(self, "GatewayRoleArn", value=gateway_role.role_arn)
        CfnOutput(self, "LogGroupName", value=log_group.log_group_name)


app = App()
{stack_pascal}Stack(app, "{stack_pascal}Stack")
app.synth()
'''


def _render_offline_cdk_app(
    *,
    agent_name: str,
    bedrock_models: list[str],
    wallet_purposes: list[str],
    retention_days: int,
    memory_mb: int,
    timeout_seconds: int,
    concurrency: int,
) -> list[CdkFileSource]:
    runtime_slug = _runtime_slug(agent_name)
    stack_pascal = _pascal(agent_name)
    env_vars = {
        "BEDROCK_MODEL_ID": bedrock_models[0],
        "MODERATION_RECORD_ID": f"mr-pending-{agent_name}",
    }
    app_py = _OFFLINE_APP_PY.format(
        agent_name=agent_name,
        runtime_slug=runtime_slug,
        stack_pascal=stack_pascal,
        bedrock_models=bedrock_models,
        wallet_purposes=wallet_purposes,
        retention_days=retention_days,
        retention_enum=_RETENTION_ENUM[retention_days],
        memory_mb=memory_mb,
        timeout_seconds=timeout_seconds,
        concurrency=concurrency,
        env_vars=env_vars,
    )
    cdk_json = json.dumps(
        {
            "app": "python3 app.py",
            "context": {
                "@aws-cdk/aws-iam:minimizePolicies": True,
                "@aws-cdk/core:newStyleStackSynthesis": True,
            },
        },
        indent=2,
    ) + "\n"
    requirements_txt = "aws-cdk-lib>=2.257.0\nconstructs>=10\n"
    return [
        CdkFileSource(path="app.py", content=app_py),
        CdkFileSource(path="cdk.json", content=cdk_json),
        CdkFileSource(path="requirements.txt", content=requirements_txt),
    ]


__all__ = [
    "DEFAULT_MODEL_ID",
    "DEFAULT_PROMPT_VERSION",
    "GeneratorConfig",
    "GeneratorError",
    "ExtractorConfig",
    "ExtractorError",
    "FixLoopAttempt",
    "FixLoopResult",
    "generate_plan",
    "generate_plan_with_fix_loop",
    "extract_requirements",
]

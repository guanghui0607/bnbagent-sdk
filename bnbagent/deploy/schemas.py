"""Schemas for the LLM-direct-generation deploy pipeline.

Mirrors docs/01-design/12-llm-generated-deployment.md §3.1.

Two top-level shapes:

  - ``GeneratedPlan`` — what the LLM emits in a single structured-output call:
    ``requirements: AgentInfraRequirements`` (closed schema for moderation /
    dispute use) + ``cdk_files: list[CdkFileSource]`` (free-form CDK Python).

  - ``AgentInfraPlan`` — the BNB-control-plane's audited record of a generation
    run, including the lint result, fix-loop history, and identifiers for the
    pinned LLM run + signed rule pack. The plan stores files by content-hash
    (``CdkFile``) — bundle bytes travel separately under ``CdkFileBytes``.

The schema is closed at every level: unknown ``kind`` values are rejected by
the enum, unknown spec fields are rejected by ``model_config.extra="forbid"``.
There is no Tier-1 / Tier-2 layering — coverage is open by default; the linter
rule pack is what enforces correctness across services.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ---------------------------------------------------------------------------
# ServiceKind — closed enum used by ``requirements``.
# Adding a value here is a single-line PR; the LLM is free to emit CDK for any
# AWS service. The enum exists so moderation and dispute evidence can reason
# over a typed declaration of what the agent claimed to need.
# ---------------------------------------------------------------------------

class ServiceKind(str, Enum):
    AGENTCORE_RUNTIME = "agentcore_runtime"
    BEDROCK = "bedrock"
    WALLET_KMS = "wallet_kms"
    GATEWAY_INBOUND_ROLE = "gateway_inbound_role"
    CLOUDWATCH_LOGS = "cloudwatch_logs"
    AGENTCORE_MEMORY = "agentcore_memory"
    AGENTCORE_GATEWAY = "agentcore_gateway"
    BEDROCK_PROMPT_MGMT = "bedrock_prompt_mgmt"
    LAMBDA = "lambda"
    API_GATEWAY = "api_gateway"
    DYNAMODB = "dynamodb"
    EVENTBRIDGE = "eventbridge"
    STEP_FUNCTIONS = "step_functions"
    S3 = "s3"
    SECRETS_MANAGER = "secrets_manager"
    BEDROCK_KB = "bedrock_kb"
    OPENSEARCH_SERVERLESS = "opensearch_serverless"
    EGRESS_VPC = "egress_vpc"


# ---------------------------------------------------------------------------
# Common typed sub-objects
# ---------------------------------------------------------------------------

class _Strict(BaseModel):
    """Base class: forbid extra fields so closed-schema is enforced everywhere."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class AttributeRef(_Strict):
    name: str = Field(min_length=1, max_length=255)
    type: Literal["S", "N", "B"]


class ContractRef(_Strict):
    chain_id: int
    address: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")
    purpose: Literal["erc8004", "erc8183", "tool"]


class EgressDestination(_Strict):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)


class S3PathRef(_Strict):
    logical_name: str = Field(min_length=1, max_length=63)
    prefix: str = Field(default="")


class RiskSignal(_Strict):
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=2000)
    evidence: str | None = None


class UnsupportedServiceSignal(_Strict):
    """Extractor saw evidence of an AWS service that is NOT in ServiceKind.

    Routes the plan to human review per docs §3.3. The extractor cannot invent
    a ``kind`` value to cover an unsupported service; it must surface it here.
    """

    inferred_aws_service: str = Field(min_length=1, max_length=64)
    call_site: str = Field(min_length=1, max_length=512)
    evidence: str = Field(min_length=1, max_length=2000)


# ---------------------------------------------------------------------------
# Per-ServiceKind typed specs.
# Every spec carries a ``kind: Literal[...]`` discriminator so Pydantic v2 can
# dispatch the union without ambiguity.
# ---------------------------------------------------------------------------

class AgentCoreRuntimeSpec(_Strict):
    kind: Literal[ServiceKind.AGENTCORE_RUNTIME] = ServiceKind.AGENTCORE_RUNTIME
    image_uri: str = Field(min_length=1, max_length=512)
    memory_mb: Literal[256, 512, 1024, 2048, 4096]
    timeout_seconds: int = Field(ge=1, le=900)


class BedrockSpec(_Strict):
    kind: Literal[ServiceKind.BEDROCK] = ServiceKind.BEDROCK
    models: list[str] = Field(min_length=1, max_length=20)


class WalletKmsSpec(_Strict):
    kind: Literal[ServiceKind.WALLET_KMS] = ServiceKind.WALLET_KMS
    sign_only: Literal[True] = True
    contract_purposes: list[Literal["erc8004", "erc8183", "tool"]] = Field(min_length=1)


class GatewayInboundRoleSpec(_Strict):
    kind: Literal[ServiceKind.GATEWAY_INBOUND_ROLE] = ServiceKind.GATEWAY_INBOUND_ROLE
    moderation_record_id: str = Field(min_length=1, max_length=128)


class CloudWatchLogsSpec(_Strict):
    kind: Literal[ServiceKind.CLOUDWATCH_LOGS] = ServiceKind.CLOUDWATCH_LOGS
    retention_days: Literal[7, 14, 30, 60, 90, 180, 365, 730]
    encryption: Literal["kms-cmk"] = "kms-cmk"


class AgentCoreMemorySpec(_Strict):
    kind: Literal[ServiceKind.AGENTCORE_MEMORY] = ServiceKind.AGENTCORE_MEMORY
    profile: Literal["short", "standard", "long"]
    retention_days: int = Field(ge=1, le=365)


class AgentCoreGatewaySpec(_Strict):
    kind: Literal[ServiceKind.AGENTCORE_GATEWAY] = ServiceKind.AGENTCORE_GATEWAY
    tools: list[ServiceKind] = Field(min_length=1, max_length=32)


class BedrockPromptMgmtSpec(_Strict):
    kind: Literal[ServiceKind.BEDROCK_PROMPT_MGMT] = ServiceKind.BEDROCK_PROMPT_MGMT
    template_count: int = Field(ge=1, le=64)
    variant_count: int = Field(ge=1, le=64)


# access_mode discriminates whether the agent CREATES this resource (the CDK
# must provision it) or merely REFERENCES an external, pre-existing one (the
# CDK provisions only the IAM grant, not the resource). The cross-check rule
# `agent.requirements.cdk_mismatch` only requires a matching CFN resource for
# ``create``; a ``reference`` service legitimately has no resource in the
# template (e.g. an agent that reads an externally-owned Secrets Manager
# secret or DynamoDB table it did not create). Default ``create`` preserves
# the original "you must render what you declare" behaviour.
AccessMode = Literal["create", "reference"]


class LambdaSpec(_Strict):
    kind: Literal[ServiceKind.LAMBDA] = ServiceKind.LAMBDA
    logical_name: str = Field(min_length=1, max_length=64)
    handler_kind: Literal["python_3_13", "nodejs_20"]
    memory_mb: Literal[256, 512, 1024, 2048, 4096]
    timeout_seconds: int = Field(ge=1, le=900)
    invokes: list[ServiceKind] = Field(default_factory=list)
    access_mode: AccessMode = "create"


class ApiGatewaySpec(_Strict):
    kind: Literal[ServiceKind.API_GATEWAY] = ServiceKind.API_GATEWAY
    style: Literal["rest", "http"]
    auth: Literal["iam", "cognito"]
    routes: list[str] = Field(min_length=1, max_length=64)


class DynamoDBSpec(_Strict):
    kind: Literal[ServiceKind.DYNAMODB] = ServiceKind.DYNAMODB
    logical_name: str = Field(min_length=1, max_length=64)
    partition_key: AttributeRef
    sort_key: AttributeRef | None = None
    encryption: Literal["kms-cmk"] = "kms-cmk"
    ttl_attribute: str | None = None
    access_mode: AccessMode = "create"


class EventBridgeSpec(_Strict):
    kind: Literal[ServiceKind.EVENTBRIDGE] = ServiceKind.EVENTBRIDGE
    logical_name: str = Field(min_length=1, max_length=64)
    schedule_expression: str = Field(min_length=1, max_length=256)
    target_kind: ServiceKind
    access_mode: AccessMode = "create"


class StepFunctionsSpec(_Strict):
    kind: Literal[ServiceKind.STEP_FUNCTIONS] = ServiceKind.STEP_FUNCTIONS
    logical_name: str = Field(min_length=1, max_length=64)
    definition_kind: str = Field(min_length=1, max_length=64)
    invokes: list[ServiceKind] = Field(default_factory=list)
    access_mode: AccessMode = "create"


class S3Spec(_Strict):
    kind: Literal[ServiceKind.S3] = ServiceKind.S3
    paths: list[S3PathRef] = Field(min_length=1, max_length=16)
    encryption: Literal["kms-cmk"] = "kms-cmk"
    access_mode: AccessMode = "create"


class SecretsManagerSpec(_Strict):
    kind: Literal[ServiceKind.SECRETS_MANAGER] = ServiceKind.SECRETS_MANAGER
    secret_names: list[str] = Field(min_length=1, max_length=32)
    access_mode: AccessMode = "create"


class BedrockKbSpec(_Strict):
    kind: Literal[ServiceKind.BEDROCK_KB] = ServiceKind.BEDROCK_KB
    logical_name: str = Field(min_length=1, max_length=64)
    embedding_model: str = Field(min_length=1, max_length=128)
    access_mode: AccessMode = "create"


class OpenSearchServerlessSpec(_Strict):
    kind: Literal[ServiceKind.OPENSEARCH_SERVERLESS] = ServiceKind.OPENSEARCH_SERVERLESS
    collection_name: str = Field(min_length=1, max_length=32)
    vector_dim: int = Field(ge=1, le=4096)
    access_mode: AccessMode = "create"


class EgressVpcSpec(_Strict):
    kind: Literal[ServiceKind.EGRESS_VPC] = ServiceKind.EGRESS_VPC
    allowlist: list[EgressDestination] = Field(min_length=1, max_length=64)


ServiceSpec = Annotated[
    AgentCoreRuntimeSpec
    | BedrockSpec
    | WalletKmsSpec
    | GatewayInboundRoleSpec
    | CloudWatchLogsSpec
    | AgentCoreMemorySpec
    | AgentCoreGatewaySpec
    | BedrockPromptMgmtSpec
    | LambdaSpec
    | ApiGatewaySpec
    | DynamoDBSpec
    | EventBridgeSpec
    | StepFunctionsSpec
    | S3Spec
    | SecretsManagerSpec
    | BedrockKbSpec
    | OpenSearchServerlessSpec
    | EgressVpcSpec,
    Field(discriminator="kind"),
]


# ---------------------------------------------------------------------------
# Top-level requirements (the LLM's structured output for moderation use)
# ---------------------------------------------------------------------------

class AgentInfraRequirements(_Strict):
    """Structured side of the LLM's output (docs §3.1).

    Pairs with ``cdk_files`` inside :class:`GeneratedPlan` — the linter's
    ``requirements_match_cdk_files`` invariant ensures the LLM cannot declare
    one set of services here and emit code for a different set.
    """

    services: list[ServiceSpec] = Field(min_length=1, max_length=64)
    estimated_concurrency: int = Field(ge=1, le=50)
    declared_chain_contracts: list[ContractRef] = Field(default_factory=list)
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    unsupported_service_signals: list[UnsupportedServiceSignal] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def _check_no_duplicate_logical_names(self) -> AgentInfraRequirements:
        seen: dict[tuple[ServiceKind, str], int] = {}
        for s in self.services:
            ln = getattr(s, "logical_name", None)
            if ln is None:
                continue
            key = (s.kind, ln)
            if key in seen:
                raise ValueError(
                    f"Duplicate logical_name {ln!r} for kind {s.kind.value}"
                )
            seen[key] = 1
        return self

    def kinds(self) -> set[ServiceKind]:
        return {s.kind for s in self.services}

    def has_unsupported(self) -> bool:
        return bool(self.unsupported_service_signals)


# ---------------------------------------------------------------------------
# Generated plan — what the LLM emits in one structured-output call
# ---------------------------------------------------------------------------

class CdkFileSource(_Strict):
    """One CDK Python file emitted by the LLM, full source text inline.

    Distinct from :class:`CdkFile`, which carries only a content-hash + size in
    the audited :class:`AgentInfraPlan` manifest. ``GeneratedPlan`` carries
    sources; ``AgentInfraPlan`` carries the manifest; ``CdkFileBytes`` carries
    the wire-format body.
    """

    path: str = Field(min_length=1, max_length=512)
    content: str


class GeneratedPlan(_Strict):
    """The LLM's single-call output (docs §3.1).

    The linter operates on this. After lint passes, the BNB control plane
    builds an :class:`AgentInfraPlan` (with a manifest, model id, prompt
    version, rule pack hash, lint result) and signs the resulting bundle.
    """

    requirements: AgentInfraRequirements
    cdk_files: list[CdkFileSource] = Field(min_length=1, max_length=64)
    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Fix-loop primitives (docs §3.3)
# ---------------------------------------------------------------------------

class DeclarationPatch(_Strict):
    """A patch the fix-suggester applies to AgentInfraRequirements.

    The patch can ONLY narrow surface area — it cannot add a kind, raise a cap,
    or widen any allowlist. ``apply_narrowing_patch`` enforces the
    narrowing-only rule by set-comparing post-patch vs pre-patch and rejecting
    any superset.
    """

    remove_service_kinds: list[ServiceKind] = Field(default_factory=list)
    drop_bedrock_models: list[str] = Field(default_factory=list)
    lower_concurrency_to: int | None = None
    remove_egress_destinations: list[EgressDestination] = Field(default_factory=list)
    remove_secret_names: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1, max_length=2000)


class LintFinding(_Strict):
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    rule_id: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=2000)
    location: str | None = None


class LintResult(_Strict):
    passed: bool
    findings: list[LintFinding] = Field(default_factory=list)


class FixIteration(_Strict):
    retry: int = Field(ge=1, le=2)
    prior_findings: list[LintFinding]
    patch: DeclarationPatch
    post_lint_result: LintResult


class FixLoopMode(str, Enum):
    AUTO = "auto"
    OFF = "off"
    DRY_RUN = "dry_run"


# ---------------------------------------------------------------------------
# Audited plan record (the BNB control plane's signed deliverable)
# ---------------------------------------------------------------------------

class CdkFile(_Strict):
    """Manifest entry for one CDK file in :class:`AgentInfraPlan`.

    Carries hash + size only; the bytes travel separately as
    :class:`CdkFileBytes` so the canonical-hash signature does not depend on
    base64 byte-stability.
    """

    path: str = Field(min_length=1, max_length=512)
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class AgentInfraPlan(_Strict):
    """The BNB control plane's audited record of a generation run (docs §5).

    Identifies the rendered CDK app by content-hash so the dev side can verify
    integrity before invoking ``cdk deploy``. The pinned-input identifiers
    (``model_id``, ``prompt_version``, ``rule_pack_hash``) form the trust root
    for caller verification and dispute evidence.
    """

    requirements: AgentInfraRequirements
    cdk_files: list[CdkFile] = Field(min_length=1)
    lint_result: LintResult
    rule_pack_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    rule_pack_version: str = Field(min_length=1, max_length=32)
    model_id: str = Field(min_length=1, max_length=128)
    prompt_version: str = Field(min_length=1, max_length=32)
    moderation_record_id: str = Field(min_length=1, max_length=128)
    fix_loop_history: list[FixIteration] = Field(default_factory=list)
    fix_suggestions: list[DeclarationPatch] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Narrowing-only enforcement.
# Per docs §3.3: a fix-loop patch must be a SUBSET of the pre-patch plan in
# every dimension. Implemented at module scope so the slot-filler and the
# fix-suggester both call into the same code path.
# ---------------------------------------------------------------------------

class NarrowingViolationError(ValueError):
    """Patch attempted to widen surface area; rejected."""


def apply_narrowing_patch(
    pre: AgentInfraRequirements, patch: DeclarationPatch
) -> AgentInfraRequirements:
    """Apply ``patch`` to ``pre`` and return a new AgentInfraRequirements.

    Raises ``NarrowingViolationError`` if any change widens surface area.
    """
    if (
        patch.lower_concurrency_to is not None
        and patch.lower_concurrency_to > pre.estimated_concurrency
    ):
        raise NarrowingViolationError(
            f"lower_concurrency_to={patch.lower_concurrency_to} "
            f"exceeds current {pre.estimated_concurrency}"
        )

    new_services: list[ServiceSpec] = []
    for s in pre.services:
        if s.kind in patch.remove_service_kinds:
            continue
        new_services.append(_apply_spec_narrowing(s, patch))

    new_concurrency = (
        patch.lower_concurrency_to
        if patch.lower_concurrency_to is not None
        else pre.estimated_concurrency
    )

    post = AgentInfraRequirements(
        services=new_services,
        estimated_concurrency=new_concurrency,
        declared_chain_contracts=pre.declared_chain_contracts,
        risk_signals=pre.risk_signals,
        unsupported_service_signals=pre.unsupported_service_signals,
    )

    _assert_subset(pre, post)
    return post


def _apply_spec_narrowing(
    spec: ServiceSpec, patch: DeclarationPatch
) -> ServiceSpec:
    if isinstance(spec, BedrockSpec) and patch.drop_bedrock_models:
        kept = [m for m in spec.models if m not in set(patch.drop_bedrock_models)]
        if not kept:
            raise NarrowingViolationError(
                "cannot drop all Bedrock models — at least one must remain"
            )
        return spec.model_copy(update={"models": kept})

    if isinstance(spec, EgressVpcSpec) and patch.remove_egress_destinations:
        removed = {(d.host, d.port) for d in patch.remove_egress_destinations}
        kept_dests = [
            d for d in spec.allowlist if (d.host, d.port) not in removed
        ]
        if not kept_dests:
            raise NarrowingViolationError(
                "cannot drop all egress destinations — remove the egress_vpc kind instead"
            )
        return spec.model_copy(update={"allowlist": kept_dests})

    if isinstance(spec, SecretsManagerSpec) and patch.remove_secret_names:
        kept_secrets = [
            n for n in spec.secret_names if n not in set(patch.remove_secret_names)
        ]
        if not kept_secrets:
            raise NarrowingViolationError(
                "cannot drop all secret_names — remove the secrets_manager kind instead"
            )
        return spec.model_copy(update={"secret_names": kept_secrets})

    return spec


def _assert_subset(
    pre: AgentInfraRequirements, post: AgentInfraRequirements
) -> None:
    """Ensure every dimension of ``post`` is a subset of ``pre``."""
    if not post.kinds().issubset(pre.kinds()):
        added = post.kinds() - pre.kinds()
        raise NarrowingViolationError(
            f"patch added service kinds: {sorted(k.value for k in added)}"
        )
    if post.estimated_concurrency > pre.estimated_concurrency:
        raise NarrowingViolationError("patch raised estimated_concurrency")

    pre_by_kind = {s.kind: s for s in pre.services}
    for s in post.services:
        before = pre_by_kind[s.kind]
        if isinstance(s, BedrockSpec) and isinstance(before, BedrockSpec):
            if not set(s.models).issubset(before.models):
                raise NarrowingViolationError(
                    "patch added Bedrock models"
                )
        if isinstance(s, EgressVpcSpec) and isinstance(before, EgressVpcSpec):
            before_set = {(d.host, d.port) for d in before.allowlist}
            after_set = {(d.host, d.port) for d in s.allowlist}
            if not after_set.issubset(before_set):
                raise NarrowingViolationError(
                    "patch added egress destinations"
                )
        if isinstance(s, SecretsManagerSpec) and isinstance(
            before, SecretsManagerSpec
        ):
            if not set(s.secret_names).issubset(before.secret_names):
                raise NarrowingViolationError(
                    "patch added secret names"
                )


__all__ = [
    "ServiceKind",
    "AttributeRef",
    "ContractRef",
    "EgressDestination",
    "S3PathRef",
    "RiskSignal",
    "UnsupportedServiceSignal",
    # specs
    "AgentCoreRuntimeSpec",
    "BedrockSpec",
    "WalletKmsSpec",
    "GatewayInboundRoleSpec",
    "CloudWatchLogsSpec",
    "AgentCoreMemorySpec",
    "AgentCoreGatewaySpec",
    "BedrockPromptMgmtSpec",
    "LambdaSpec",
    "ApiGatewaySpec",
    "DynamoDBSpec",
    "EventBridgeSpec",
    "StepFunctionsSpec",
    "S3Spec",
    "SecretsManagerSpec",
    "BedrockKbSpec",
    "OpenSearchServerlessSpec",
    "EgressVpcSpec",
    "ServiceSpec",
    # top-level requirements + plan + LLM output
    "AgentInfraRequirements",
    "GeneratedPlan",
    "CdkFileSource",
    "AgentInfraPlan",
    "CdkFile",
    # fix loop
    "DeclarationPatch",
    "LintFinding",
    "LintResult",
    "FixIteration",
    "FixLoopMode",
    "NarrowingViolationError",
    "apply_narrowing_patch",
]

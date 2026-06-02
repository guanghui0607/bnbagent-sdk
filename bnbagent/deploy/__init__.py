"""Deploy module — LLM-direct deployment generator.

Public API surface for the dev-account deployment pipeline. See
docs/01-design/12-llm-generated-deployment.md for design.
"""

from __future__ import annotations

from .applier import ApplyResult, CdkApplier, CdkError, SynthResult
from .artefact import AgentArtefact, ArtefactKind, SourceFile
from .bundle import CdkFileBytes, SignedPlanBundle, canonical_hash
from .generator import (
    DEFAULT_MODEL_ID,
    DEFAULT_PROMPT_VERSION,
    ExtractorConfig,
    ExtractorError,
    FixLoopAttempt,
    FixLoopResult,
    GeneratorConfig,
    GeneratorError,
    extract_requirements,
    generate_plan,
    generate_plan_with_fix_loop,
)
from .linter import LinterConfig, RULE_PACK_VERSION, lint, rule_pack_hash, write_cdk_files
from .module import DeployModule, create_module
from .planner_client import (
    DeploymentPlannerClient,
    PlannerClientConfig,
    PlannerClientError,
    PlanResult,
)
from .schemas import (
    AgentCoreGatewaySpec,
    AgentCoreMemorySpec,
    AgentCoreRuntimeSpec,
    AgentInfraPlan,
    AgentInfraRequirements,
    ApiGatewaySpec,
    AttributeRef,
    BedrockKbSpec,
    BedrockPromptMgmtSpec,
    BedrockSpec,
    CdkFile,
    CdkFileSource,
    CloudWatchLogsSpec,
    ContractRef,
    DeclarationPatch,
    DynamoDBSpec,
    EgressDestination,
    EgressVpcSpec,
    EventBridgeSpec,
    FixIteration,
    FixLoopMode,
    GatewayInboundRoleSpec,
    GeneratedPlan,
    LambdaSpec,
    LintFinding,
    LintResult,
    NarrowingViolationError,
    OpenSearchServerlessSpec,
    RiskSignal,
    S3PathRef,
    S3Spec,
    SecretsManagerSpec,
    ServiceKind,
    ServiceSpec,
    StepFunctionsSpec,
    UnsupportedServiceSignal,
    WalletKmsSpec,
    apply_narrowing_patch,
)
from .verifier import BundleVerificationError, verify_bundle

__all__ = [
    # module
    "DeployModule",
    "create_module",
    # artefact
    "AgentArtefact",
    "ArtefactKind",
    "SourceFile",
    # service registry
    "ServiceKind",
    # common typed sub-objects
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
    # signed bundle
    "CdkFileBytes",
    "SignedPlanBundle",
    "canonical_hash",
    "BundleVerificationError",
    "verify_bundle",
    # planner client
    "DeploymentPlannerClient",
    "PlannerClientConfig",
    "PlannerClientError",
    "PlanResult",
    # cdk applier
    "CdkApplier",
    "CdkError",
    "SynthResult",
    "ApplyResult",
    # generator (BNB control-plane stage 1)
    "DEFAULT_MODEL_ID",
    "DEFAULT_PROMPT_VERSION",
    "GeneratorConfig",
    "GeneratorError",
    "ExtractorConfig",
    "ExtractorError",
    "generate_plan",
    "generate_plan_with_fix_loop",
    "FixLoopAttempt",
    "FixLoopResult",
    "extract_requirements",
    # linter (BNB control-plane stage 2)
    "LinterConfig",
    "RULE_PACK_VERSION",
    "lint",
    "rule_pack_hash",
    "write_cdk_files",
]

"""Tests for bnbagent.deploy.schemas — tagged-union AgentInfraRequirements.

Covers the closure properties that the doc 12 §3.1 design depends on:
  - Tagged-union dispatch by ``kind`` discriminator.
  - Unknown ``kind`` is rejected at parse time.
  - Unknown spec fields are rejected (extra="forbid").
  - Tier 1 presence is enforced.
  - Duplicate logical_name is rejected.
  - Narrowing-only patch semantics in apply_narrowing_patch.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bnbagent.deploy import (
    AgentCoreRuntimeSpec,
    AgentInfraRequirements,
    AttributeRef,
    BedrockSpec,
    CloudWatchLogsSpec,
    ContractRef,
    DeclarationPatch,
    DynamoDBSpec,
    EgressDestination,
    EgressVpcSpec,
    FixLoopMode,
    GatewayInboundRoleSpec,
    LambdaSpec,
    NarrowingViolationError,
    SecretsManagerSpec,
    ServiceKind,
    UnsupportedServiceSignal,
    WalletKmsSpec,
    apply_narrowing_patch,
)


def _tier1_specs() -> list:
    """Helper: minimal-but-valid Tier 1 spec set used by most fixtures."""
    return [
        AgentCoreRuntimeSpec(
            image_uri="123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:v1",
            memory_mb=1024,
            timeout_seconds=60,
        ),
        BedrockSpec(models=["anthropic.claude-sonnet-4-6"]),
        WalletKmsSpec(contract_purposes=["erc8004"]),
        GatewayInboundRoleSpec(moderation_record_id="mod-abc-123"),
        CloudWatchLogsSpec(retention_days=30),
    ]


class TestServiceKindEnum:
    def test_tier_1_count(self):
        from bnbagent.deploy import TIER_1_KINDS

        assert len(TIER_1_KINDS) == 5
        assert ServiceKind.AGENTCORE_RUNTIME in TIER_1_KINDS
        assert ServiceKind.LAMBDA not in TIER_1_KINDS

    def test_kind_values_are_stable_strings(self):
        # External callers (LLM extractor JSON) depend on these values.
        assert ServiceKind.AGENTCORE_RUNTIME.value == "agentcore_runtime"
        assert ServiceKind.WALLET_KMS.value == "wallet_kms"


class TestSpecClosure:
    def test_unknown_field_rejected(self):
        with pytest.raises(ValidationError):
            BedrockSpec(models=["m"], extra_unknown="x")  # type: ignore[call-arg]

    def test_specs_are_frozen(self):
        spec = BedrockSpec(models=["m1"])
        with pytest.raises(ValidationError):
            spec.models = ["m2"]  # type: ignore[misc]

    def test_kind_field_is_pinned(self):
        # The discriminator value cannot be overridden to a different kind.
        with pytest.raises(ValidationError):
            BedrockSpec(kind=ServiceKind.LAMBDA, models=["m"])  # type: ignore[arg-type]


class TestTaggedUnionDispatch:
    def test_round_trip_discriminator(self):
        plan = AgentInfraRequirements(
            services=_tier1_specs(),
            estimated_concurrency=4,
        )
        dumped = plan.model_dump()
        rebuilt = AgentInfraRequirements.model_validate(dumped)
        kinds = [s.kind for s in rebuilt.services]
        assert ServiceKind.AGENTCORE_RUNTIME in kinds
        assert ServiceKind.WALLET_KMS in kinds
        # Each spec should be reconstructed as its concrete class.
        bedrock = next(s for s in rebuilt.services if s.kind == ServiceKind.BEDROCK)
        assert isinstance(bedrock, BedrockSpec)

    def test_unknown_kind_rejected(self):
        bad = {
            "services": [
                {"kind": "not_a_real_service", "foo": "bar"},
            ],
            "estimated_concurrency": 1,
        }
        with pytest.raises(ValidationError):
            AgentInfraRequirements.model_validate(bad)


class TestTier1Validator:
    def test_missing_tier_1_rejected(self):
        # Drop WALLET_KMS — should fail.
        specs = [s for s in _tier1_specs() if s.kind != ServiceKind.WALLET_KMS]
        with pytest.raises(ValidationError) as ei:
            AgentInfraRequirements(services=specs, estimated_concurrency=2)
        assert "wallet_kms" in str(ei.value)

    def test_all_tier_1_present_passes(self):
        plan = AgentInfraRequirements(
            services=_tier1_specs(),
            estimated_concurrency=2,
        )
        assert len(plan.services) == 5


class TestDuplicateLogicalNameValidator:
    def test_duplicate_lambda_logical_name_rejected(self):
        specs = _tier1_specs() + [
            LambdaSpec(
                logical_name="worker",
                handler_kind="python_3_13",
                memory_mb=512,
                timeout_seconds=30,
            ),
            LambdaSpec(
                logical_name="worker",  # collision
                handler_kind="python_3_13",
                memory_mb=512,
                timeout_seconds=30,
            ),
        ]
        with pytest.raises(ValidationError) as ei:
            AgentInfraRequirements(services=specs, estimated_concurrency=2)
        assert "Duplicate logical_name" in str(ei.value)

    def test_distinct_logical_names_pass(self):
        specs = _tier1_specs() + [
            LambdaSpec(
                logical_name="ingest",
                handler_kind="python_3_13",
                memory_mb=512,
                timeout_seconds=30,
            ),
            LambdaSpec(
                logical_name="dispatch",
                handler_kind="python_3_13",
                memory_mb=512,
                timeout_seconds=30,
            ),
        ]
        plan = AgentInfraRequirements(services=specs, estimated_concurrency=4)
        assert len(plan.services) == 7


class TestUnsupportedServiceSignal:
    def test_round_trip(self):
        plan = AgentInfraRequirements(
            services=_tier1_specs(),
            estimated_concurrency=1,
            unsupported_service_signals=[
                UnsupportedServiceSignal(
                    inferred_aws_service="kinesis",
                    call_site="src/stream.py:42",
                    evidence="boto3.client('kinesis').put_record(...)",
                )
            ],
        )
        assert plan.has_unsupported() is True
        rebuilt = AgentInfraRequirements.model_validate_json(plan.model_dump_json())
        assert rebuilt.unsupported_service_signals[0].inferred_aws_service == "kinesis"


class TestContractRefValidation:
    def test_valid_address(self):
        c = ContractRef(
            chain_id=56,
            address="0x" + "ab" * 20,
            purpose="erc8004",
        )
        assert c.chain_id == 56

    def test_invalid_address_rejected(self):
        with pytest.raises(ValidationError):
            ContractRef(chain_id=56, address="not-hex", purpose="erc8004")


class TestNestedSpecs:
    def test_dynamodb_with_attribute_refs(self):
        spec = DynamoDBSpec(
            logical_name="users",
            partition_key=AttributeRef(name="user_id", type="S"),
            sort_key=AttributeRef(name="ts", type="N"),
        )
        assert spec.encryption == "kms-cmk"  # default

    def test_egress_vpc_allowlist(self):
        spec = EgressVpcSpec(
            allowlist=[
                EgressDestination(host="api.example.com", port=443),
                EgressDestination(host="rpc.bnbchain.org", port=443),
            ]
        )
        assert len(spec.allowlist) == 2


# --------------------------------------------------------------------------- #
# Narrowing patch semantics — the heart of the fix-loop trust model (§5.3)    #
# --------------------------------------------------------------------------- #

def _plan_with_extras() -> AgentInfraRequirements:
    """A richer baseline used to exercise narrowing in every dimension."""
    return AgentInfraRequirements(
        services=_tier1_specs()
        + [
            LambdaSpec(
                logical_name="worker",
                handler_kind="python_3_13",
                memory_mb=512,
                timeout_seconds=30,
            ),
            EgressVpcSpec(
                allowlist=[
                    EgressDestination(host="api.example.com", port=443),
                    EgressDestination(host="rpc.bnbchain.org", port=443),
                ]
            ),
            SecretsManagerSpec(secret_names=["alpha", "beta", "gamma"]),
        ],
        estimated_concurrency=10,
    )


class TestApplyNarrowingPatch:
    def test_remove_optional_kind(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            remove_service_kinds=[ServiceKind.LAMBDA],
            rationale="Lambda not actually invoked at runtime.",
        )
        post = apply_narrowing_patch(pre, patch)
        assert ServiceKind.LAMBDA not in post.kinds()
        # Tier 1 still intact.
        assert ServiceKind.AGENTCORE_RUNTIME in post.kinds()

    def test_lower_concurrency(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            lower_concurrency_to=4,
            rationale="Observed concurrency is 4.",
        )
        post = apply_narrowing_patch(pre, patch)
        assert post.estimated_concurrency == 4

    def test_drop_bedrock_models(self):
        pre = AgentInfraRequirements(
            services=[
                AgentCoreRuntimeSpec(
                    image_uri="x", memory_mb=512, timeout_seconds=30
                ),
                BedrockSpec(models=["m-a", "m-b", "m-c"]),
                WalletKmsSpec(contract_purposes=["erc8004"]),
                GatewayInboundRoleSpec(moderation_record_id="mod-1"),
                CloudWatchLogsSpec(retention_days=30),
            ],
            estimated_concurrency=2,
        )
        patch = DeclarationPatch(
            drop_bedrock_models=["m-b"],
            rationale="Model unused.",
        )
        post = apply_narrowing_patch(pre, patch)
        bedrock = next(s for s in post.services if s.kind == ServiceKind.BEDROCK)
        assert isinstance(bedrock, BedrockSpec)
        assert bedrock.models == ["m-a", "m-c"]

    def test_remove_egress_destinations(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            remove_egress_destinations=[
                EgressDestination(host="api.example.com", port=443)
            ],
            rationale="Endpoint unreachable from current code paths.",
        )
        post = apply_narrowing_patch(pre, patch)
        egress = next(s for s in post.services if s.kind == ServiceKind.EGRESS_VPC)
        assert isinstance(egress, EgressVpcSpec)
        assert len(egress.allowlist) == 1
        assert egress.allowlist[0].host == "rpc.bnbchain.org"


class TestNarrowingViolations:
    def test_cannot_raise_concurrency(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            lower_concurrency_to=99,  # > 10
            rationale="Bogus.",
        )
        with pytest.raises(NarrowingViolationError):
            apply_narrowing_patch(pre, patch)

    def test_cannot_remove_tier_1(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            remove_service_kinds=[ServiceKind.WALLET_KMS],
            rationale="Bogus.",
        )
        with pytest.raises(NarrowingViolationError):
            apply_narrowing_patch(pre, patch)

    def test_cannot_drop_all_bedrock_models(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            drop_bedrock_models=["anthropic.claude-sonnet-4-6"],
            rationale="Bogus.",
        )
        with pytest.raises(NarrowingViolationError):
            apply_narrowing_patch(pre, patch)

    def test_cannot_drop_all_egress_destinations(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            remove_egress_destinations=[
                EgressDestination(host="api.example.com", port=443),
                EgressDestination(host="rpc.bnbchain.org", port=443),
            ],
            rationale="Bogus.",
        )
        with pytest.raises(NarrowingViolationError):
            apply_narrowing_patch(pre, patch)

    def test_cannot_drop_all_secret_names(self):
        pre = _plan_with_extras()
        patch = DeclarationPatch(
            remove_secret_names=["alpha", "beta", "gamma"],
            rationale="Bogus.",
        )
        with pytest.raises(NarrowingViolationError):
            apply_narrowing_patch(pre, patch)


class TestFixLoopMode:
    def test_enum_values(self):
        assert FixLoopMode.AUTO.value == "auto"
        assert FixLoopMode.OFF.value == "off"
        assert FixLoopMode.DRY_RUN.value == "dry_run"

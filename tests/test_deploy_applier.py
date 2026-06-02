"""Tests for CdkApplier — runs the real cdk CLI; no AWS calls required.

The happy-path tests author a tiny but real CDK Python app in tmp_path, point
the applier at it, and run ``cdk synth`` for real. ``cdk synth`` is offline:
it loads aws-cdk-lib, evaluates the app, and writes a CloudFormation template
to ``cdk.out/``. No AWS API calls are made until ``cdk deploy`` is invoked.

Real ``cdk deploy`` against AWS is gated behind the env var
``BNBAGENT_TEST_REAL_DEPLOY=1`` and skipped by default.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from bnbagent.deploy import (
    AgentArtefact,
    CdkApplier,
    CdkError,
    PlanResult,
)


pytestmark = pytest.mark.skipif(
    shutil.which("cdk") is None,
    reason="cdk CLI not installed on PATH",
)


# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #

_CDK_APP_PY = """\
import aws_cdk as cdk
from aws_cdk import aws_s3 as s3
from constructs import Construct


class TinyStack(cdk.Stack):
    def __init__(self, scope: Construct, id: str) -> None:
        super().__init__(scope, id)
        bucket = s3.Bucket(self, "Bucket")
        cdk.CfnOutput(self, "BucketName", value=bucket.bucket_name)


app = cdk.App()
TinyStack(app, "TinyStack")
app.synth()
"""

_CDK_JSON = json.dumps(
    {"app": f"{sys.executable} app.py"}, indent=2
) + "\n"


def _author_cdk_app(tmp_path: Path) -> PlanResult:
    """Write a minimal but real CDK app and wrap it in a PlanResult."""
    (tmp_path / "app.py").write_text(_CDK_APP_PY)
    (tmp_path / "cdk.json").write_text(_CDK_JSON)
    # PlanResult only needs build_dir and a placeholder plan; the applier
    # doesn't read plan fields. Construct an in-memory plan via the same
    # path the planner client uses.
    from bnbagent.deploy import (
        AgentCoreRuntimeSpec,
        AgentInfraPlan,
        AgentInfraRequirements,
        BedrockSpec,
        CdkFile,
        CloudWatchLogsSpec,
        GatewayInboundRoleSpec,
        LintResult,
        WalletKmsSpec,
    )
    import hashlib

    app_bytes = (tmp_path / "app.py").read_bytes()
    cdk_bytes = (tmp_path / "cdk.json").read_bytes()
    plan = AgentInfraPlan(
        requirements=AgentInfraRequirements(
            services=[
                AgentCoreRuntimeSpec(
                    image_uri="repo:v1", memory_mb=512, timeout_seconds=30
                ),
                BedrockSpec(models=["anthropic.claude-sonnet-4-6"]),
                WalletKmsSpec(contract_purposes=["erc8004"]),
                GatewayInboundRoleSpec(moderation_record_id="mr-1"),
                CloudWatchLogsSpec(retention_days=30),
            ],
            estimated_concurrency=2,
        ),
        skeleton_manifest_hash="a" * 64,
        skeleton_version="v0.1",
        cdk_files=[
            CdkFile(
                path="app.py",
                content_sha256=hashlib.sha256(app_bytes).hexdigest(),
                size_bytes=len(app_bytes),
            ),
            CdkFile(
                path="cdk.json",
                content_sha256=hashlib.sha256(cdk_bytes).hexdigest(),
                size_bytes=len(cdk_bytes),
            ),
        ],
        lint_result=LintResult(passed=True),
        extractor_model_id="anthropic.claude-haiku-4-5",
        extractor_prompt_version="v3",
        moderation_record_id="mr-1",
    )
    return PlanResult(plan=plan, build_dir=tmp_path)


# --------------------------------------------------------------------------- #
# Construction                                                                 #
# --------------------------------------------------------------------------- #

class TestConstruction:
    def test_missing_binary_raises(self):
        with pytest.raises(CdkError, match="not found"):
            CdkApplier(cdk_binary="cdk-binary-that-does-not-exist")


# --------------------------------------------------------------------------- #
# build_dir validation                                                         #
# --------------------------------------------------------------------------- #

class TestBuildDirValidation:
    def test_missing_build_dir_rejected(self, tmp_path):
        # Construct a PlanResult pointing at a missing dir.
        from bnbagent.deploy import (
            AgentCoreRuntimeSpec,
            AgentInfraPlan,
            AgentInfraRequirements,
            BedrockSpec,
            CdkFile,
            CloudWatchLogsSpec,
            GatewayInboundRoleSpec,
            LintResult,
            WalletKmsSpec,
        )

        plan = AgentInfraPlan(
            requirements=AgentInfraRequirements(
                services=[
                    AgentCoreRuntimeSpec(
                        image_uri="r", memory_mb=512, timeout_seconds=30
                    ),
                    BedrockSpec(models=["m"]),
                    WalletKmsSpec(contract_purposes=["erc8004"]),
                    GatewayInboundRoleSpec(moderation_record_id="m"),
                    CloudWatchLogsSpec(retention_days=30),
                ],
                estimated_concurrency=1,
            ),
            skeleton_manifest_hash="a" * 64,
            skeleton_version="v0.1",
            cdk_files=[
                CdkFile(path="x", content_sha256="0" * 64, size_bytes=0),
            ],
            lint_result=LintResult(passed=True),
            extractor_model_id="m",
            extractor_prompt_version="v",
            moderation_record_id="m",
        )
        result = PlanResult(
            plan=plan, build_dir=tmp_path / "does-not-exist"
        )
        applier = CdkApplier()
        with pytest.raises(CdkError, match="does not exist"):
            applier.synth(result)

    def test_build_dir_without_cdk_json_rejected(self, tmp_path):
        # tmp_path exists but has no cdk.json.
        from bnbagent.deploy import (
            AgentCoreRuntimeSpec,
            AgentInfraPlan,
            AgentInfraRequirements,
            BedrockSpec,
            CdkFile,
            CloudWatchLogsSpec,
            GatewayInboundRoleSpec,
            LintResult,
            WalletKmsSpec,
        )

        plan = AgentInfraPlan(
            requirements=AgentInfraRequirements(
                services=[
                    AgentCoreRuntimeSpec(
                        image_uri="r", memory_mb=512, timeout_seconds=30
                    ),
                    BedrockSpec(models=["m"]),
                    WalletKmsSpec(contract_purposes=["erc8004"]),
                    GatewayInboundRoleSpec(moderation_record_id="m"),
                    CloudWatchLogsSpec(retention_days=30),
                ],
                estimated_concurrency=1,
            ),
            skeleton_manifest_hash="a" * 64,
            skeleton_version="v0.1",
            cdk_files=[
                CdkFile(path="x", content_sha256="0" * 64, size_bytes=0),
            ],
            lint_result=LintResult(passed=True),
            extractor_model_id="m",
            extractor_prompt_version="v",
            moderation_record_id="m",
        )
        result = PlanResult(plan=plan, build_dir=tmp_path)
        applier = CdkApplier()
        with pytest.raises(CdkError, match="cdk.json"):
            applier.synth(result)


# --------------------------------------------------------------------------- #
# Real cdk synth                                                               #
# --------------------------------------------------------------------------- #

def _aws_cdk_available() -> bool:
    try:
        import aws_cdk  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.mark.skipif(
    not _aws_cdk_available(),
    reason="aws-cdk-lib not installed",
)
class TestRealSynth:
    def test_synth_emits_template_and_finds_stack(self, tmp_path):
        plan_result = _author_cdk_app(tmp_path)
        applier = CdkApplier()
        synth = applier.synth(plan_result)
        assert synth.cdk_out == tmp_path / "cdk.out"
        assert synth.cdk_out.is_dir()
        assert synth.stack_names == ("TinyStack",)
        # The CloudFormation template should exist.
        template = synth.cdk_out / "TinyStack.template.json"
        assert template.is_file()
        body = json.loads(template.read_text())
        assert body["Resources"], "expected at least one resource"

    def test_synth_failure_reports_stderr(self, tmp_path):
        # An app.py with a syntax error → cdk synth fails, applier surfaces it.
        (tmp_path / "app.py").write_text("def broken(:\n  pass\n")
        (tmp_path / "cdk.json").write_text(_CDK_JSON)
        from bnbagent.deploy import (
            AgentCoreRuntimeSpec,
            AgentInfraPlan,
            AgentInfraRequirements,
            BedrockSpec,
            CdkFile,
            CloudWatchLogsSpec,
            GatewayInboundRoleSpec,
            LintResult,
            WalletKmsSpec,
        )

        plan = AgentInfraPlan(
            requirements=AgentInfraRequirements(
                services=[
                    AgentCoreRuntimeSpec(
                        image_uri="r", memory_mb=512, timeout_seconds=30
                    ),
                    BedrockSpec(models=["m"]),
                    WalletKmsSpec(contract_purposes=["erc8004"]),
                    GatewayInboundRoleSpec(moderation_record_id="m"),
                    CloudWatchLogsSpec(retention_days=30),
                ],
                estimated_concurrency=1,
            ),
            skeleton_manifest_hash="a" * 64,
            skeleton_version="v0.1",
            cdk_files=[
                CdkFile(path="app.py", content_sha256="0" * 64, size_bytes=0),
                CdkFile(path="cdk.json", content_sha256="0" * 64, size_bytes=0),
            ],
            lint_result=LintResult(passed=True),
            extractor_model_id="m",
            extractor_prompt_version="v",
            moderation_record_id="m",
        )
        applier = CdkApplier()
        with pytest.raises(CdkError, match="cdk synth failed"):
            applier.synth(PlanResult(plan=plan, build_dir=tmp_path))


# --------------------------------------------------------------------------- #
# Env-var propagation                                                          #
# --------------------------------------------------------------------------- #

class TestEnvPropagation:
    def test_aws_profile_and_region_set_in_subprocess_env(self):
        applier = CdkApplier(aws_profile="my-dev", aws_region="us-east-1")
        env = applier._subprocess_env()  # type: ignore[attr-defined]
        assert env["AWS_PROFILE"] == "my-dev"
        assert env["AWS_REGION"] == "us-east-1"
        assert env["CDK_DEFAULT_REGION"] == "us-east-1"

    def test_no_overrides_inherits_environment(self, monkeypatch):
        monkeypatch.setenv("AWS_PROFILE", "ambient")
        applier = CdkApplier()
        env = applier._subprocess_env()  # type: ignore[attr-defined]
        # Untouched: applier doesn't override what's already there.
        assert env["AWS_PROFILE"] == "ambient"


# --------------------------------------------------------------------------- #
# Real cdk deploy (gated, opt-in only)                                         #
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(
    os.environ.get("BNBAGENT_TEST_REAL_DEPLOY") != "1",
    reason="real AWS deploy disabled (set BNBAGENT_TEST_REAL_DEPLOY=1 to enable)",
)
class TestRealDeploy:
    def test_deploy_then_destroy(self, tmp_path):
        plan_result = _author_cdk_app(tmp_path)
        applier = CdkApplier(
            aws_region=os.environ.get("AWS_REGION", "us-west-2")
        )
        try:
            apply = applier.deploy(plan_result)
            assert apply.stack_names == ("TinyStack",)
            # CFN output should round-trip the bucket name.
            stack_outs = apply.outputs.get("TinyStack", {})
            assert "BucketName" in stack_outs
        finally:
            applier.destroy(plan_result)

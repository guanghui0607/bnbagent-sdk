"""Tests for bnbagent.deploy.linter — the deterministic policy security gate.

The gate is bnbagent.deploy's trust root (doc 12 §2): a false-negative (the
gate passing unsafe IaC) is a real vulnerability, not a quality nit. These
tests are the regression guard for the adversarial security review recorded in
docs/01-design/16-gate-security-review.md — each HIGH finding below has a
crafted-bypass case (must be FLAGGED) and a benign case (must PASS), so a future
edit that re-opens a bypass fails CI.

Conventions:
  * The agent-invariant rules operate on a synthesised CloudFormation template
    (a dict); we hand-build minimal templates rather than synth real CDK.
  * `_classify_wildcard_statement` returns a LintFinding (problem) or None (ok).
  * cfn-nag reconciliation is exercised with a mocked scanner report.
"""

from __future__ import annotations

import json
import subprocess
import unittest.mock as mock

import pytest

from bnbagent.deploy.linter import (
    _action_has_wildcard,
    _cfn_bool,
    _check_agent_invariants,
    _classify_wildcard_statement,
    _is_named_prefix_wildcard,
    _resolve_resource_string,
    _rule_bedrock_iam_scope,
    _run_cfn_nag_if_available,
    reconcile_cdk_nag_findings,
)
from bnbagent.deploy.schemas import (
    AgentCoreRuntimeSpec,
    AgentInfraRequirements,
    CdkFileSource,
    GeneratedPlan,
)


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #


def _policy(statements: list[dict]) -> dict:
    """A template holding a single IAM policy with the given statements."""
    return {
        "Resources": {
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {"PolicyDocument": {"Statement": statements}},
            }
        }
    }


def _bedrock_template(action, resource) -> dict:
    return _policy([{"Action": action, "Resource": resource}])


def _minimal_plan() -> GeneratedPlan:
    return GeneratedPlan(
        requirements=AgentInfraRequirements(
            services=[
                AgentCoreRuntimeSpec(image_uri=".", memory_mb=512, timeout_seconds=60)
            ],
            estimated_concurrency=1,
        ),
        cdk_files=[CdkFileSource(path="app.py", content="x")],
    )


# --------------------------------------------------------------------------- #
# L1 — wildcard ACTION on a name-prefix ARN must not be silently absorbed     #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "action,resource",
    [
        ("*", "arn:aws:dynamodb:us-east-1:111:table/cache-*"),
        ("s3:*", "arn:aws:s3:::mybucket/*"),
        ("iam:*", "arn:aws:iam::111:role/myagent-*"),
        ("s3:Get*", "arn:aws:s3:::mybucket/*"),
    ],
)
def test_L1_wildcard_action_on_named_prefix_is_flagged(action, resource):
    """A wildcard action + name-prefix ARN re-opens the grant — must flag."""
    stmt = {"Action": action, "Resource": resource}
    finding = _classify_wildcard_statement(stmt, "P")
    assert finding is not None, f"{action} on {resource} bypassed the gate"
    assert finding.severity == "HIGH"


def test_L1_specific_actions_on_named_prefix_pass():
    """Specific actions + name-prefix ARN is the intended least-privilege case."""
    stmt = {
        "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
        "Resource": "arn:aws:dynamodb:us-east-1:111:table/cache-*",
    }
    assert _classify_wildcard_statement(stmt, "P") is None


def test_action_has_wildcard():
    assert _action_has_wildcard(["*"]) is True
    assert _action_has_wildcard(["s3:*"]) is True
    assert _action_has_wildcard(["s3:Get*"]) is True
    assert _action_has_wildcard(["s3:GetObject", "s3:PutObject"]) is False


# --------------------------------------------------------------------------- #
# L2 — bedrock:* must still trigger the foundation-model-ARN invariant        #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("action", ["bedrock:*", "bedrock:Invoke*", "*"])
def test_L2_bedrock_wildcard_without_fm_arn_is_flagged(action):
    findings = _rule_bedrock_iam_scope(
        _bedrock_template(action, "arn:aws:bedrock:us-east-1:111:agent/x")["Resources"]
    )
    assert any(f.rule_id == "agent.bedrock.iam_scope" for f in findings)


def test_L2_invoke_with_fm_arn_passes():
    findings = _rule_bedrock_iam_scope(
        _bedrock_template(
            ["bedrock:InvokeModel"],
            "arn:aws:bedrock:us-east-1:111:foundation-model/claude",
        )["Resources"]
    )
    assert findings == []


def test_L2_bedrock_wildcard_with_fm_arn_passes():
    """bedrock:* is fine IF a concrete foundation-model ARN is pinned."""
    findings = _rule_bedrock_iam_scope(
        _bedrock_template(
            "bedrock:*", "arn:aws:bedrock:us-east-1:111:foundation-model/claude"
        )["Resources"]
    )
    assert findings == []


def test_L2_non_bedrock_action_is_ignored():
    findings = _rule_bedrock_iam_scope(
        _bedrock_template(["s3:GetObject"], "arn:aws:s3:::b/*")["Resources"]
    )
    assert findings == []


# --------------------------------------------------------------------------- #
# L3 — name-prefix wildcard must scope WITHIN a named resource, not across     #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:secretsmanager:us-east-1:111:secret:api-key-*",  # AWS suffix
        "arn:aws:dynamodb:us-east-1:111:table/cache-*",  # table name prefix
        "arn:aws:s3:::mybucket/trades/*",  # key prefix under named bucket
        "arn:aws:s3:::mybucket/*",  # all objects in a named bucket
        "arn:aws:logs:us-east-1:111:log-group:/aws/agentcore/x*",
    ],
)
def test_L3_legitimate_named_prefix_accepted(arn):
    assert _is_named_prefix_wildcard(arn) is True


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:s3:::prod*",  # cross-bucket name prefix
        "arn:aws:dynamodb:us-east-1:111:table/*",  # type wildcard, no instance
        "*",  # bare
        "arn:aws:secretsmanager:us-east-1:111:secret:*",  # type wildcard
    ],
)
def test_L3_cross_resource_or_type_wildcard_rejected(arn):
    assert _is_named_prefix_wildcard(arn) is False


# --------------------------------------------------------------------------- #
# L4 — malformed template must fail CLOSED (no crash, no fail-open)            #
# --------------------------------------------------------------------------- #


def test_L4_non_dict_resource_body_does_not_crash():
    plan = _minimal_plan()
    # Non-dict bodies (string / list) from a garbled template must not raise.
    tmpl = {"Resources": {"R1": "notadict", "R2": ["a", "b"], "R3": 42}}
    findings = _check_agent_invariants(plan, tmpl)  # must not raise
    # And the gate should still produce findings (missing required resources),
    # i.e. it fails closed rather than passing a malformed template.
    assert any(f.severity == "HIGH" for f in findings)


def test_L4_malformed_fn_join_does_not_crash():
    assert _resolve_resource_string({"Fn::Join": ["a", "b", "c"]})  # 3-elem, bad
    assert _resolve_resource_string({"Fn::Join": "notalist"})
    assert _resolve_resource_string({"Fn::Join": ["sep", [{"Ref": "X"}]]})


def test_L4_getatt_string_not_char_joined():
    # A string Fn::GetAtt must not be joined per-character.
    out = _resolve_resource_string({"Fn::GetAtt": "Logical.Arn"})
    assert out == "<Logical.Arn>"
    out2 = _resolve_resource_string({"Fn::GetAtt": ["Logical", "Arn"]})
    assert out2 == "<Logical.Arn>"


# --------------------------------------------------------------------------- #
# L5 — CFN boolean normalisation; log-CMK rotation fails closed               #
# --------------------------------------------------------------------------- #


def test_L5_cfn_bool_normalisation():
    assert _cfn_bool(True) is True
    assert _cfn_bool(False) is False
    assert _cfn_bool("true") is True
    assert _cfn_bool("True") is True
    assert _cfn_bool("false") is False
    assert _cfn_bool("FALSE") is False
    assert _cfn_bool({"Ref": "P"}) is None  # intrinsic → unverifiable
    assert _cfn_bool(None) is None


# --------------------------------------------------------------------------- #
# Reconciliation must absorb only genuinely-safe findings (never a real one)   #
# --------------------------------------------------------------------------- #


def _fake_cfn_nag(tmpl: dict, violations: list[dict]):
    report = [{"file_results": {"violations": violations}}]

    class _P:
        stdout = json.dumps(report)
        returncode = 0

    with mock.patch.object(subprocess, "run", return_value=_P()), mock.patch(
        "shutil.which", return_value="cfn_nag_scan"
    ):
        return _run_cfn_nag_if_available(tmpl)


def test_cfn_nag_F19_absorbed_on_wallet_kms():
    tmpl = {
        "Resources": {
            "WK": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "ECC_SECG_P256K1"}}
        }
    }
    out = _fake_cfn_nag(
        tmpl, [{"id": "F19", "type": "FAIL", "logical_resource_ids": ["WK"]}]
    )
    assert not any(f.rule_id == "cfn-nag.F19" for f in out)


def test_cfn_nag_F19_kept_on_log_cmk():
    """F19 on a symmetric log CMK (which really should rotate) must NOT be absorbed."""
    tmpl = {
        "Resources": {
            "LK": {
                "Type": "AWS::KMS::Key",
                "Properties": {"KeySpec": "SYMMETRIC_DEFAULT"},
            }
        }
    }
    out = _fake_cfn_nag(
        tmpl, [{"id": "F19", "type": "FAIL", "logical_resource_ids": ["LK"]}]
    )
    assert any(f.rule_id == "cfn-nag.F19" for f in out)


def test_cdk_nag_iam5_kept_when_real_wildcard_present():
    """An LLM-authored s3:* on Resource:* must keep IAM5 (not absorbed)."""
    tmpl = _policy([{"Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"}])
    nag = [{"rule_id": "cdk-nag.AwsSolutions-IAM5", "severity": "HIGH"}]
    kept = reconcile_cdk_nag_findings(nag, tmpl)
    assert len(kept) == 1


def test_cdk_nag_iam5_absorbed_when_only_required_wildcards():
    """IAM5 on a template whose only wildcard is an AWS-required one is absorbed."""
    tmpl = _policy([{"Action": ["ecr:GetAuthorizationToken"], "Resource": "*"}])
    nag = [{"rule_id": "cdk-nag.AwsSolutions-IAM5", "severity": "HIGH"}]
    kept = reconcile_cdk_nag_findings(nag, tmpl)
    assert kept == []

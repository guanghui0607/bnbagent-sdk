"""Policy-as-code linter for LLM-generated CDK plans.

Implements docs/01-design/12-llm-generated-deployment.md §3.2: a hard veto on
CDK output that doesn't pass the agent-specific least-privilege invariants
plus optional integration with off-the-shelf scanners (cdk-nag, cfn-nag,
checkov) when their binaries are present on PATH.

The linter operates on an already-synthesised CloudFormation template (a
``dict``) — it does not invoke the LLM, run ``cdk synth``, or shell out unless
explicitly asked to. The caller (``planner_client`` server side, or the
reference best-practice driver) is responsible for synthesising the LLM's
``cdk_files`` into a CFN template first.

Severity policy (docs §3.2):
  * HIGH   → unconditional reject. Bundle is not signed.
  * MEDIUM → conditional reject (caller decides; current default rejects too).
  * LOW    → warning only.

Rule pack hash. ``rule_pack_hash`` is the SHA-256 of the in-tree rule source
(this file + cdk_invariants entries) — bundles record it so a verifier can
prove which rule pack gated the generation.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .schemas import (
    AgentInfraRequirements,
    CdkFileSource,
    GeneratedPlan,
    LintFinding,
    LintResult,
    ServiceKind,
)


# Rule-pack version is bumped when any rule body changes. Embedded in
# AgentInfraPlan.rule_pack_version so verifier can pin a minimum.
RULE_PACK_VERSION = "v7"


# Off-the-shelf scanner checks that are advisory for a BNB AgentCore runtime,
# not blocking. These encode opinions that don't fit the AgentCore deployment
# shape — forcing them would make the LLM provision infrastructure the agent
# doesn't need (and that AgentCore Runtime already handles). Demoted to LOW
# (warning-only), so they're still surfaced in the report but don't veto the
# bundle. Each entry carries the reason it's advisory:
#   CKV_AWS_117  "Lambda inside a VPC"     — AgentCore agents are not VPC-bound
#                                            by default; a tool Lambda needs a
#                                            VPC only when the agent declares
#                                            egress_vpc. Forcing every Lambda
#                                            into a VPC is wrong for the norm.
#   CKV_AWS_115  "Lambda reserved concurrency" — concurrency is a capacity-
#                                            planning choice, not a security
#                                            invariant; the runtime caps it.
#   cdk-nag AwsSolutions-L1 is NOT here — running an EOL Lambda runtime is a
#   real, cheap-to-fix issue and stays blocking.
#   cfn-nag W76 "SPCM (IAM policy complexity) > 25" — the AgentCore execution
#                                            role legitimately carries ~11
#                                            statements (KMS sign, Bedrock
#                                            invoke, the AWS-required logs/xray/
#                                            ecr/agentcore-token wildcards, ...).
#                                            A high statement-complexity METRIC
#                                            is inherent to a multi-service
#                                            agent role; it is not a privilege
#                                            over-grant (each statement is
#                                            already scoped or whitelisted).
#                                            Advisory, not blocking.
_ADVISORY_SCANNER_RULES: frozenset[str] = frozenset(
    {
        "checkov.CKV_AWS_117",
        "checkov.CKV_AWS_115",
        "cfn-nag.W76",
    }
)


def _apply_advisory_downgrade(findings: list["LintFinding"]) -> list["LintFinding"]:
    """Demote advisory off-the-shelf-scanner findings to LOW (non-blocking).

    Keeps them in the report (transparency) but stops them vetoing the bundle.
    Only touches rule ids in ``_ADVISORY_SCANNER_RULES``; everything else — all
    agent invariants and every other scanner finding — is untouched.
    """
    out: list[LintFinding] = []
    for f in findings:
        if f.rule_id in _ADVISORY_SCANNER_RULES and f.severity != "LOW":
            out.append(
                LintFinding(
                    severity="LOW",
                    rule_id=f.rule_id,
                    message=f"[advisory] {f.message}",
                    location=f.location,
                )
            )
        else:
            out.append(f)
    return out


# Wildcard-resource exceptions explicitly allowed by AWS docs. Match exact
# action sets — the same lists are mirrored in the best-practice hand-checks.
#
# These are the action sets where AWS itself does not support resource-level
# ARNs (xray/ecr/PutMetricData), or where the AgentCore L2 construct emits an
# unavoidable wildcard for telemetry/logging/identity that the AWS-documented
# pattern requires. The list is deliberately code (not an operator-maintained
# allowlist file): membership is deterministic, the rule-pack hash covers it,
# and changing it is a reviewable code change — no human sign-off loop, which
# matters because BNB has no dedicated cloud-security team to own such a file.
#
# This same table is what lets cdk-nag's AwsSolutions-IAM5 findings be
# reconciled: an IAM5 hit whose statement matches one of these action sets is
# an AWS-required wildcard (absorbed); anything else (e.g. an LLM-authored
# `s3:*`/`dynamodb:*` on `Resource:*`) is a real finding and stays HIGH.
_AWS_REQUIRED_WILDCARDS: dict[frozenset[str], str] = {
    frozenset(
        {
            "xray:GetSamplingRules",
            "xray:GetSamplingTargets",
            "xray:PutTelemetryRecords",
            "xray:PutTraceSegments",
        }
    ): "no_condition_required",
    frozenset({"cloudwatch:PutMetricData"}): "needs_condition",
    frozenset({"ecr:GetAuthorizationToken"}): "no_condition_required",
    frozenset({"sts:TagSession"}): "needs_condition",
    # CloudWatch Logs: the log group/stream names are created at runtime by the
    # AgentCore runtime, so the role can't be scoped to a concrete ARN at
    # synth time. These three statements are exactly what the AgentCore L2
    # construct emits; AWS documents them as the required logging permissions.
    frozenset(
        {"logs:CreateLogGroup", "logs:DescribeLogStreams"}
    ): "no_condition_required",
    frozenset({"logs:DescribeLogGroups"}): "no_condition_required",
    frozenset(
        {"logs:CreateLogStream", "logs:PutLogEvents"}
    ): "no_condition_required",
    # AgentCore workload identity: the runtime fetches its own workload access
    # token; the directory id isn't known until deploy, so the L2 construct
    # scopes to the account's workload-identity-directory with a trailing
    # wildcard. AWS-documented AgentCore pattern.
    frozenset(
        {
            "bedrock-agentcore:GetWorkloadAccessToken",
            "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
            "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
        }
    ): "no_condition_required",
    # Same CloudWatch Logs permissions, written as one combined statement by
    # some generations instead of the split form above — equally unavoidable.
    frozenset(
        {"logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"}
    ): "no_condition_required",
    # CloudWatch vended-logs delivery: the CreateLogDelivery family has NO
    # resource-level ARN in IAM (AWS service-authorization ref); the only valid
    # scope is "*". Emitted (as one combined statement) when an agent enables
    # delivery of logs to CloudWatch/S3/Firehose (e.g. AgentCore, Step
    # Functions, API GW). CDK emits the full eight-action set.
    frozenset(
        {
            "logs:CreateLogDelivery",
            "logs:DeleteLogDelivery",
            "logs:DescribeLogGroups",
            "logs:DescribeResourcePolicies",
            "logs:GetLogDelivery",
            "logs:ListLogDeliveries",
            "logs:PutResourcePolicy",
            "logs:UpdateLogDelivery",
        }
    ): "no_condition_required",
    frozenset(
        {
            "logs:CreateLogDeliveryOptions",
            "logs:DescribeLogGroups",
            "logs:DescribeResourcePolicies",
            "logs:GetLogDeliveryOptions",
            "logs:PutResourcePolicy",
        }
    ): "no_condition_required",
    # Log-group retention policy on a runtime-named, prefix-wildcarded group
    # (/aws/bedrock-agentcore/...:*) — name not known at synth, like the
    # create/describe statements above.
    frozenset(
        {"logs:DeleteRetentionPolicy", "logs:PutRetentionPolicy"}
    ): "no_condition_required",
    # VPC networking for a private-subnet Lambda/agent: the ENI APIs do NOT
    # support resource-level ARNs for the Describe family, and the AWS-published
    # VPC-execution policy uses Resource:"*" for the create/delete/assign set.
    frozenset(
        {
            "ec2:AssignPrivateIpAddresses",
            "ec2:CreateNetworkInterface",
            "ec2:DeleteNetworkInterface",
            "ec2:DescribeNetworkInterfaces",
            "ec2:UnassignPrivateIpAddresses",
        }
    ): "no_condition_required",
    frozenset({"ec2:ModifyNetworkInterfaceAttribute"}): "no_condition_required",
    # Caller-identity lookup: sts:GetCallerIdentity has no resource-level ARN.
    frozenset({"sts:GetCallerIdentity"}): "no_condition_required",
}


_BEDROCK_INVOKE_ACTIONS = {
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
}


@dataclass(frozen=True)
class LinterConfig:
    """Tunables for the linter run.

    ``run_external`` controls whether cdk-nag / cfn-nag / checkov are invoked
    via their CLI binaries if present on PATH. Default is ``True`` — the
    invariants module-internal pack always runs.
    """

    run_external: bool = True
    fail_on_medium: bool = True


def lint(
    plan: GeneratedPlan,
    *,
    cfn_template: dict[str, Any],
    config: LinterConfig | None = None,
) -> LintResult:
    """Run the full rule pack against a synthesised CFN template.

    The template is the JSON output of ``cdk synth`` against the LLM's
    ``cdk_files``. The synth step is the caller's responsibility because it
    needs a writable build dir and the ``cdk`` CLI on PATH.
    """
    cfg = config or LinterConfig()
    findings: list[LintFinding] = []
    findings.extend(_check_agent_invariants(plan, cfn_template))
    if cfg.run_external:
        findings.extend(_run_checkov_if_available(cfn_template))
        findings.extend(_run_cfn_nag_if_available(cfn_template))
    # Demote advisory off-the-shelf-scanner checks (e.g. "Lambda must be in a
    # VPC") to LOW so they're reported but don't veto an otherwise-clean plan.
    findings = _apply_advisory_downgrade(findings)
    passed = not _has_blocking_finding(findings, fail_on_medium=cfg.fail_on_medium)
    return LintResult(passed=passed, findings=findings)


def _has_blocking_finding(
    findings: Iterable[LintFinding], *, fail_on_medium: bool
) -> bool:
    for f in findings:
        if f.severity == "HIGH":
            return True
        if fail_on_medium and f.severity == "MEDIUM":
            return True
    return False


def rule_pack_hash() -> str:
    """SHA-256 of the rule-pack source.

    Hashes this file's bytes; the agent-invariant rules are inline so the file
    hash is a faithful proxy for "what gated the generation". Bumped any time
    the rule logic changes.
    """
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


# --------------------------------------------------------------------------- #
# Agent invariants (docs §3.2 — the seven rules cdk-nag/cfn-nag/checkov don't  #
# cover out of the box).                                                       #
# --------------------------------------------------------------------------- #


def _cfn_bool(value: Any) -> bool | None:
    """Normalise a CloudFormation boolean property to a Python bool.

    CFN serialises booleans as real ``bool``, or the strings ``"true"``/
    ``"false"``, or an intrinsic (``{"Ref": ...}`` / ``{"Fn::If": ...}``) whose
    runtime value is unknown at synth time. Returns ``True``/``False`` for a
    determinable value, or ``None`` when it cannot be resolved (an intrinsic).

    Why this exists: relying on Python truthiness made the string ``"false"``
    read as ``True`` (non-empty string), and an intrinsic always read as
    ``True`` — fail-OPEN for the log-CMK rotation check (it would accept a key
    whose rotation is actually off / unknown). Callers should treat ``None`` as
    "cannot verify → flag" for security-relevant settings.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v == "true":
            return True
        if v == "false":
            return False
        return None
    return None  # intrinsic dict / unexpected type → unverifiable


def _check_agent_invariants(
    plan: GeneratedPlan, tmpl: dict[str, Any]
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    raw_resources = tmpl.get("Resources", {}) or {}
    # Fail CLOSED on a malformed template: keep only well-formed dict resource
    # bodies. A non-dict body (string/list, from a hallucinated/garbled
    # template) would otherwise crash every rule's `body.get(...)` with an
    # AttributeError, taking down lint() — and an uncaught exception in a
    # security gate is a fail-OPEN risk depending on how the caller treats it.
    # Dropping malformed entries means their (absent) required resources fail
    # the presence invariants instead, which is the safe direction.
    resources = {
        name: body
        for name, body in raw_resources.items()
        if isinstance(body, dict)
    }

    findings.extend(_rule_wallet_kms_settings(resources))
    findings.extend(_rule_log_cmk_and_groups(resources))
    findings.extend(_rule_bedrock_iam_scope(resources))
    findings.extend(_rule_iam_trust_principal(resources))
    findings.extend(_rule_runtime_present(resources))
    findings.extend(_rule_wildcard_resource_exceptions(resources))
    findings.extend(_rule_cdk_files_match_requirements(plan.requirements, resources))

    return findings


def _rule_wallet_kms_settings(resources: dict[str, Any]) -> list[LintFinding]:
    """Wallet KMS = ECC_SECG_P256K1, KeyUsage=SIGN_VERIFY, Retain, no rotation."""
    out: list[LintFinding] = []
    wallets = [
        (name, body)
        for name, body in resources.items()
        if body.get("Type") == "AWS::KMS::Key"
        and "ECC_SECG_P256K1" in json.dumps(body.get("Properties", {}))
    ]
    if not wallets:
        out.append(
            LintFinding(
                severity="HIGH",
                rule_id="agent.wallet_kms.missing",
                message="no ECC_SECG_P256K1 wallet KMS key found in template",
            )
        )
        return out
    for name, body in wallets:
        props = body.get("Properties", {}) or {}
        if props.get("KeyUsage") != "SIGN_VERIFY":
            out.append(
                LintFinding(
                    severity="HIGH",
                    rule_id="agent.wallet_kms.key_usage",
                    message=(
                        f"wallet KMS {name}: KeyUsage={props.get('KeyUsage')!r}, "
                        f"expected SIGN_VERIFY"
                    ),
                    location=name,
                )
            )
        if _cfn_bool(props.get("EnableKeyRotation")) is True:
            out.append(
                LintFinding(
                    severity="HIGH",
                    rule_id="agent.wallet_kms.rotation",
                    message=(
                        f"wallet KMS {name}: rotation enabled on asymmetric key"
                    ),
                    location=name,
                )
            )
        if body.get("DeletionPolicy") != "Retain":
            out.append(
                LintFinding(
                    severity="HIGH",
                    rule_id="agent.wallet_kms.deletion_policy",
                    message=(
                        f"wallet KMS {name}: DeletionPolicy="
                        f"{body.get('DeletionPolicy')!r}, expected Retain"
                    ),
                    location=name,
                )
            )
    return out


def _kms_grants_logs_service(key_props: dict[str, Any]) -> bool:
    """True iff the KMS key's KeyPolicy grants a CloudWatch Logs service
    principal (``logs.<region>.amazonaws.com``) use of the key.

    Matches the service principal whether expressed as ``{"Service": "logs...."}``,
    a bare string, or wrapped in ``Fn::Join``. We only require the principal to
    appear in *some* statement — CDK's ``grant_encrypt_decrypt`` on the logs
    service principal produces exactly such a statement.
    """
    policy = key_props.get("KeyPolicy") or {}
    for stmt in policy.get("Statement", []) or []:
        principal = stmt.get("Principal")
        # collapse the principal to a searchable string
        blob = json.dumps(principal) if principal is not None else ""
        if "logs." in blob and ".amazonaws.com" in blob:
            return True
    return False


def _rule_log_cmk_and_groups(resources: dict[str, Any]) -> list[LintFinding]:
    """Log encryption CMK present + symmetric + rotation on + grants the Logs
    service; LogGroup uses CMK."""
    out: list[LintFinding] = []
    kms_keys = [
        (n, b) for n, b in resources.items() if b.get("Type") == "AWS::KMS::Key"
    ]
    log_keys = [
        (n, b)
        for n, b in kms_keys
        if "ECC_SECG_P256K1" not in json.dumps(b.get("Properties", {}))
    ]
    if not log_keys:
        out.append(
            LintFinding(
                severity="HIGH",
                rule_id="agent.log_cmk.missing",
                message="no symmetric KMS CMK present for log encryption",
            )
        )
    else:
        for n, b in log_keys:
            props = b.get("Properties", {})
            # Fail CLOSED: rotation must be DEFINITIVELY true. A string "false",
            # a missing key, or an unverifiable intrinsic ({"Ref": ...}) all
            # fail — _cfn_bool returns False/None for those and only True for a
            # real true. (Plain truthiness wrongly accepted "false" and any
            # intrinsic.)
            if _cfn_bool(props.get("EnableKeyRotation")) is not True:
                out.append(
                    LintFinding(
                        severity="HIGH",
                        rule_id="agent.log_cmk.rotation",
                        message=f"log CMK {n}: EnableKeyRotation must be true",
                        location=n,
                    )
                )
            # The CMK's key policy MUST grant the CloudWatch Logs service
            # principal use of the key, or LogGroup creation fails at DEPLOY
            # time with AccessDenied ("KMS key ... is not allowed to be used").
            # `cdk synth` does not catch this — only a real deploy does — so it
            # is gated here. Granting only the execution role (a common LLM
            # mistake) is NOT enough: the log group is encrypted by the Logs
            # service, not by the role.
            if not _kms_grants_logs_service(props):
                out.append(
                    LintFinding(
                        severity="HIGH",
                        rule_id="agent.log_cmk.logs_service_grant",
                        message=(
                            f"log CMK {n}: key policy does not grant the "
                            f"CloudWatch Logs service principal "
                            f"(logs.<region>.amazonaws.com) use of the key — "
                            f"LogGroup creation will fail at deploy with "
                            f"AccessDenied"
                        ),
                        location=n,
                    )
                )
    for n, b in resources.items():
        if b.get("Type") != "AWS::Logs::LogGroup":
            continue
        if "KmsKeyId" not in b.get("Properties", {}):
            out.append(
                LintFinding(
                    severity="HIGH",
                    rule_id="agent.log_group.kms",
                    message=f"log group {n}: missing KmsKeyId",
                    location=n,
                )
            )
    return out


def _rule_bedrock_iam_scope(resources: dict[str, Any]) -> list[LintFinding]:
    """Bedrock invoke statements scoped to specific foundation-model ARNs.

    Judged **per statement**, not per resource ARN. A statement is compliant
    when it pins at least one concrete ``foundation-model/<id>`` ARN (the §3.2
    invariant) and carries no bare wildcard (``*`` or ``foundation-model/*``).

    Cross-region inference profiles are the reason this is per-statement: the
    AWS-correct policy lists the ``inference-profile/<id>`` ARN *plus* the
    per-region ``foundation-model/<base-id>`` ARNs the profile routes to. The
    profile ARN itself contains no ``foundation-model/`` substring — that is
    expected and is an *additional, narrower* grant, not a violation. The gate
    is not relaxed: a real foundation-model ARN must still be present, and a
    bare wildcard is still rejected.
    """
    out: list[LintFinding] = []
    for name, body in resources.items():
        if body.get("Type") != "AWS::IAM::Policy":
            continue
        for stmt in (
            body.get("Properties", {}).get("PolicyDocument", {}).get("Statement", [])
        ):
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            # A statement is in scope if it grants a Bedrock invoke action
            # EITHER explicitly (bedrock:InvokeModel) OR via a wildcard that
            # subsumes it (`*`, `bedrock:*`, `bedrock:Invoke*`). Matching only
            # the literal action set let `bedrock:*` bypass the foundation-model
            # ARN requirement entirely.
            def _grants_bedrock_invoke(acts: list[Any]) -> bool:
                for a in acts:
                    if not isinstance(a, str):
                        continue
                    if a in _BEDROCK_INVOKE_ACTIONS:
                        return True
                    if a == "*" or a == "bedrock:*":
                        return True
                    if a.startswith("bedrock:") and a.endswith("*"):
                        # e.g. bedrock:Invoke* / bedrock:Inv* — subsumes invoke
                        prefix = a[len("bedrock:"):-1]
                        if any(
                            inv.split(":", 1)[1].startswith(prefix)
                            for inv in _BEDROCK_INVOKE_ACTIONS
                        ):
                            return True
                return False

            if not _grants_bedrock_invoke(actions):
                continue
            resources_node = stmt.get("Resource", [])
            if isinstance(resources_node, (str, dict)):
                resources_node = [resources_node]
            resolved = [_resolve_resource_string(r) for r in resources_node]

            # A bare/`foundation-model/*` wildcard is always rejected, even if
            # a concrete ARN is also present alongside it.
            for rs in resolved:
                if rs == "*" or rs.endswith("foundation-model/*"):
                    out.append(
                        LintFinding(
                            severity="HIGH",
                            rule_id="agent.bedrock.iam_wildcard",
                            message=f"policy {name}: wildcard model ARN ({rs!r})",
                            location=name,
                        )
                    )

            # The §3.2 invariant: at least one concrete foundation-model ARN.
            if not any("foundation-model/" in rs for rs in resolved):
                out.append(
                    LintFinding(
                        severity="HIGH",
                        rule_id="agent.bedrock.iam_scope",
                        message=(
                            f"policy {name}: Bedrock invoke not scoped to any "
                            f"foundation-model ARN (resources={resolved})"
                        ),
                        location=name,
                    )
                )
    return out


def _rule_iam_trust_principal(resources: dict[str, Any]) -> list[LintFinding]:
    """IAM trust policy must use a Service principal, never ``*``."""
    out: list[LintFinding] = []
    for name, body in resources.items():
        if body.get("Type") != "AWS::IAM::Role":
            continue
        for stmt in (
            body.get("Properties", {})
            .get("AssumeRolePolicyDocument", {})
            .get("Statement", [])
        ):
            principal = stmt.get("Principal")
            if principal == "*" or (
                isinstance(principal, dict) and principal.get("AWS") == "*"
            ):
                out.append(
                    LintFinding(
                        severity="HIGH",
                        rule_id="agent.iam.trust_wildcard",
                        message=f"role {name}: trust principal is wildcard",
                        location=name,
                    )
                )
    return out


def _rule_runtime_present(resources: dict[str, Any]) -> list[LintFinding]:
    """``AWS::BedrockAgentCore::Runtime`` must be present."""
    if any(
        b.get("Type") == "AWS::BedrockAgentCore::Runtime" for b in resources.values()
    ):
        return []
    return [
        LintFinding(
            severity="HIGH",
            rule_id="agent.runtime.missing",
            message="no AWS::BedrockAgentCore::Runtime resource in template",
        )
    ]


def _resource_has_wildcard(rs: str) -> bool:
    """True if a resolved resource string is a bare or partial wildcard.

    Bare ``"*"`` and partial wildcards alike (``...:log-group:*``,
    ``...:workload-identity-directory/*``) are equally un-scopeable to a
    concrete ARN, so both must be reconciled against the AWS-required-wildcard
    whitelist. (The previous rule only looked at bare ``"*"`` and silently
    ignored partial wildcards — exactly the statements cdk-nag's IAM5 flags.)
    """
    return rs == "*" or "*" in rs


def _action_has_wildcard(actions: list[Any]) -> bool:
    """True if any action is a wildcard — bare ``"*"``, a service-wide
    ``"s3:*"``, or any action string containing ``*`` (``"s3:Get*"``).

    A named-prefix resource ARN (``table/cache-*``) is only a least-privilege
    scope when paired with *specific* actions. Pairing it with a wildcard
    action (``"*"``, ``"iam:*"``, ``"s3:Delete*"``) re-opens the grant across
    every matching operation, so such a statement must NOT qualify for the
    named-prefix allow-path — it has to be judged on its action set instead.
    """
    for a in actions:
        if isinstance(a, str) and "*" in a:
            return True
    return False


def _is_named_prefix_wildcard(rs: str) -> bool:
    """True if ``rs`` is a concrete-service ARN scoped to a NAMED resource.

    AWS mints some resource ARNs with a value the IaC author cannot know at
    synth time — Secrets Manager appends a random 6-char suffix
    (``secret:api-key-AbCdEf``), object keys are open-ended (``bucket/trades/*``)
    — and resource names are often only known at deploy. The AWS-recommended
    least-privilege scope is then a NAME/path prefix wildcard. These are
    materially tighter than a bare ``*`` (they pin service, account, region, and
    a concrete resource name) and are the only correct option, so they count as
    scoped:
        arn:...:secret:api-key-*            (secret name prefix)
        arn:...:table/cache-*               (table name prefix)
        arn:...:s3:::bucket/trades/*        (object-key prefix under a named bucket)
        arn:...:table/orders/index/*        (sub-resource under a named table)
    A *type* wildcard — where the ``*`` sits directly after the resource TYPE
    with no instance name — must NOT count:
        arn:...:secret:*    arn:...:table/*    arn:...:*    *

    Discriminator: take the resource portion (after the 5th ``:``), drop the
    trailing ``*``, and require a non-empty resource-NAME segment before the
    wildcard. Concretely: the segment between the resource-TYPE delimiter and
    the ``*`` must be non-empty. The type delimiter is the first ``/`` or ``:``
    in the resource portion; everything after it up to the ``*`` must contain at
    least one real character.
    """
    if not rs.startswith("arn:") or not rs.endswith("*"):
        return False
    parts = rs.split(":", 5)
    if len(parts) < 6:  # arn:partition:service:region:account:resource
        return False
    service = parts[2]
    resource = parts[5][:-1]  # resource portion, trailing '*' dropped
    if not resource:
        return False  # arn:...:*  → service-wide wildcard

    # S3 object ARNs have NO type segment: arn:aws:s3:::BUCKET/KEY. The wildcard
    # must scope an object KEY under a *named bucket* — i.e. there must be a '/'
    # (the bucket/key delimiter) with a non-empty bucket name before it.
    #   'bucket/*'        → scoped (all objects in a named bucket)   ✓
    #   'bucket/prefix/*' → scoped (key prefix under a named bucket) ✓
    #   'prod*'           → NOT scoped: a bare bucket-NAME prefix that fans out
    #                       across every bucket starting 'prod'      ✗
    if service == "s3":
        slash = resource.find("/")
        if slash == -1:
            return False  # 'prod*' — bucket-name prefix, cross-bucket wildcard
        return slash > 0  # non-empty bucket name before the key delimiter

    # Other services use 'type/instance' or 'type:instance'. The wildcard must
    # come AFTER the type delimiter AND after a non-empty instance segment — it
    # scopes a sub-resource/path under a NAMED instance, not a name prefix that
    # fans across instances:
    #   'table/cache-*'        → 'table' + '/' + 'cache-' → wildcard extends a
    #                            concrete table name prefix. Secrets-Manager-
    #                            style (random suffix) and CDK-named resources
    #                            legitimately need this.                  ✓
    #   'table/orders/index/*' → sub-resource under named table          ✓
    #   'table/*'              → type wildcard, no instance name          ✗
    #   'log-group:/aws/...*'  → ':' delimiter, named log group prefix    ✓
    slash, colon = resource.find("/"), resource.find(":")
    seps = [i for i in (slash, colon) if i != -1]
    if not seps:
        return False  # no type delimiter → 'something*' is a bare type/name prefix
    name_part = resource[min(seps) + 1:]
    return len(name_part) > 0


def _classify_wildcard_statement(
    stmt: dict[str, Any], name: str
) -> LintFinding | None:
    """Decide whether one IAM statement's wildcard resource is allowed.

    Single source of truth shared by ``_rule_wildcard_resource_exceptions``
    (template scan) and ``reconcile_cdk_nag_findings`` (cdk-nag IAM5 hits):
    an action set in ``_AWS_REQUIRED_WILDCARDS`` is an AWS-required wildcard
    (allowed — returns None, unless it needs a Condition and lacks one);
    anything else with a wildcard resource is a real HIGH finding.

    Returns the offending ``LintFinding`` or ``None`` if the statement is fine.
    Assumes the caller has already confirmed the statement has a Bedrock-invoke-
    irrelevant wildcard resource; this only judges the action set.

    Two independent ways a wildcard statement is allowed:
      1. Its action set is an AWS-required wildcard (``_AWS_REQUIRED_WILDCARDS``)
         where AWS supports no resource-level ARN at all (xray/ecr/logs/...).
      2. EVERY one of its wildcard resources is a resource-NAME prefix wildcard
         (``secret:api-key-*``, ``table/cache-*``) — the AWS-recommended scope
         for ARNs whose name/suffix is only known at deploy time. A *type*
         wildcard (``secret:*``) or bare ``*`` does NOT qualify.
    """
    resources_node = stmt.get("Resource", [])
    if isinstance(resources_node, (str, dict)):
        resources_node = [resources_node]
    wildcard_resources = [
        _resolve_resource_string(r)
        for r in resources_node
        if _resource_has_wildcard(_resolve_resource_string(r))
    ]

    actions = stmt.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]

    # Allow-path 2: all wildcard resources are named-prefix wildcards
    # (secret:api-key-*, table/cache-*) — BUT only when the actions are
    # specific. A wildcard action (*, iam:*, s3:Delete*) paired with a
    # name-prefix resource still grants broad operations across every matching
    # resource, so it must be judged on its action set, not waved through on
    # resource shape alone. (Without this guard, `Action:"*"` on `table/cache-*`
    # was silently absorbed — a real least-privilege bypass.)
    if (
        wildcard_resources
        and not _action_has_wildcard(actions)
        and all(_is_named_prefix_wildcard(rs) for rs in wildcard_resources)
    ):
        return None

    action_set = frozenset(actions)
    expectation = _AWS_REQUIRED_WILDCARDS.get(action_set)
    if expectation is None:
        return LintFinding(
            severity="HIGH",
            rule_id="agent.iam.wildcard_resource",
            message=(
                f"policy {name}: wildcard Resource with non-exempt "
                f"actions {sorted(actions)}"
            ),
            location=name,
        )
    if expectation == "needs_condition" and "Condition" not in stmt:
        return LintFinding(
            severity="HIGH",
            rule_id="agent.iam.wildcard_missing_condition",
            message=(
                f"policy {name}: wildcard Resource with actions "
                f"{sorted(actions)} requires a Condition"
            ),
            location=name,
        )
    return None


def _rule_wildcard_resource_exceptions(
    resources: dict[str, Any],
) -> list[LintFinding]:
    """Wildcard ``Resource`` (bare or partial) only for AWS-documented exceptions."""
    out: list[LintFinding] = []
    for name, body in resources.items():
        if not isinstance(body, dict) or body.get("Type") != "AWS::IAM::Policy":
            continue
        doc = body.get("Properties", {}).get("PolicyDocument", {})
        if not isinstance(doc, dict):
            continue
        statements = doc.get("Statement", [])
        # CFN allows a single statement object instead of a list.
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            continue
        for stmt in statements:
            if not isinstance(stmt, dict):
                continue  # malformed statement — skip, don't crash
            resources_node = stmt.get("Resource", [])
            if isinstance(resources_node, (str, dict)):
                resources_node = [resources_node]
            # A statement is judged once: if any of its resources is a wildcard
            # and the action set isn't whitelisted, it's a finding. Dedup so a
            # statement with several wildcard ARNs isn't reported repeatedly.
            if not any(
                _resource_has_wildcard(_resolve_resource_string(r))
                for r in resources_node
            ):
                continue
            finding = _classify_wildcard_statement(stmt, name)
            if finding is not None:
                out.append(finding)
    return out


def reconcile_cdk_nag_findings(
    cdk_nag_findings: list[dict[str, Any]],
    cfn_template: dict[str, Any],
) -> list[dict[str, Any]]:
    """Drop cdk-nag ``AwsSolutions-IAM5`` hits that the SDK whitelist absorbs.

    cdk-nag flags every wildcard IAM resource, including the AWS-required
    wildcards (xray/ecr/PutMetricData/logs/agentcore-token) that the AgentCore
    L2 construct emits unavoidably. Those same action sets are whitelisted in
    ``_AWS_REQUIRED_WILDCARDS`` and accepted by
    ``_rule_wildcard_resource_exceptions``. To keep one source of truth, an
    IAM5 finding is dropped iff EVERY wildcard IAM statement in the template is
    judged clean by ``_classify_wildcard_statement``; if any statement carries
    a non-whitelisted wildcard (e.g. an LLM-authored ``s3:*`` on ``Resource:*``)
    the IAM5 finding is kept.

    Non-IAM5 cdk-nag findings pass through untouched — only IAM5 overlaps the
    SDK wildcard rule, so only it is reconciled.

    ``cdk_nag_findings`` are the serialised finding dicts the driver parses from
    the synth log. Returns the filtered list in the same dict shape.
    """
    resources = cfn_template.get("Resources", {}) or {}
    # Compute the real wildcard verdicts once for the whole template.
    real_wildcard_findings = _rule_wildcard_resource_exceptions(resources)
    template_has_unexempt_wildcard = len(real_wildcard_findings) > 0

    kept: list[dict[str, Any]] = []
    for f in cdk_nag_findings:
        rule_id = f.get("rule_id", "")
        is_iam5 = rule_id == "cdk-nag.AwsSolutions-IAM5" or rule_id.endswith(
            "AwsSolutions-IAM5"
        )
        if is_iam5 and not template_has_unexempt_wildcard:
            # Every wildcard statement in the template is an AWS-required one;
            # this IAM5 hit is a known-legitimate wildcard. Absorb it.
            continue
        kept.append(f)
    return kept


def _rule_cdk_files_match_requirements(
    requirements: AgentInfraRequirements, resources: dict[str, Any]
) -> list[LintFinding]:
    """Every kind in ``requirements.services`` must produce at least one CFN resource.

    Catches the "LLM declared X in requirements but emitted CDK only for Y"
    drift. Mapping is conservative — a kind passes if any resource of the
    matching CFN type is present. Tier-1 kinds (runtime / wallet / log group /
    IAM role / Bedrock policy) are checked elsewhere; this rule covers the
    rest.
    """
    out: list[LintFinding] = []
    cfn_type_by_kind: dict[ServiceKind, tuple[str, ...]] = {
        ServiceKind.AGENTCORE_RUNTIME: ("AWS::BedrockAgentCore::Runtime",),
        ServiceKind.WALLET_KMS: ("AWS::KMS::Key",),
        ServiceKind.CLOUDWATCH_LOGS: ("AWS::Logs::LogGroup",),
        ServiceKind.LAMBDA: ("AWS::Lambda::Function",),
        ServiceKind.API_GATEWAY: (
            "AWS::ApiGateway::RestApi",
            "AWS::ApiGatewayV2::Api",
        ),
        ServiceKind.DYNAMODB: ("AWS::DynamoDB::Table",),
        ServiceKind.EVENTBRIDGE: (
            "AWS::Events::Rule",
            "AWS::Scheduler::Schedule",
        ),
        ServiceKind.STEP_FUNCTIONS: ("AWS::StepFunctions::StateMachine",),
        ServiceKind.S3: ("AWS::S3::Bucket",),
        ServiceKind.SECRETS_MANAGER: ("AWS::SecretsManager::Secret",),
        ServiceKind.OPENSEARCH_SERVERLESS: (
            "AWS::OpenSearchServerless::Collection",
        ),
        ServiceKind.EGRESS_VPC: ("AWS::EC2::VPC",),
    }
    present_types = {b.get("Type") for b in resources.values()}
    for spec in requirements.services:
        types = cfn_type_by_kind.get(spec.kind)
        if not types:
            continue
        # access_mode="reference" means the agent uses an externally-owned
        # resource it did NOT create (e.g. reads a pre-existing Secrets Manager
        # secret or DynamoDB table). The CDK then provisions only the IAM grant,
        # not the resource, so requiring a matching CFN resource here would be
        # wrong. Only "create" services must render their resource.
        if getattr(spec, "access_mode", "create") == "reference":
            continue
        if not any(t in present_types for t in types):
            out.append(
                LintFinding(
                    severity="HIGH",
                    rule_id="agent.requirements.cdk_mismatch",
                    message=(
                        f"requirements declares {spec.kind.value} (access_mode="
                        f"create) but no matching resource in cdk_files: "
                        f"expected one of {list(types)}"
                    ),
                )
            )
    return out


# --------------------------------------------------------------------------- #
# External scanners — invoked only if their CLI is on PATH.                   #
# --------------------------------------------------------------------------- #


def _run_checkov_if_available(tmpl: dict[str, Any]) -> list[LintFinding]:
    if shutil.which("checkov") is None:
        return []
    import tempfile

    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False
    ) as f:
        json.dump(tmpl, f)
        tmpl_path = Path(f.name)
    try:
        proc = subprocess.run(
            [
                "checkov",
                "-f",
                str(tmpl_path),
                "--framework",
                "cloudformation",
                "-o",
                "json",
                "--quiet",
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
    finally:
        tmpl_path.unlink(missing_ok=True)
    if not proc.stdout.strip():
        return []
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        report = json.loads(proc.stdout.split("\n\n")[0])
    items = report if isinstance(report, list) else [report]
    out: list[LintFinding] = []
    for r in items:
        for fc in r.get("results", {}).get("failed_checks", []) or []:
            sev = (fc.get("severity") or "MEDIUM").upper()
            if sev not in {"HIGH", "MEDIUM", "LOW"}:
                sev = "MEDIUM"
            out.append(
                LintFinding(
                    severity=sev,  # type: ignore[arg-type]
                    rule_id=f"checkov.{fc.get('check_id')}",
                    message=str(fc.get("check_name") or "checkov failure"),
                    location=fc.get("resource"),
                )
            )
    return out


_CFN_NAG_DOCKER_IMAGE = "stelligent/cfn_nag"


def _cfn_nag_command(tmpl_path: Path) -> list[str] | None:
    """Return the argv to run cfn-nag, or None if no runner is available.

    Prefers the native ``cfn_nag_scan`` CLI when present (its ``--input-path``
    form), and falls back to the pinned Docker image (whose entrypoint is the
    ``cfn_nag`` CLI that takes a positional template path). The Docker route is
    the same one doc 12 §3.2 implies by "BNB-side container, pinned versions"
    and sidesteps host Ruby-version drift.
    """
    if shutil.which("cfn_nag_scan") is not None:
        return [
            "cfn_nag_scan",
            "--input-path",
            str(tmpl_path),
            "--output-format",
            "json",
        ]
    if shutil.which("docker") is not None:
        # Mount the template's directory read-only; the container reads it by
        # its basename under /tmpl.
        return [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            f"{tmpl_path.parent}:/tmpl:ro",
            _CFN_NAG_DOCKER_IMAGE,
            "--output-format",
            "json",
            f"/tmpl/{tmpl_path.name}",
        ]
    return None


def _run_cfn_nag_if_available(tmpl: dict[str, Any]) -> list[LintFinding]:
    import tempfile

    # The Docker fallback mounts the parent dir, so write into a fresh temp
    # directory rather than the shared system temp root.
    tmp_dir = Path(tempfile.mkdtemp(prefix="cfn-nag-"))
    tmpl_path = tmp_dir / "template.json"
    tmpl_path.write_text(json.dumps(tmpl))

    cmd = _cfn_nag_command(tmpl_path)
    if cmd is None:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return []
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    if not proc.stdout.strip():
        return []
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    # Logical names of wallet KMS keys (asymmetric ECC_SECG_P256K1 signing keys).
    # The SDK invariant `_rule_wallet_kms_settings` OWNS these keys and mandates
    # key rotation OFF (you cannot rotate an asymmetric signing key without
    # changing the public key / on-chain identity). cfn-nag's F19 ("rotation
    # should not be false") does not know it's a signing key and fires anyway —
    # the same false-positive shape as cdk-nag IAM5 on AWS-required wildcards.
    # We reconcile it here against the same single source of truth: F19 on a
    # wallet KMS key is absorbed; F19 on any other key (e.g. a log CMK that
    # really should rotate) stays.
    resources = tmpl.get("Resources", {}) or {}
    wallet_kms_ids = {
        name
        for name, body in resources.items()
        if body.get("Type") == "AWS::KMS::Key"
        and "ECC_SECG_P256K1" in json.dumps(body.get("Properties", {}))
    }
    # IAM policies whose wildcard statements are ALL AWS-required wildcards
    # (xray / logs / cloudwatch:PutMetricData / ecr:GetAuthorizationToken /
    # agentcore-token — the AgentCore L2 construct's unavoidable set). cfn-nag's
    # W12 ("IAM policy should not allow * resource") fires on exactly the same
    # wildcards cdk-nag IAM5 does; IAM5 is already reconciled against
    # _AWS_REQUIRED_WILDCARDS (reconcile_cdk_nag_findings), so W12 must use the
    # same single source of truth or the two scanners disagree on one wildcard.
    clean_policy_ids = {
        name
        for name, body in resources.items()
        if body.get("Type") == "AWS::IAM::Policy"
        and not _rule_wildcard_resource_exceptions({name: body})
    }

    out: list[LintFinding] = []
    items = report if isinstance(report, list) else [report]
    for entry in items:
        violations = (
            entry.get("file_results", {})
            .get("violations", [])
        ) or entry.get("violations", []) or []
        for v in violations:
            rule = v.get("id")
            ids = v.get("logical_resource_ids") or []
            location = ",".join(ids) if ids else None
            # F19 (KMS rotation) on a wallet signing key is an SDK-mandated
            # setting, not a finding. Absorb iff EVERY named resource is a
            # wallet KMS key.
            if rule == "F19" and ids and all(i in wallet_kms_ids for i in ids):
                continue
            # W12 (IAM * resource) on a policy whose every wildcard statement is
            # an AWS-required wildcard — same reconciliation as cdk-nag IAM5.
            if rule == "W12" and ids and all(i in clean_policy_ids for i in ids):
                continue
            severity = "HIGH" if v.get("type") == "FAIL" else "MEDIUM"
            out.append(
                LintFinding(
                    severity=severity,  # type: ignore[arg-type]
                    rule_id=f"cfn-nag.{rule}",
                    message=str(v.get("message") or "cfn-nag finding"),
                    location=location,
                )
            )
    return out


# --------------------------------------------------------------------------- #
# CFN-resolution helper (shared with run_eval).                                #
# --------------------------------------------------------------------------- #


def _getatt_str(val: Any) -> str:
    """Render an Fn::GetAtt value, which may be a 2-element list or a
    dotted string. A bare string is returned as-is (NOT char-joined)."""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        return ".".join(str(x) for x in val)
    return "<?>"


def _resolve_resource_string(node: Any) -> str:
    """Best-effort: collapse Fn::Join-of-ARN into a single string for matching.

    Tolerant of malformed intrinsics from a hallucinated/garbled template — a
    bad shape degrades to a safe placeholder rather than raising (an uncaught
    exception in a security gate is a fail-open risk).
    """
    if isinstance(node, str):
        return node
    if isinstance(node, dict):
        if "Fn::Join" in node:
            join = node["Fn::Join"]
            # Well-formed is a 2-element [sep, parts]; anything else is
            # malformed — don't crash, fall through to the json.dumps tail.
            if isinstance(join, list) and len(join) == 2:
                sep, parts = join
                if not isinstance(sep, str):
                    sep = ""
                if not isinstance(parts, list):
                    parts = [parts]
                resolved: list[str] = []
                for p in parts:
                    if isinstance(p, str):
                        resolved.append(p)
                    elif isinstance(p, dict) and "Ref" in p:
                        resolved.append(f"<{p['Ref']}>")
                    elif isinstance(p, dict) and "Fn::GetAtt" in p:
                        resolved.append(f"<{_getatt_str(p['Fn::GetAtt'])}>")
                    else:
                        resolved.append("<?>")
                return sep.join(resolved)
        if "Fn::GetAtt" in node:
            return f"<{_getatt_str(node['Fn::GetAtt'])}>"
        if "Ref" in node:
            return f"<{node['Ref']}>"
    return json.dumps(node)


def write_cdk_files(files: list[CdkFileSource], dest: Path) -> None:
    """Materialise ``GeneratedPlan.cdk_files`` to disk under ``dest``."""
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for f in files:
        target = (dest / f.path).resolve()
        target.relative_to(dest)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f.content)


__all__ = [
    "RULE_PACK_VERSION",
    "LinterConfig",
    "lint",
    "reconcile_cdk_nag_findings",
    "rule_pack_hash",
    "write_cdk_files",
]

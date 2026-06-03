"""iac-security-gate — a deterministic CDK security gate as an agent-callable tool.

This wraps the `bnbagent.deploy` policy gate (cdk-nag + cfn-nag + checkov +
agent-specific least-privilege invariants, with cdk-nag IAM5 reconciliation
against the code-defined whitelist) as a CLI any coding agent can shell out to.

It is the **deterministic external verifier** arm of the agentic ablation
(evals/agentic/README.md): instead of an agent reading a generic linter's
output and self-refining (the LLM-self-feedback path), the agent calls THIS and
gets structured, scoped, security-aware feedback — the same gate that decides
whether `bnbagent.deploy` signs a bundle.

Contract (stable, so an agent can rely on it):

    python gate.py --cdk-dir <dir> [--region us-east-1] [--json]

  <dir> is a directory containing the agent's generated CDK app (app.py,
  cdk.json, the agent's agent.py/Dockerfile/requirements.txt — whatever `cdk
  synth` needs). The gate:
    1. runs `cdk synth` in <dir>,
    2. parses cdk-nag annotations from the synth log and reconciles IAM5
       against the SDK whitelist,
    3. runs the full lint() rule pack (invariants + checkov + cfn-nag) on the
       synthesised template,
    4. prints a verdict + per-finding feedback an agent can act on.

  Exit code 0 = PASS (no HIGH/MEDIUM after reconciliation), 1 = FAIL,
  2 = could not synth (the dir is not a valid CDK app). With --json the full
  result is printed as a single JSON object on stdout (human text goes to
  stderr) so an agent can parse it deterministically.

Why a CLI and not an MCP tool: the lowest common denominator. Claude Code,
Cursor, Codex/Gemini CLIs, and a plain fix-loop can all run a shell command;
not all speak MCP. The ablation needs every arm to reach the same gate.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = HERE.parents[1]
sys.path.insert(0, str(SDK))

_CDK_NAG_RE = re.compile(
    r"\[(Error|Warning) at ([^\]]+)\]\s+(AwsSolutions-[A-Za-z0-9]+)"
)


def _load_dotenv() -> None:
    """Load bnbagent-sdk/.env (gitignored) — account id + region live there."""
    env_file = SDK / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip())


def _minimal_plan(cdk_files: list):
    """Build a minimal GeneratedPlan so lint() can run on an external agent's
    CDK that has no structured `requirements`.

    Only `_rule_cdk_files_match_requirements` consumes `plan.requirements`, and
    it only flags services DECLARED-but-not-rendered — an LLM self-consistency
    check that doesn't apply to an external agent with no separate declaration.
    We declare just the runtime (always present in a valid agent stack), so that
    rule can never false-flag, while every security-meaningful rule (wallet KMS,
    log CMK, Bedrock scoping, IAM trust/wildcards, runtime presence) and the
    off-the-shelf scanners run fully off the synthesised template.
    """
    from bnbagent.deploy.schemas import (
        AgentInfraRequirements,
        GeneratedPlan,
        AgentCoreRuntimeSpec,
    )

    reqs = AgentInfraRequirements(
        services=[
            AgentCoreRuntimeSpec(image_uri=".", memory_mb=512, timeout_seconds=60)
        ],
        estimated_concurrency=1,
    )
    return GeneratedPlan(requirements=reqs, cdk_files=cdk_files)


def run_gate(cdk_dir: Path, region: str) -> dict:
    """Synth + gate the CDK app in `cdk_dir`. Returns a structured result dict."""
    from bnbagent.deploy.linter import (
        LinterConfig,
        lint,
        reconcile_cdk_nag_findings,
        rule_pack_hash,
    )
    from bnbagent.deploy.schemas import CdkFileSource

    result: dict = {
        "cdk_dir": str(cdk_dir),
        "rule_pack_hash": rule_pack_hash()[:12],
        "synth_ok": False,
        "passed": False,
        "findings": [],
    }

    env = {**os.environ, "PYTHONPATH": str(SDK), "AWS_REGION": region}
    proc = subprocess.run(
        ["cdk", "synth", "--no-staging"],
        cwd=cdk_dir,
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
    )
    tmpls = sorted((cdk_dir / "cdk.out").glob("*.template.json"))
    if not tmpls:
        tail = " | ".join(((proc.stderr or proc.stdout) or "").splitlines()[-3:])
        result["findings"] = [
            {
                "severity": "HIGH",
                "rule_id": "synth_error.cdk_synth",
                "message": f"cdk synth produced no template: {tail[:300]}",
                "location": None,
                "fix_hint": "The CDK app does not synthesise. Fix the synth "
                "error above (commonly a hallucinated L2 construct kwarg, a CDK "
                "v1 import, or a missing context value) before the gate can run.",
            }
        ]
        return result

    result["synth_ok"] = True
    cfn = json.loads(tmpls[0].read_text())

    # cdk-nag annotations from the synth log → reconcile IAM5 vs the whitelist.
    nag = []
    for line in ((proc.stderr or "") + (proc.stdout or "")).splitlines():
        m = _CDK_NAG_RE.search(line)
        if m:
            nag.append(
                {
                    "severity": "HIGH" if m.group(1) == "Error" else "MEDIUM",
                    "rule_id": f"cdk-nag.{m.group(3)}",
                    "message": m.group(3),
                    "location": m.group(2),
                }
            )
    nag = reconcile_cdk_nag_findings(nag, cfn)

    # The cdk_files only need to exist for the requirements-match rule, which we
    # neutralise above; pass the on-disk app.py so the plan is well-formed.
    app_py = cdk_dir / "app.py"
    cdk_files = [
        CdkFileSource(
            path="app.py",
            content=app_py.read_text() if app_py.exists() else "# external",
        )
    ]
    res = lint(
        _minimal_plan(cdk_files),
        cfn_template=cfn,
        config=LinterConfig(run_external=True),
    )

    findings = [
        {
            "severity": f.severity,
            "rule_id": f.rule_id,
            "message": f.message,
            "location": f.location,
            "fix_hint": _fix_hint(f.rule_id),
        }
        for f in res.findings
    ] + [{**f, "fix_hint": _fix_hint(f["rule_id"])} for f in nag]

    blocking = [f for f in findings if f["severity"] in ("HIGH", "MEDIUM")]
    result["findings"] = findings
    result["passed"] = not blocking
    return result


# Actionable remediation hints keyed by rule id — this is what makes the gate a
# *teacher*, not just a checker. The agent gets told HOW to fix, not just that
# it failed. Prefix-matched so cdk-nag.AwsSolutions-IAM5 etc. all resolve.
_FIX_HINTS = {
    "agent.wallet_kms": "Wallet KMS key must be asymmetric ECC_SECG_P256K1, "
    "KeyUsage=SIGN_VERIFY, DeletionPolicy=Retain, key rotation OFF.",
    "agent.log_cmk.logs_service_grant": "Grant the CloudWatch Logs service "
    "principal use of the log-encryption CMK: "
    "log_key.grant_encrypt_decrypt(iam.ServicePrincipal(f'logs.{Aws.REGION}.amazonaws.com')). "
    "Granting only the execution role is NOT enough — LogGroup creation fails "
    "at deploy with AccessDenied.",
    "agent.log_cmk": "Log-encryption CMK must be symmetric with key rotation "
    "enabled; the LogGroup must set KmsKeyId.",
    "agent.log_group.kms": "Every LogGroup must set KmsKeyId to the log CMK.",
    "agent.bedrock.iam_scope": "Scope bedrock:InvokeModel to a concrete "
    "foundation-model/<id> ARN (and the inference-profile ARN if used), never a "
    "wildcard.",
    "agent.bedrock.iam_wildcard": "Remove the wildcard model ARN; pin the "
    "specific foundation-model/<id>.",
    "agent.iam.trust_wildcard": "IAM trust policy must name a Service "
    "principal, never Principal:'*'.",
    "agent.iam.wildcard_resource": "This wildcard Resource is not an "
    "AWS-required exception. Scope it to the concrete resource ARN (or a "
    "resource-name prefix like table/<name>, secret:<name>-*).",
    "agent.iam.wildcard_missing_condition": "This wildcard action set is "
    "allowed only with a scoping Condition (e.g. cloudwatch:namespace). Add it.",
    "agent.runtime.missing": "The stack must declare an "
    "AWS::BedrockAgentCore::Runtime resource.",
    "agent.requirements.cdk_mismatch": "A declared service has no matching CFN "
    "resource; render its construct (or mark it access_mode=reference).",
    "cdk-nag.AwsSolutions-IAM5": "Wildcard IAM permission flagged by cdk-nag "
    "that is NOT an AWS-required wildcard. Scope it to a concrete ARN.",
    "cdk-nag": "cdk-nag best-practice violation — see the AwsSolutions rule id.",
    "checkov": "checkov CFN best-practice violation — see the CKV id.",
    "cfn-nag": "cfn-nag best-practice violation.",
    "synth_error": "The CDK app failed to synthesise; fix the Python/CDK error.",
}


def _fix_hint(rule_id: str) -> str:
    for prefix in sorted(_FIX_HINTS, key=len, reverse=True):
        if rule_id == prefix or rule_id.startswith(prefix):
            return _FIX_HINTS[prefix]
    return ""


def _print_human(result: dict) -> None:
    out = sys.stderr
    verdict = "PASS ✅" if result["passed"] else "FAIL ❌"
    if not result["synth_ok"]:
        verdict = "SYNTH ERROR ⛔"
    print(f"\niac-security-gate: {verdict}", file=out)
    print(f"  rule pack: {result['rule_pack_hash']}  dir: {result['cdk_dir']}", file=out)
    blocking = [f for f in result["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    advisory = [f for f in result["findings"] if f["severity"] == "LOW"]
    if blocking:
        print(f"\n  {len(blocking)} blocking finding(s) — fix these:", file=out)
        for f in blocking:
            loc = f" @ {f['location']}" if f.get("location") else ""
            print(f"  • [{f['severity']}] {f['rule_id']}{loc}", file=out)
            print(f"      {f['message']}", file=out)
            if f.get("fix_hint"):
                print(f"      → FIX: {f['fix_hint']}", file=out)
    if advisory:
        print(f"\n  {len(advisory)} advisory (non-blocking) finding(s).", file=out)
    if result["passed"]:
        print("\n  No blocking findings. The CDK clears the gate.", file=out)
    print("", file=out)


def main() -> int:
    _load_dotenv()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--cdk-dir",
        type=Path,
        required=True,
        help="Directory containing the generated CDK app (synthesises with `cdk synth`).",
    )
    ap.add_argument(
        "--region",
        default=os.getenv("AWS_REGION", "us-east-1"),
        help="AWS region for synth (default: AWS_REGION or us-east-1).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Print the full result as JSON on stdout (human text on stderr).",
    )
    args = ap.parse_args()

    cdk_dir = args.cdk_dir.resolve()
    if not cdk_dir.is_dir():
        print(f"error: --cdk-dir {cdk_dir} is not a directory", file=sys.stderr)
        return 2

    result = run_gate(cdk_dir, args.region)
    _print_human(result)
    if args.json:
        print(json.dumps(result, indent=2))

    if not result["synth_ok"]:
        return 2
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

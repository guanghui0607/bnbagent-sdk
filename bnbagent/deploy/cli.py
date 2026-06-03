"""Command-line interface for the deploy slice.

Usage:

    bnbagent deploy plan    --artefact <ref> --build-dir <dir>
                            --planner-endpoint <url> --manifest <path>
    bnbagent deploy apply   --build-dir <dir> [--aws-profile P] [--aws-region R]
    bnbagent deploy destroy --build-dir <dir> [--aws-profile P] [--aws-region R]

Artefact references:
    image:<uri>                # docker image already in ECR
    decl:<path/to/file.json>   # declarative agent spec
    <path/to/source_dir>       # any other path is treated as a source directory

Manifest file (JSON) ships trusted keys and the SDK-allowed rule-pack hashes:

    {
      "trusted_keys":             {"<key-id>": "<ed25519 public key, hex>"},
      "allowed_rule_pack_hashes": ["<sha256 hex>", ...]
    }
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .applier import ApplyResult, CdkApplier, CdkError
from .artefact import AgentArtefact
from .schemas import AgentInfraRequirements
from .planner_client import (
    DeploymentPlannerClient,
    PlannerClientConfig,
    PlannerClientError,
)
from .verifier import BundleVerificationError


# --------------------------------------------------------------------------- #
# argparse construction                                                        #
# --------------------------------------------------------------------------- #


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bnbagent",
        description="BNBAgent SDK command-line interface.",
    )
    sub = parser.add_subparsers(dest="group", required=True)

    deploy = sub.add_parser("deploy", help="LLM-assisted deployment commands")
    deploy_sub = deploy.add_subparsers(dest="command", required=True)

    plan = deploy_sub.add_parser(
        "plan",
        help="Submit artefact to the BNB planner; verify and write CDK app.",
    )
    plan.add_argument("--artefact", required=True, help="Artefact reference")
    plan.add_argument(
        "--build-dir",
        required=True,
        type=Path,
        help="Where to write the rendered CDK app",
    )
    plan.add_argument(
        "--planner-endpoint",
        required=True,
        help="URL of the BNB plan-as-a-service endpoint",
    )
    plan.add_argument(
        "--manifest",
        required=True,
        type=Path,
        help="Path to SDK manifest JSON (trusted keys + rule-pack hashes)",
    )
    plan.add_argument(
        "--auth-header",
        default=None,
        help="Optional Authorization header value",
    )
    plan.add_argument(
        "--sigv4-region",
        default=None,
        help=(
            "If set, SigV4-sign the POST for service `lambda` in this region "
            "using the dev's default boto3 credentials. Required when the "
            "planner is a Lambda Function URL with AuthType=AWS_IAM."
        ),
    )
    plan.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="HTTP timeout in seconds (default: 60)",
    )
    plan.add_argument(
        "--format",
        choices=("cloudformation", "cdk"),
        default="cloudformation",
        help=(
            "Build-dir layout. 'cloudformation' (default) surfaces a "
            "synthesised CFN template + deploy.sh and hides the CDK source "
            "under .cdk-internal/; 'cdk' leaves the rendered CDK Python "
            "visible at the top level for devs who prefer the cdk CLI."
        ),
    )

    apply_p = deploy_sub.add_parser(
        "apply",
        help="Run cdk synth + cdk deploy from a previously planned build dir.",
    )
    apply_p.add_argument("--build-dir", required=True, type=Path)
    apply_p.add_argument("--aws-profile", default=None)
    apply_p.add_argument("--aws-region", default=None)

    destroy_p = deploy_sub.add_parser(
        "destroy",
        help="Run cdk destroy from a previously planned build dir.",
    )
    destroy_p.add_argument("--build-dir", required=True, type=Path)
    destroy_p.add_argument("--aws-profile", default=None)
    destroy_p.add_argument("--aws-region", default=None)

    return parser


# --------------------------------------------------------------------------- #
# Subcommand handlers                                                          #
# --------------------------------------------------------------------------- #


def _cmd_plan(args: argparse.Namespace) -> int:
    artefact = _build_artefact(args.artefact)
    source_files = _materialise_source_files(args.artefact, artefact)
    config = _planner_config_from_manifest(
        manifest_path=args.manifest,
        endpoint_url=args.planner_endpoint,
        auth_header=args.auth_header,
        timeout=args.timeout,
        sigv4_region=getattr(args, "sigv4_region", None),
    )
    client = DeploymentPlannerClient(config)
    print(f"[plan] artefact kind={artefact.kind.value} "
          f"sha256={artefact.content_sha256[:12]}…")
    print(f"[plan] requesting plan from {config.endpoint_url}")
    result = client.request_plan(
        artefact,
        build_dir=args.build_dir,
        source_files=source_files,
    )
    plan = result.plan
    print(f"[plan] bundle verified")
    print(f"[plan]   rule pack: {plan.rule_pack_hash[:12]}… "
          f"(version {plan.rule_pack_version})")
    print(f"[plan]   generator: {plan.model_id} "
          f"prompt {plan.prompt_version}")
    print(f"[plan]   moderation: {plan.moderation_record_id}")
    print(f"[plan]   fix-loop retries: {len(plan.fix_loop_history)}")
    print(f"[plan]   lint findings: {len(plan.lint_result.findings)}")
    print(f"[plan]   files written: {len(plan.cdk_files)} → {result.build_dir}")
    metadata_path = result.build_dir / ".bnbagent-plan.json"
    metadata_path.write_text(plan.model_dump_json(indent=2))
    print(f"[plan]   plan metadata: {metadata_path.name}")
    inferred_path = result.build_dir / "agent.inferred.json"
    inferred_path.write_text(plan.requirements.model_dump_json(indent=2))
    print(f"[plan]   inferred infra: {inferred_path.name} (review before apply)")
    _print_inferred_summary(plan.requirements)
    fmt = getattr(args, "format", "cloudformation")
    if fmt == "cloudformation":
        try:
            template_rel = _materialize_cfn_layout(result.build_dir)
        except CdkError as e:
            print(f"[plan] WARN: could not synth CFN template: {e}")
            print(f"[plan] build dir falls back to raw CDK layout")
        else:
            print(
                f"[plan]   format=cloudformation — review {template_rel} "
                f"(CDK source moved to .cdk-internal/)"
            )
    else:
        print(f"[plan]   format=cdk — rendered CDK app at {result.build_dir}/app.py")
    print(f"[plan] next: bnbagent deploy apply --build-dir {result.build_dir}")
    return 0


def _materialize_cfn_layout(build_dir: Path) -> str:
    """Synth the rendered CDK app and surface a CFN-first layout.

    Moves ``app.py``, ``cdk.json``, ``requirements.txt`` (the CDK Python
    project files) into a ``.cdk-internal/`` directory so the dev does not
    have to reason about CDK. Promotes the synthesised CFN template
    (``cdk.out/<Stack>.template.json``) to the build-dir root as
    ``template.json`` so the dev sees a single, hand-deployable artefact.

    Returns the relative path of the surfaced template, for logging.
    """
    if not (build_dir / "cdk.json").is_file():
        raise CdkError(f"build_dir has no cdk.json: {build_dir}")

    # Synth FIRST, in place, then move on success. Moving the CDK project files
    # into .cdk-internal/ before synth meant a synth failure left them stranded
    # there while the caller printed "falls back to raw CDK layout" — the
    # fallback was a no-op and the flat layout was never restored. Synthing in
    # the build dir keeps the raw layout intact when synth fails.
    try:
        subprocess.run(
            ["cdk", "synth", "--quiet"],
            cwd=str(build_dir),
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as e:
        raise CdkError(f"cdk binary not found: {e}") from e
    except subprocess.CalledProcessError as e:
        raise CdkError(
            f"cdk synth failed:\n--- stdout ---\n{e.stdout}\n"
            f"--- stderr ---\n{e.stderr}"
        ) from e

    # Synth succeeded — now it's safe to reorganise into the CFN-first layout.
    internal = build_dir / ".cdk-internal"
    internal.mkdir(exist_ok=True)
    for name in ("app.py", "cdk.json", "requirements.txt"):
        src = build_dir / name
        if src.is_file():
            shutil.move(str(src), str(internal / name))

    src_dir = build_dir / "src"
    if src_dir.is_dir():
        target = internal / "src"
        if target.exists():
            shutil.rmtree(target)
        shutil.move(str(src_dir), str(target))

    cdk_out_src = build_dir / "cdk.out"
    if cdk_out_src.is_dir():
        cdk_out_dst = internal / "cdk.out"
        if cdk_out_dst.exists():
            shutil.rmtree(cdk_out_dst)
        shutil.move(str(cdk_out_src), str(cdk_out_dst))

    cdk_out = internal / "cdk.out"
    template_files = sorted(cdk_out.glob("*.template.json"))
    if not template_files:
        raise CdkError(f"cdk synth produced no template under {cdk_out}")
    if len(template_files) > 1:
        raise CdkError(
            f"multi-stack apps not supported in cloudformation format: "
            f"{[t.name for t in template_files]}"
        )
    primary = template_files[0]
    target = build_dir / "template.json"
    shutil.copy2(primary, target)
    return target.name


def _print_inferred_summary(requirements: AgentInfraRequirements) -> None:
    """Render a human-readable summary of what the extractor inferred.

    The developer is expected to read this and ``cat agent.inferred.json``
    to confirm the spec before ``deploy apply``. Anything that looks wrong
    is fixed by editing the source — the model derives values from the code.
    """
    by_kind = {s.kind.value: s for s in requirements.services}
    print("[plan] inferred infrastructure (review before apply):")
    print(f"[plan]   estimated_concurrency: {requirements.estimated_concurrency}")
    if rt := by_kind.get("agentcore_runtime"):
        print(
            f"[plan]   runtime: memory={rt.memory_mb}MB "
            f"timeout={rt.timeout_seconds}s image={rt.image_uri}"
        )
    if br := by_kind.get("bedrock"):
        print(f"[plan]   bedrock models: {', '.join(br.models)}")
    if wk := by_kind.get("wallet_kms"):
        print(
            f"[plan]   wallet KMS purposes: "
            f"{', '.join(wk.contract_purposes)} (sign-only ECC_SECG_P256K1)"
        )
    if cw := by_kind.get("cloudwatch_logs"):
        print(f"[plan]   log retention: {cw.retention_days} days (CMK-encrypted)")
    core_kinds = {
        "agentcore_runtime", "bedrock", "wallet_kms",
        "gateway_inbound_role", "cloudwatch_logs",
    }
    extra = [k for k in by_kind if k not in core_kinds]
    if extra:
        print(f"[plan]   additional services inferred: {', '.join(extra)}")


def _cmd_apply(args: argparse.Namespace) -> int:
    applier = CdkApplier(
        aws_profile=args.aws_profile,
        aws_region=args.aws_region,
    )
    plan_result = _plan_result_from_build_dir(
        args.build_dir, cdk_dir=_resolve_cdk_dir(args.build_dir)
    )
    print(f"[apply] cdk synth in {plan_result.build_dir}")
    synth = applier.synth(plan_result)
    print(f"[apply]   stacks: {', '.join(synth.stack_names) or '(none)'}")
    print(f"[apply] cdk deploy --all --require-approval=broadening")
    apply: ApplyResult = applier.deploy(plan_result)
    print(f"[apply] success — {len(apply.stack_names)} stack(s) deployed")
    for stack, outs in apply.outputs.items():
        print(f"[apply]   {stack}:")
        for k, v in sorted(outs.items()):
            print(f"[apply]     {k} = {v}")
    return 0


def _cmd_destroy(args: argparse.Namespace) -> int:
    applier = CdkApplier(
        aws_profile=args.aws_profile,
        aws_region=args.aws_region,
    )
    plan_result = _plan_result_from_build_dir(
        args.build_dir, cdk_dir=_resolve_cdk_dir(args.build_dir)
    )
    print(f"[destroy] cdk destroy --all --force in {plan_result.build_dir}")
    applier.destroy(plan_result)
    print(f"[destroy] success")
    return 0


def _resolve_cdk_dir(build_dir: Path) -> Path:
    """Return the directory containing cdk.json — root or .cdk-internal/."""
    if (build_dir / "cdk.json").is_file():
        return build_dir
    nested = build_dir / ".cdk-internal"
    if (nested / "cdk.json").is_file():
        return nested
    raise SystemExit(
        f"build_dir has no cdk.json (looked in {build_dir} and "
        f"{build_dir}/.cdk-internal): re-run `bnbagent deploy plan`"
    )


# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #


def _build_artefact(ref: str) -> AgentArtefact:
    if ref.startswith("image:"):
        return AgentArtefact.from_image(ref[len("image:"):])
    if ref.startswith("decl:"):
        path = Path(ref[len("decl:"):])
        if not path.is_file():
            raise SystemExit(f"declaration file not found: {path}")
        decl = json.loads(path.read_text())
        if not isinstance(decl, dict):
            raise SystemExit(
                f"declaration JSON must be an object, got {type(decl).__name__}"
            )
        return AgentArtefact.from_declaration(decl)
    path = Path(ref)
    if not path.is_dir():
        raise SystemExit(
            f"artefact reference {ref!r} is not 'image:…', 'decl:…', or "
            f"an existing directory"
        )
    return AgentArtefact.from_source_dir(path)


_SOURCE_INLINE_DEFAULT_IGNORES = {
    ".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "node_modules", "dist", "build", ".DS_Store",
    ".idea", ".vscode",
}


def _materialise_source_files(
    ref: str, artefact: AgentArtefact
) -> dict[str, bytes] | None:
    """For source_dir refs, read raw bytes back so the SDK can inline them.

    Mirrors the ignore set in ``AgentArtefact.from_source_dir`` so the bytes
    inlined match the artefact's hash list exactly.
    """
    from .artefact import ArtefactKind

    if artefact.kind != ArtefactKind.SOURCE_DIR:
        return None
    root = Path(ref).resolve()
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in _SOURCE_INLINE_DEFAULT_IGNORES for part in rel.parts):
            continue
        out[rel.as_posix()] = p.read_bytes()
    return out


def _planner_config_from_manifest(
    *,
    manifest_path: Path,
    endpoint_url: str,
    auth_header: str | None,
    timeout: float,
    sigv4_region: str | None = None,
) -> PlannerClientConfig:
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    raw: Any = json.loads(manifest_path.read_text())
    if not isinstance(raw, dict):
        raise SystemExit("manifest must be a JSON object")
    trusted_keys = _parse_trusted_keys(raw.get("trusted_keys", {}))
    allowed = _parse_allowed_hashes(raw.get("allowed_rule_pack_hashes", []))
    if not trusted_keys:
        raise SystemExit("manifest.trusted_keys is empty")
    if not allowed:
        raise SystemExit("manifest.allowed_rule_pack_hashes is empty")
    return PlannerClientConfig(
        endpoint_url=endpoint_url,
        trusted_keys=trusted_keys,
        allowed_rule_pack_hashes=allowed,
        timeout_seconds=timeout,
        auth_header=auth_header,
        sigv4_region=sigv4_region,
    )


def _parse_trusted_keys(raw: Any) -> Mapping[str, bytes]:
    if not isinstance(raw, dict):
        raise SystemExit("manifest.trusted_keys must be an object")
    out: dict[str, bytes] = {}
    for key_id, hex_str in raw.items():
        if not isinstance(key_id, str) or not isinstance(hex_str, str):
            raise SystemExit(
                "manifest.trusted_keys must map string id → hex string"
            )
        try:
            pub = bytes.fromhex(hex_str)
        except ValueError as e:
            raise SystemExit(f"trusted key {key_id!r} is not valid hex: {e}")
        if len(pub) != 32:
            raise SystemExit(
                f"trusted key {key_id!r} must be 32 bytes, got {len(pub)}"
            )
        out[key_id] = pub
    return out


def _parse_allowed_hashes(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise SystemExit("manifest.allowed_rule_pack_hashes must be a list")
    out: set[str] = set()
    for h in raw:
        if not isinstance(h, str) or len(h) != 64:
            raise SystemExit(
                f"allowed rule pack hash {h!r} must be a 64-char hex string"
            )
        out.add(h)
    return out


def _plan_result_from_build_dir(build_dir: Path, *, cdk_dir: Path | None = None):
    """Reconstruct a minimal PlanResult that the applier can drive.

    The applier only needs ``build_dir``; the in-memory plan is replayed from
    the bundle metadata file written by ``plan`` so apply/destroy don't need
    to re-fetch from the planner. ``cdk_dir`` overrides where the applier
    runs ``cdk`` — used when the build-dir layout puts CDK source under
    ``.cdk-internal/`` (cloudformation format).
    """
    from .planner_client import PlanResult
    from .schemas import AgentInfraPlan

    metadata = build_dir / ".bnbagent-plan.json"
    if metadata.is_file():
        plan = AgentInfraPlan.model_validate_json(metadata.read_text())
    else:
        plan = None  # type: ignore[assignment]
    return PlanResult(plan=plan, build_dir=cdk_dir or build_dir)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# Entrypoint                                                                   #
# --------------------------------------------------------------------------- #


_DISPATCH = {
    ("deploy", "plan"): _cmd_plan,
    ("deploy", "apply"): _cmd_apply,
    ("deploy", "destroy"): _cmd_destroy,
}


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handler = _DISPATCH.get((args.group, args.command))
    if handler is None:
        parser.error(f"unknown command: {args.group} {args.command}")
        return 2
    try:
        return handler(args)
    except (BundleVerificationError, PlannerClientError, CdkError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""CdkApplier — drives the local ``cdk`` CLI under the dev's AWS profile.

This is the only piece of the deploy SDK that touches AWS. Everything before
it (extractor → slot-filler → linter → fix-loop → bundle signing → bundle
verification → file write) ran either in the BNB control plane or against a
local in-memory bundle. ``CdkApplier`` reads the verified CDK files written by
:class:`bnbagent.deploy.planner_client.DeploymentPlannerClient` and shells out
to ``cdk synth`` / ``cdk deploy`` / ``cdk destroy`` in the dev's account.

We deliberately use the CLI rather than aws-cdk-lib bindings because:
  - The CDK app on disk was authored by the BNB-side slot-filler in CDK
    Python; the right tool to run it is the same ``cdk`` CLI a dev would use
    by hand.
  - The CLI surfaces the standard CloudFormation change-set / IAM diff in the
    format devs already recognise.
  - Doc 12 §6.2 specifies ``--require-approval=broadening`` — that flag is a
    CLI concept, not a library one.

Auth comes from ``AWS_PROFILE`` / ``AWS_REGION`` env vars, set by the applier
into the subprocess only. The applier never reads or stores credentials.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .planner_client import PlanResult


class CdkError(Exception):
    """Raised when the cdk CLI exits non-zero or is missing."""


@dataclass(frozen=True)
class SynthResult:
    cdk_out: Path
    stack_names: tuple[str, ...]


@dataclass(frozen=True)
class ApplyResult:
    stack_names: tuple[str, ...]
    outputs: dict[str, dict[str, str]] = field(default_factory=dict)
    """CFN outputs, shape: {stack_name: {output_key: output_value}}."""


class CdkApplier:
    """Wraps the local cdk CLI for synth/deploy/destroy."""

    def __init__(
        self,
        *,
        aws_profile: str | None = None,
        aws_region: str | None = None,
        cdk_binary: str = "cdk",
    ) -> None:
        if shutil.which(cdk_binary) is None:
            raise CdkError(
                f"cdk binary {cdk_binary!r} not found on PATH. "
                f"Install AWS CDK (npm i -g aws-cdk) and try again."
            )
        self._aws_profile = aws_profile
        self._aws_region = aws_region
        self._cdk = cdk_binary

    # --------------------------------------------------------------------- #
    # Public API                                                            #
    # --------------------------------------------------------------------- #

    def synth(self, plan_result: PlanResult) -> SynthResult:
        """Run ``cdk synth`` in ``plan_result.build_dir``.

        Always run before deploy: this is the cheapest way to catch a broken
        Python import in the rendered app, an unresolved cross-stack reference,
        or a missing aws-cdk-lib install on the dev's machine.
        """
        build_dir = self._build_dir(plan_result)
        self._run(["synth", "--quiet"], cwd=build_dir, action="synth")
        cdk_out = build_dir / "cdk.out"
        return SynthResult(
            cdk_out=cdk_out,
            stack_names=_stack_names_from_manifest(cdk_out),
        )

    def deploy(self, plan_result: PlanResult) -> ApplyResult:
        """Run ``cdk deploy`` for every stack in the rendered app.

        Uses ``--require-approval=broadening`` per docs/01-design/12 §6.2: if
        the change-set would broaden IAM, CDK aborts (it cannot prompt under
        a non-tty subprocess). The dev re-publishes through moderation rather
        than rubber-stamping the change.
        """
        build_dir = self._build_dir(plan_result)
        # Pre-flight synth so we know stack names before invoking deploy.
        synth = self.synth(plan_result)
        outputs_file = build_dir / "cdk-outputs.json"
        if outputs_file.exists():
            outputs_file.unlink()
        self._run(
            [
                "deploy",
                "--all",
                "--require-approval=broadening",
                "--outputs-file",
                str(outputs_file),
            ],
            cwd=build_dir,
            action="deploy",
        )
        outputs: dict[str, dict[str, str]] = {}
        if outputs_file.exists():
            outputs = json.loads(outputs_file.read_text() or "{}")
        return ApplyResult(stack_names=synth.stack_names, outputs=outputs)

    def destroy(self, plan_result: PlanResult) -> None:
        """Run ``cdk destroy --force`` for every stack."""
        build_dir = self._build_dir(plan_result)
        self._run(
            ["destroy", "--all", "--force"],
            cwd=build_dir,
            action="destroy",
        )

    # --------------------------------------------------------------------- #
    # Internals                                                             #
    # --------------------------------------------------------------------- #

    @staticmethod
    def _build_dir(plan_result: PlanResult) -> Path:
        if not plan_result.build_dir.is_dir():
            raise CdkError(
                f"build_dir does not exist: {plan_result.build_dir}"
            )
        if not (plan_result.build_dir / "cdk.json").is_file():
            raise CdkError(
                f"build_dir has no cdk.json: {plan_result.build_dir}"
            )
        return plan_result.build_dir

    def _run(
        self, args: list[str], *, cwd: Path, action: str
    ) -> subprocess.CompletedProcess[str]:
        env = self._subprocess_env()
        try:
            result = subprocess.run(
                [self._cdk, *args],
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError as e:
            raise CdkError(f"cdk binary disappeared: {e}") from e

        if result.returncode != 0:
            raise CdkError(
                f"cdk {action} failed with exit code {result.returncode}\n"
                f"--- stdout ---\n{result.stdout}\n"
                f"--- stderr ---\n{result.stderr}"
            )
        return result

    def _subprocess_env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self._aws_profile is not None:
            env["AWS_PROFILE"] = self._aws_profile
        if self._aws_region is not None:
            env["AWS_REGION"] = self._aws_region
            env["CDK_DEFAULT_REGION"] = self._aws_region
        return env


def _stack_names_from_manifest(cdk_out: Path) -> tuple[str, ...]:
    """Read stack names from cdk.out/manifest.json."""
    manifest_path = cdk_out / "manifest.json"
    if not manifest_path.is_file():
        return ()
    manifest = json.loads(manifest_path.read_text())
    artefacts = manifest.get("artifacts", {})
    return tuple(
        sorted(
            name
            for name, art in artefacts.items()
            if art.get("type") == "aws:cloudformation:stack"
        )
    )


__all__ = [
    "ApplyResult",
    "CdkApplier",
    "CdkError",
    "SynthResult",
]

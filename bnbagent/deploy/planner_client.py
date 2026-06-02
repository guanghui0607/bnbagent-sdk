"""DeploymentPlannerClient — talks to the BNB plan-as-a-service endpoint.

This is the only network-facing piece of the dev-side deploy SDK. It:

  1. Submits an :class:`AgentArtefact` to the BNB control plane.
  2. Receives a :class:`SignedPlanBundle`.
  3. Verifies it via :func:`verify_bundle`.
  4. Writes the rendered CDK files to a local build directory under
     content-addressed paths so the dev can run ``cdk deploy``.

It does *not* call any AWS APIs and does *not* shell out. Apply happens later
in :class:`bnbagent.deploy.applier.CdkApplier` (next slice).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import httpx

from .artefact import AgentArtefact, ArtefactKind
from .bundle import SignedPlanBundle
from .schemas import AgentInfraPlan
from .verifier import verify_bundle


class PlannerClientError(Exception):
    """Network or protocol error talking to the planner endpoint."""


@dataclass(frozen=True)
class PlannerClientConfig:
    """Configuration for :class:`DeploymentPlannerClient`.

    ``trusted_keys`` and ``allowed_rule_pack_hashes`` come from the SDK's signed
    manifest; they should never be derived from the planner response itself
    (that would be self-vouching).

    When ``sigv4_region`` is set, requests are SigV4-signed for service
    ``lambda`` using the dev's default boto3 credentials. This is the
    production form for a Lambda Function URL with ``AuthType=AWS_IAM`` —
    Palisade Epoxy mitigates ``AuthType=NONE`` so AWS_IAM is the only viable
    public-facing setup. Set ``auth_header`` only when the planner is fronted
    by a token-based gateway instead.
    """

    endpoint_url: str
    trusted_keys: Mapping[str, bytes]
    allowed_rule_pack_hashes: set[str]
    timeout_seconds: float = 60.0
    auth_header: str | None = None
    sigv4_region: str | None = None


@dataclass(frozen=True)
class PlanResult:
    plan: AgentInfraPlan
    build_dir: Path


class DeploymentPlannerClient:
    """Submits an artefact, verifies the response, writes CDK files locally."""

    def __init__(self, config: PlannerClientConfig) -> None:
        self._config = config

    def request_plan(
        self,
        artefact: AgentArtefact,
        *,
        build_dir: Path,
        source_files: Mapping[str, bytes] | None = None,
    ) -> PlanResult:
        """End-to-end: POST → verify → write to disk → return plan.

        For ``ArtefactKind.SOURCE_DIR`` the planner needs the actual file bytes
        to feed the extractor, since the artefact only carries hashes/paths.
        Pass ``source_files`` (relpath → bytes) and the client base64-encodes
        them into the request as ``source_files_inline``. The Lambda re-checks
        each hash on receipt.
        """
        bundle = self._post_artefact(artefact, source_files=source_files)
        plan = verify_bundle(
            bundle,
            trusted_keys=self._config.trusted_keys,
            allowed_rule_pack_hashes=self._config.allowed_rule_pack_hashes,
        )
        self._write_files(bundle, build_dir)
        return PlanResult(plan=plan, build_dir=build_dir)

    def _post_artefact(
        self,
        artefact: AgentArtefact,
        *,
        source_files: Mapping[str, bytes] | None = None,
    ) -> SignedPlanBundle:
        import json as _json

        headers = {"Content-Type": "application/json"}
        if self._config.auth_header is not None:
            headers["Authorization"] = self._config.auth_header
        body: dict = {"artefact": artefact.model_dump(mode="json")}
        if artefact.kind == ArtefactKind.SOURCE_DIR and source_files:
            body["source_files_inline"] = {
                relpath: base64.b64encode(data).decode("ascii")
                for relpath, data in source_files.items()
            }
        body_bytes = _json.dumps(body).encode("utf-8")

        if self._config.sigv4_region is not None:
            self._sign_sigv4(headers, body_bytes)

        try:
            with httpx.Client(timeout=self._config.timeout_seconds) as client:
                resp = client.post(
                    self._config.endpoint_url,
                    content=body_bytes,
                    headers=headers,
                )
        except httpx.HTTPError as e:
            raise PlannerClientError(
                f"planner endpoint network error: {e}"
            ) from e

        if resp.status_code != 200:
            raise PlannerClientError(
                f"planner endpoint returned HTTP {resp.status_code}: "
                f"{resp.text[:512]}"
            )

        try:
            return SignedPlanBundle.model_validate_json(resp.content)
        except Exception as e:
            raise PlannerClientError(
                f"planner endpoint returned an invalid bundle: {e}"
            ) from e

    def _sign_sigv4(self, headers: dict[str, str], body: bytes) -> None:
        """SigV4-sign the POST in place (mutates ``headers``).

        Uses botocore's :class:`SigV4Auth` against the caller's default boto3
        credential chain. Service is ``lambda`` because we are signing a
        Function URL request; the URL's hostname encodes the region/account.
        """
        try:
            import boto3  # type: ignore[import-not-found]
            from botocore.auth import SigV4Auth  # type: ignore[import-not-found]
            from botocore.awsrequest import AWSRequest  # type: ignore[import-not-found]
        except ImportError as e:
            raise PlannerClientError(
                "boto3/botocore are required for sigv4_region. "
                "Install boto3 (`pip install boto3`)."
            ) from e

        session = boto3.session.Session()
        creds = session.get_credentials()
        if creds is None:
            raise PlannerClientError(
                "no AWS credentials available for SigV4 signing — set "
                "AWS_PROFILE / AWS credentials envvars or ensure an instance "
                "role is reachable"
            )
        creds = creds.get_frozen_credentials()

        req = AWSRequest(
            method="POST",
            url=self._config.endpoint_url,
            data=body,
            headers=headers,
        )
        SigV4Auth(creds, "lambda", self._config.sigv4_region).add_auth(req)
        for k, v in req.headers.items():
            headers[k] = v

    @staticmethod
    def _write_files(bundle: SignedPlanBundle, build_dir: Path) -> None:
        build_dir = build_dir.resolve()
        build_dir.mkdir(parents=True, exist_ok=True)
        for f in bundle.files:
            target = (build_dir / f.path).resolve()
            if not _is_within(target, build_dir):
                raise PlannerClientError(
                    f"refusing to write outside build_dir: {f.path!r}"
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(f.decoded())


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


__all__ = [
    "DeploymentPlannerClient",
    "PlannerClientConfig",
    "PlannerClientError",
    "PlanResult",
]

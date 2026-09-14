"""Signed plan bundle — the BNB-control-plane → dev-side handoff.

Per docs/01-design/12-llm-generated-deployment.md §6.0: the BNB control plane
produces an :class:`AgentInfraPlan`, attaches the rendered CDK file bytes, and
signs a canonical hash of the whole package. The SDK verifies the signature
locally before unpacking — no signature, no apply.

The bundle is byte-stable: the same plan + same files signed twice produces the
same hash. ``canonical_hash()`` is the single source of truth for what the
signer signs and what the verifier rehashes.

Signing scheme is Ed25519 (RFC 8032). Public keys are 32-byte raw values,
distributed in the SDK's signed manifest. Multiple keys are supported so the
control plane can rotate without breaking in-flight bundles.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .schemas import AgentInfraPlan


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CdkFileBytes(_Strict):
    """One rendered CDK file in transit: hash + base64-encoded body.

    The hash MUST equal sha256(b64decode(content_b64)). Verifier checks this
    AND cross-checks against the corresponding ``CdkFile`` entry inside the
    signed plan (so a tampered byte-body fails one of two independent checks).
    """

    path: str = Field(min_length=1, max_length=512)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    content_b64: str = Field(min_length=1)

    @field_validator("content_b64")
    @classmethod
    def _validate_b64(cls, v: str) -> str:
        try:
            base64.b64decode(v, validate=True)
        except Exception as e:
            raise ValueError(f"content_b64 is not valid base64: {e}") from e
        return v

    def decoded(self) -> bytes:
        return base64.b64decode(self.content_b64, validate=True)


class SignedPlanBundle(_Strict):
    """Wire format the BNB control plane returns to the SDK.

    The signature covers ``canonical_hash(plan, files, signing_key_id)``. To
    verify:

    1. Reject if ``signing_key_id`` not in the SDK's trusted-key set.
    2. Recompute ``canonical_hash`` and verify Ed25519 signature against the
       trusted public key.
    3. For each ``CdkFileBytes``: confirm sha256 matches the body AND matches
       the corresponding ``plan.cdk_files`` entry's hash.
    4. Confirm ``plan.rule_pack_hash`` is in the SDK's allow-list.

    Bundle is rejected if any check fails. There is no partial-trust mode.
    """

    plan: AgentInfraPlan
    files: list[CdkFileBytes] = Field(min_length=1)
    signing_key_id: str = Field(min_length=1, max_length=128)
    signature_b64: str = Field(min_length=1)

    @field_validator("signature_b64")
    @classmethod
    def _validate_sig_b64(cls, v: str) -> str:
        try:
            sig = base64.b64decode(v, validate=True)
        except Exception as e:
            raise ValueError(f"signature_b64 is not valid base64: {e}") from e
        if len(sig) != 64:
            raise ValueError(
                f"Ed25519 signature must be 64 bytes, got {len(sig)}"
            )
        return v

    def signature_bytes(self) -> bytes:
        return base64.b64decode(self.signature_b64, validate=True)


def canonical_hash(
    plan: AgentInfraPlan,
    files: list[CdkFileBytes],
    signing_key_id: str,
) -> bytes:
    """Compute the SHA-256 digest the signer signs.

    The hash is over a *canonical JSON* serialisation of:

        {
            "plan": <AgentInfraPlan model_dump, sorted>,
            "files": [{path, sha256} for each file, sorted by path],
            "signing_key_id": "<id>"
        }

    Note that we deliberately exclude ``content_b64`` from the canonical input:
    the file body is bound to the signature transitively through ``sha256`` (a
    single content-hash check + a single signature check together prove
    integrity, without making the signer's job depend on base64 byte-stability).
    """
    payload: dict[str, Any] = {
        "plan": plan.model_dump(mode="json"),
        "files": sorted(
            [{"path": f.path, "sha256": f.sha256} for f in files],
            key=lambda d: d["path"],
        ),
        "signing_key_id": signing_key_id,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).digest()


__all__ = [
    "CdkFileBytes",
    "SignedPlanBundle",
    "canonical_hash",
]

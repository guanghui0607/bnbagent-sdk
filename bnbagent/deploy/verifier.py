"""Bundle verifier — runs the docs §5 checklist on a SignedPlanBundle.

Every check raises :class:`BundleVerificationError` on failure. There is no
partial-trust mode: a single failure means the SDK does not enter
``--confirm-deploy`` mode at all.

Usage::

    plan = verify_bundle(
        bundle,
        trusted_keys={"bnb-prod-2026-q2": <ed25519_pub_bytes>},
        allowed_rule_pack_hashes={"<hex>", ...},
    )
    # plan is the AgentInfraPlan; safe to write cdk_files to disk.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .bundle import SignedPlanBundle, canonical_hash
from .schemas import AgentInfraPlan


class BundleVerificationError(Exception):
    """Raised when a SignedPlanBundle fails any verification step."""


def verify_bundle(
    bundle: SignedPlanBundle,
    *,
    trusted_keys: Mapping[str, bytes],
    allowed_rule_pack_hashes: set[str],
) -> AgentInfraPlan:
    """Run the docs §5 checklist; return the verified plan or raise.

    Steps in order:
      1. Trusted signing key id.
      2. Ed25519 signature verifies the canonical hash.
      3. Every ``CdkFileBytes.sha256`` matches its body.
      4. Every ``CdkFileBytes`` is present in ``plan.cdk_files`` with the same
         path + same sha256 + same byte length (no extras, no missing).
      5. ``plan.rule_pack_hash`` is in ``allowed_rule_pack_hashes``.
    """
    _check_signing_key_known(bundle, trusted_keys)
    _check_signature(bundle, trusted_keys)
    _check_file_hashes_match_bodies(bundle)
    _check_files_match_plan_manifest(bundle)
    _check_rule_pack_hash_allowed(bundle, allowed_rule_pack_hashes)
    return bundle.plan


def _check_signing_key_known(
    bundle: SignedPlanBundle, trusted_keys: Mapping[str, bytes]
) -> None:
    if bundle.signing_key_id not in trusted_keys:
        raise BundleVerificationError(
            f"signing_key_id {bundle.signing_key_id!r} is not in the "
            f"trusted-key set"
        )


def _check_signature(
    bundle: SignedPlanBundle, trusted_keys: Mapping[str, bytes]
) -> None:
    pub_bytes = trusted_keys[bundle.signing_key_id]
    try:
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    except ValueError as e:
        raise BundleVerificationError(
            f"trusted key {bundle.signing_key_id!r} is not a valid "
            f"Ed25519 public key: {e}"
        ) from e
    digest = canonical_hash(bundle.plan, bundle.files, bundle.signing_key_id)
    try:
        pub.verify(bundle.signature_bytes(), digest)
    except InvalidSignature as e:
        raise BundleVerificationError(
            "bundle signature does not verify against the canonical hash"
        ) from e


def _check_file_hashes_match_bodies(bundle: SignedPlanBundle) -> None:
    for f in bundle.files:
        body = f.decoded()
        actual = hashlib.sha256(body).hexdigest()
        if actual != f.sha256:
            raise BundleVerificationError(
                f"sha256 mismatch on {f.path!r}: claimed={f.sha256}, "
                f"computed={actual}"
            )


def _check_files_match_plan_manifest(bundle: SignedPlanBundle) -> None:
    plan_by_path = {cf.path: cf for cf in bundle.plan.cdk_files}
    bundle_by_path = {f.path: f for f in bundle.files}

    missing = set(plan_by_path) - set(bundle_by_path)
    if missing:
        raise BundleVerificationError(
            f"plan declares files not present in bundle: {sorted(missing)}"
        )
    extra = set(bundle_by_path) - set(plan_by_path)
    if extra:
        raise BundleVerificationError(
            f"bundle contains files not declared in plan: {sorted(extra)}"
        )

    for path, plan_entry in plan_by_path.items():
        bundle_entry = bundle_by_path[path]
        if plan_entry.content_sha256 != bundle_entry.sha256:
            raise BundleVerificationError(
                f"sha256 disagreement between plan and bundle for {path!r}: "
                f"plan={plan_entry.content_sha256}, "
                f"bundle={bundle_entry.sha256}"
            )
        body_len = len(bundle_entry.decoded())
        if plan_entry.size_bytes != body_len:
            raise BundleVerificationError(
                f"size disagreement for {path!r}: "
                f"plan={plan_entry.size_bytes}, body={body_len}"
            )


def _check_rule_pack_hash_allowed(
    bundle: SignedPlanBundle, allowed: set[str]
) -> None:
    if bundle.plan.rule_pack_hash not in allowed:
        raise BundleVerificationError(
            f"rule_pack_hash {bundle.plan.rule_pack_hash!r} "
            f"is not in the allowed-hash set"
        )


__all__ = ["BundleVerificationError", "verify_bundle"]

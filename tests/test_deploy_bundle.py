"""Tests for SignedPlanBundle, canonical_hash, and verify_bundle.

These tests use real Ed25519 keypairs from ``cryptography``. No mocks.
"""

from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bnbagent.deploy import (
    AgentCoreRuntimeSpec,
    AgentInfraPlan,
    AgentInfraRequirements,
    BedrockSpec,
    BundleVerificationError,
    CdkFile,
    CdkFileBytes,
    CloudWatchLogsSpec,
    GatewayInboundRoleSpec,
    LintResult,
    ServiceKind,
    SignedPlanBundle,
    WalletKmsSpec,
    canonical_hash,
    verify_bundle,
)


def _tier1_requirements() -> AgentInfraRequirements:
    return AgentInfraRequirements(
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
    )


def _make_file(path: str, content: bytes) -> tuple[CdkFile, CdkFileBytes]:
    sha = hashlib.sha256(content).hexdigest()
    cdk = CdkFile(path=path, content_sha256=sha, size_bytes=len(content))
    body = CdkFileBytes(
        path=path,
        sha256=sha,
        content_b64=base64.b64encode(content).decode("ascii"),
    )
    return cdk, body


def _make_plan(files: list[CdkFile]) -> AgentInfraPlan:
    return AgentInfraPlan(
        requirements=_tier1_requirements(),
        skeleton_manifest_hash="a" * 64,
        skeleton_version="v0.1",
        cdk_files=files,
        lint_result=LintResult(passed=True),
        extractor_model_id="anthropic.claude-haiku-4-5",
        extractor_prompt_version="v3",
        moderation_record_id="mr-1",
    )


def _sign_bundle(
    plan: AgentInfraPlan,
    files: list[CdkFileBytes],
    *,
    key_id: str,
    privkey: Ed25519PrivateKey,
) -> SignedPlanBundle:
    digest = canonical_hash(plan, files, key_id)
    sig = privkey.sign(digest)
    return SignedPlanBundle(
        plan=plan,
        files=files,
        signing_key_id=key_id,
        signature_b64=base64.b64encode(sig).decode("ascii"),
    )


@pytest.fixture
def keypair():
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes_raw()
    return priv, pub_bytes


@pytest.fixture
def sample_bundle(keypair):
    priv, _ = keypair
    cdk1, body1 = _make_file("app.py", b"# cdk app\nimport aws_cdk\n")
    cdk2, body2 = _make_file("cdk.json", b'{"app": "python app.py"}\n')
    plan = _make_plan([cdk1, cdk2])
    return _sign_bundle(plan, [body1, body2], key_id="bnb-test", privkey=priv)


class TestCanonicalHash:
    def test_stable_across_calls(self, keypair):
        priv, _ = keypair
        cdk1, body1 = _make_file("a", b"x")
        plan = _make_plan([cdk1])
        h1 = canonical_hash(plan, [body1], "k1")
        h2 = canonical_hash(plan, [body1], "k1")
        assert h1 == h2

    def test_changes_on_file_order_independent(self, keypair):
        # Hash sorts files by path → order in input does not matter.
        cdk_a, body_a = _make_file("a.py", b"a")
        cdk_b, body_b = _make_file("b.py", b"b")
        plan = _make_plan([cdk_a, cdk_b])
        h1 = canonical_hash(plan, [body_a, body_b], "k1")
        h2 = canonical_hash(plan, [body_b, body_a], "k1")
        assert h1 == h2

    def test_changes_with_key_id(self):
        cdk1, body1 = _make_file("a", b"x")
        plan = _make_plan([cdk1])
        h1 = canonical_hash(plan, [body1], "k1")
        h2 = canonical_hash(plan, [body1], "k2")
        assert h1 != h2

    def test_changes_with_file_content(self, keypair):
        cdk_v1, body_v1 = _make_file("a", b"old")
        cdk_v2, body_v2 = _make_file("a", b"new")
        plan_v1 = _make_plan([cdk_v1])
        plan_v2 = _make_plan([cdk_v2])
        h1 = canonical_hash(plan_v1, [body_v1], "k1")
        h2 = canonical_hash(plan_v2, [body_v2], "k1")
        assert h1 != h2


class TestVerifyHappy:
    def test_valid_bundle_verifies(self, sample_bundle, keypair):
        _, pub = keypair
        plan = verify_bundle(
            sample_bundle,
            trusted_keys={"bnb-test": pub},
            allowed_skeleton_hashes={sample_bundle.plan.skeleton_manifest_hash},
        )
        assert plan is sample_bundle.plan
        assert plan.lint_result.passed is True


class TestVerifyRejection:
    def test_unknown_signing_key_rejected(self, sample_bundle, keypair):
        _, pub = keypair
        with pytest.raises(BundleVerificationError, match="trusted-key"):
            verify_bundle(
                sample_bundle,
                trusted_keys={"some-other-id": pub},
                allowed_skeleton_hashes={
                    sample_bundle.plan.skeleton_manifest_hash
                },
            )

    def test_signature_byte_flip_rejected(self, sample_bundle, keypair):
        _, pub = keypair
        # Flip a byte in the signature.
        sig_bytes = bytearray(sample_bundle.signature_bytes())
        sig_bytes[0] ^= 0xFF
        tampered = SignedPlanBundle(
            plan=sample_bundle.plan,
            files=sample_bundle.files,
            signing_key_id=sample_bundle.signing_key_id,
            signature_b64=base64.b64encode(bytes(sig_bytes)).decode("ascii"),
        )
        with pytest.raises(BundleVerificationError, match="signature"):
            verify_bundle(
                tampered,
                trusted_keys={"bnb-test": pub},
                allowed_skeleton_hashes={
                    sample_bundle.plan.skeleton_manifest_hash
                },
            )

    def test_tampered_file_body_rejected(self, keypair):
        # Build a bundle whose CdkFileBytes claims a hash that does NOT match
        # its body. (Construct in raw form so the field validator passes.)
        priv, pub = keypair
        cdk_legit, body_legit = _make_file("app.py", b"legit content")
        # Replace body with different bytes but keep the original sha256.
        wrong_body = CdkFileBytes(
            path="app.py",
            sha256=body_legit.sha256,  # claims legit hash
            content_b64=base64.b64encode(b"DIFFERENT BYTES").decode("ascii"),
        )
        plan = _make_plan([cdk_legit])
        bundle = _sign_bundle(plan, [wrong_body], key_id="k", privkey=priv)
        with pytest.raises(BundleVerificationError, match="sha256 mismatch"):
            verify_bundle(
                bundle,
                trusted_keys={"k": pub},
                allowed_skeleton_hashes={plan.skeleton_manifest_hash},
            )

    def test_plan_file_missing_from_bundle_rejected(self, keypair):
        priv, pub = keypair
        cdk_a, body_a = _make_file("a.py", b"A")
        cdk_b, _ = _make_file("b.py", b"B")
        plan = _make_plan([cdk_a, cdk_b])  # plan declares two files
        bundle = _sign_bundle(plan, [body_a], key_id="k", privkey=priv)
        with pytest.raises(BundleVerificationError, match="not present"):
            verify_bundle(
                bundle,
                trusted_keys={"k": pub},
                allowed_skeleton_hashes={plan.skeleton_manifest_hash},
            )

    def test_extra_file_in_bundle_rejected(self, keypair):
        priv, pub = keypair
        cdk_a, body_a = _make_file("a.py", b"A")
        _, body_b = _make_file("b.py", b"B")
        plan = _make_plan([cdk_a])  # plan declares one
        bundle = _sign_bundle(plan, [body_a, body_b], key_id="k", privkey=priv)
        with pytest.raises(BundleVerificationError, match="not declared"):
            verify_bundle(
                bundle,
                trusted_keys={"k": pub},
                allowed_skeleton_hashes={plan.skeleton_manifest_hash},
            )

    def test_skeleton_hash_not_in_allowlist_rejected(
        self, sample_bundle, keypair
    ):
        _, pub = keypair
        with pytest.raises(BundleVerificationError, match="skeleton_manifest"):
            verify_bundle(
                sample_bundle,
                trusted_keys={"bnb-test": pub},
                allowed_skeleton_hashes={"b" * 64},
            )

    def test_signature_signed_by_different_key_rejected(self, sample_bundle):
        # Trust a key other than the signer's. cryptography will reject the sig.
        other_priv = Ed25519PrivateKey.generate()
        other_pub = other_priv.public_key().public_bytes_raw()
        with pytest.raises(BundleVerificationError, match="signature"):
            verify_bundle(
                sample_bundle,
                trusted_keys={"bnb-test": other_pub},
                allowed_skeleton_hashes={
                    sample_bundle.plan.skeleton_manifest_hash
                },
            )


class TestSignedBundleSchema:
    def test_invalid_signature_length_rejected(self):
        with pytest.raises(Exception):  # pydantic ValidationError
            SignedPlanBundle(
                plan=_make_plan([_make_file("a", b"x")[0]]),
                files=[_make_file("a", b"x")[1]],
                signing_key_id="k",
                signature_b64=base64.b64encode(b"\x00" * 32).decode("ascii"),
            )

    def test_invalid_b64_rejected(self):
        with pytest.raises(Exception):  # pydantic ValidationError
            CdkFileBytes(
                path="a.py", sha256="0" * 64, content_b64="not!valid!base64="
            )

"""End-to-end tests for DeploymentPlannerClient against a real local HTTP server.

Spins up a short-lived ``http.server`` in a background thread that role-plays
the BNB control plane: receives the artefact JSON, signs a bundle with a real
Ed25519 key, returns it. The client then verifies + writes files. No mocks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bnbagent.deploy import (
    AgentArtefact,
    AgentCoreRuntimeSpec,
    AgentInfraPlan,
    AgentInfraRequirements,
    BedrockSpec,
    CdkFile,
    CdkFileBytes,
    CloudWatchLogsSpec,
    DeploymentPlannerClient,
    GatewayInboundRoleSpec,
    LintResult,
    PlannerClientConfig,
    PlannerClientError,
    SignedPlanBundle,
    WalletKmsSpec,
    canonical_hash,
)


# --------------------------------------------------------------------------- #
# Fake BNB control-plane HTTP server                                          #
# --------------------------------------------------------------------------- #

class _FakePlanner:
    """Tiny role-play of the BNB control plane.

    For any artefact, returns a signed bundle for a fixed two-file CDK app.
    Tracks how many requests it received so tests can assert.
    """

    def __init__(self, privkey: Ed25519PrivateKey, key_id: str) -> None:
        self.privkey = privkey
        self.key_id = key_id
        self.calls = 0
        self.last_artefact_kind: str | None = None
        self.skeleton_hash = "a" * 64

    def build_bundle(self) -> SignedPlanBundle:
        files_raw = {
            "app.py": b"# rendered cdk app\nimport aws_cdk as cdk\n",
            "cdk.json": b'{"app": "python app.py"}\n',
        }
        plan_files: list[CdkFile] = []
        body_files: list[CdkFileBytes] = []
        for path, content in files_raw.items():
            sha = hashlib.sha256(content).hexdigest()
            plan_files.append(
                CdkFile(path=path, content_sha256=sha, size_bytes=len(content))
            )
            body_files.append(
                CdkFileBytes(
                    path=path,
                    sha256=sha,
                    content_b64=base64.b64encode(content).decode("ascii"),
                )
            )
        plan = AgentInfraPlan(
            requirements=AgentInfraRequirements(
                services=[
                    AgentCoreRuntimeSpec(
                        image_uri="repo:v1",
                        memory_mb=1024,
                        timeout_seconds=60,
                    ),
                    BedrockSpec(models=["anthropic.claude-sonnet-4-6"]),
                    WalletKmsSpec(contract_purposes=["erc8004"]),
                    GatewayInboundRoleSpec(moderation_record_id="mr-1"),
                    CloudWatchLogsSpec(retention_days=30),
                ],
                estimated_concurrency=2,
            ),
            skeleton_manifest_hash=self.skeleton_hash,
            skeleton_version="v0.1",
            cdk_files=plan_files,
            lint_result=LintResult(passed=True),
            extractor_model_id="anthropic.claude-haiku-4-5",
            extractor_prompt_version="v3",
            moderation_record_id="mr-1",
        )
        digest = canonical_hash(plan, body_files, self.key_id)
        sig = self.privkey.sign(digest)
        return SignedPlanBundle(
            plan=plan,
            files=body_files,
            signing_key_id=self.key_id,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )


def _make_handler(planner: _FakePlanner):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 — http.server signature
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            try:
                payload = json.loads(body)
                # Sanity-check the artefact shape — exercise the wire format.
                planner.last_artefact_kind = payload["artefact"]["kind"]
            except Exception:
                self.send_response(400)
                self.end_headers()
                return
            planner.calls += 1
            bundle = planner.build_bundle()
            response = bundle.model_dump_json().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *args, **kwargs):  # silence test output
            pass

    return Handler


@pytest.fixture
def fake_server():
    privkey = Ed25519PrivateKey.generate()
    pub = privkey.public_key().public_bytes_raw()
    planner = _FakePlanner(privkey, key_id="bnb-test-2026")

    server = HTTPServer(("127.0.0.1", 0), _make_handler(planner))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "url": f"http://127.0.0.1:{port}/plan",
            "trusted_keys": {planner.key_id: pub},
            "skeleton_hash": planner.skeleton_hash,
            "planner": planner,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# --------------------------------------------------------------------------- #
# Tests                                                                        #
# --------------------------------------------------------------------------- #

class TestPlannerClient:
    def test_request_plan_writes_files(self, fake_server, tmp_path):
        client = DeploymentPlannerClient(
            PlannerClientConfig(
                endpoint_url=fake_server["url"],
                trusted_keys=fake_server["trusted_keys"],
                allowed_skeleton_hashes={fake_server["skeleton_hash"]},
            )
        )
        artefact = AgentArtefact.from_image("repo:v1")
        result = client.request_plan(artefact, build_dir=tmp_path)

        assert fake_server["planner"].calls == 1
        assert fake_server["planner"].last_artefact_kind == "image"
        assert result.build_dir == tmp_path.resolve()

        app_py = tmp_path / "app.py"
        cdk_json = tmp_path / "cdk.json"
        assert app_py.exists()
        assert cdk_json.exists()
        assert b"aws_cdk" in app_py.read_bytes()
        assert json.loads(cdk_json.read_text())["app"] == "python app.py"

    def test_unknown_skeleton_rejected_end_to_end(self, fake_server, tmp_path):
        client = DeploymentPlannerClient(
            PlannerClientConfig(
                endpoint_url=fake_server["url"],
                trusted_keys=fake_server["trusted_keys"],
                allowed_skeleton_hashes={"deadbeef" * 8},  # not the server's
            )
        )
        artefact = AgentArtefact.from_image("repo:v1")
        from bnbagent.deploy import BundleVerificationError

        with pytest.raises(BundleVerificationError, match="skeleton"):
            client.request_plan(artefact, build_dir=tmp_path)
        # The bundle was rejected before any files were written.
        assert list(tmp_path.iterdir()) == []

    def test_untrusted_key_rejected_end_to_end(self, fake_server, tmp_path):
        # Trust a random key, not the server's.
        bad_priv = Ed25519PrivateKey.generate()
        bad_pub = bad_priv.public_key().public_bytes_raw()
        client = DeploymentPlannerClient(
            PlannerClientConfig(
                endpoint_url=fake_server["url"],
                # Map the same key id to the wrong public key.
                trusted_keys={"bnb-test-2026": bad_pub},
                allowed_skeleton_hashes={fake_server["skeleton_hash"]},
            )
        )
        artefact = AgentArtefact.from_image("repo:v1")
        from bnbagent.deploy import BundleVerificationError

        with pytest.raises(BundleVerificationError, match="signature"):
            client.request_plan(artefact, build_dir=tmp_path)

    def test_network_error_surfaces_as_planner_error(self, tmp_path):
        # No server listening on this port — connection refused.
        client = DeploymentPlannerClient(
            PlannerClientConfig(
                endpoint_url="http://127.0.0.1:1/plan",
                trusted_keys={},
                allowed_skeleton_hashes=set(),
                timeout_seconds=2.0,
            )
        )
        artefact = AgentArtefact.from_image("repo:v1")
        with pytest.raises(PlannerClientError, match="network"):
            client.request_plan(artefact, build_dir=tmp_path)

"""Tests for ``bnbagent deploy`` CLI — drives the real entrypoint, no mocks.

The plan command spins up the same local fake-planner HTTP server used by
``test_deploy_planner_client.py``. Apply/destroy tests stop short of touching
AWS — they exercise argparse routing and manifest parsing only, since the
real applier is covered in ``test_deploy_applier.py``.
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
    AgentCoreRuntimeSpec,
    AgentInfraPlan,
    AgentInfraRequirements,
    BedrockSpec,
    CdkFile,
    CdkFileBytes,
    CloudWatchLogsSpec,
    GatewayInboundRoleSpec,
    LintResult,
    SignedPlanBundle,
    WalletKmsSpec,
    canonical_hash,
)
from bnbagent.deploy.cli import main


# --------------------------------------------------------------------------- #
# Fake planner (mirrors test_deploy_planner_client._FakePlanner)              #
# --------------------------------------------------------------------------- #

class _FakePlanner:
    def __init__(self, privkey: Ed25519PrivateKey, key_id: str) -> None:
        self.privkey = privkey
        self.key_id = key_id
        self.calls = 0
        self.skeleton_hash = "b" * 64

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
                        image_uri="repo:v1", memory_mb=1024, timeout_seconds=60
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
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            planner.calls += 1
            response = planner.build_bundle().model_dump_json().encode("utf-8")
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
    planner = _FakePlanner(privkey, key_id="bnb-cli-test")

    server = HTTPServer(("127.0.0.1", 0), _make_handler(planner))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "url": f"http://127.0.0.1:{port}/plan",
            "pub_hex": pub.hex(),
            "key_id": planner.key_id,
            "skeleton_hash": planner.skeleton_hash,
            "planner": planner,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _write_manifest(
    path: Path, *, key_id: str, pub_hex: str, skeleton_hash: str
) -> None:
    path.write_text(
        json.dumps(
            {
                "trusted_keys": {key_id: pub_hex},
                "allowed_skeleton_hashes": [skeleton_hash],
            }
        )
    )


# --------------------------------------------------------------------------- #
# argparse plumbing                                                            #
# --------------------------------------------------------------------------- #

class TestArgparse:
    def test_no_args_exits_with_error(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main([])
        assert exc.value.code != 0

    def test_help_exits_zero(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "deploy" in out

    def test_deploy_help_lists_subcommands(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["deploy", "--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        for sub in ("plan", "apply", "destroy"):
            assert sub in out


# --------------------------------------------------------------------------- #
# plan                                                                         #
# --------------------------------------------------------------------------- #

class TestPlan:
    def test_plan_writes_files_and_metadata(self, fake_server, tmp_path, capsys):
        manifest = tmp_path / "manifest.json"
        _write_manifest(
            manifest,
            key_id=fake_server["key_id"],
            pub_hex=fake_server["pub_hex"],
            skeleton_hash=fake_server["skeleton_hash"],
        )
        build_dir = tmp_path / "build"
        rc = main(
            [
                "deploy",
                "plan",
                "--artefact",
                "image:repo:v1",
                "--build-dir",
                str(build_dir),
                "--planner-endpoint",
                fake_server["url"],
                "--manifest",
                str(manifest),
            ]
        )
        assert rc == 0
        assert fake_server["planner"].calls == 1
        assert (build_dir / "app.py").is_file()
        assert (build_dir / "cdk.json").is_file()
        meta = build_dir / ".bnbagent-plan.json"
        assert meta.is_file()
        # The metadata round-trips into an AgentInfraPlan.
        body = json.loads(meta.read_text())
        assert body["skeleton_manifest_hash"] == fake_server["skeleton_hash"]

        out = capsys.readouterr().out
        assert "[plan] bundle verified" in out
        assert "files written: 2" in out

    def test_plan_rejects_unknown_skeleton(self, fake_server, tmp_path):
        manifest = tmp_path / "manifest.json"
        _write_manifest(
            manifest,
            key_id=fake_server["key_id"],
            pub_hex=fake_server["pub_hex"],
            # An allowed hash that does NOT match what the fake planner uses.
            skeleton_hash="c" * 64,
        )
        build_dir = tmp_path / "build"
        rc = main(
            [
                "deploy",
                "plan",
                "--artefact",
                "image:repo:v1",
                "--build-dir",
                str(build_dir),
                "--planner-endpoint",
                fake_server["url"],
                "--manifest",
                str(manifest),
            ]
        )
        assert rc == 1
        # No partial write of files.
        assert not (build_dir / "app.py").exists()


# --------------------------------------------------------------------------- #
# Manifest parsing                                                             #
# --------------------------------------------------------------------------- #

class TestManifest:
    def test_missing_manifest(self, tmp_path):
        with pytest.raises(SystemExit, match="manifest not found"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    "image:repo:v1",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(tmp_path / "missing.json"),
                ]
            )

    def test_bad_hex_in_trusted_keys(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "trusted_keys": {"k1": "not-hex!!"},
                    "allowed_skeleton_hashes": ["a" * 64],
                }
            )
        )
        with pytest.raises(SystemExit, match="not valid hex"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    "image:repo:v1",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )

    def test_wrong_length_pubkey(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        # 16 bytes of hex = 8 bytes — not a 32-byte ed25519 public key.
        manifest.write_text(
            json.dumps(
                {
                    "trusted_keys": {"k1": "ab" * 8},
                    "allowed_skeleton_hashes": ["a" * 64],
                }
            )
        )
        with pytest.raises(SystemExit, match="must be 32 bytes"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    "image:repo:v1",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )

    def test_skeleton_hash_wrong_length(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "trusted_keys": {"k1": "ab" * 32},
                    "allowed_skeleton_hashes": ["short"],
                }
            )
        )
        with pytest.raises(SystemExit, match="64-char hex"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    "image:repo:v1",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )

    def test_empty_trusted_keys_rejected(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        manifest.write_text(
            json.dumps(
                {"trusted_keys": {}, "allowed_skeleton_hashes": ["a" * 64]}
            )
        )
        with pytest.raises(SystemExit, match="trusted_keys is empty"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    "image:repo:v1",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )


# --------------------------------------------------------------------------- #
# Artefact ref parsing                                                         #
# --------------------------------------------------------------------------- #

class TestArtefactRef:
    def test_decl_file_missing(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "trusted_keys": {"k1": "ab" * 32},
                    "allowed_skeleton_hashes": ["a" * 64],
                }
            )
        )
        with pytest.raises(SystemExit, match="declaration file not found"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    f"decl:{tmp_path / 'missing.json'}",
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )

    def test_unknown_ref_rejected(self, tmp_path):
        manifest = tmp_path / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "trusted_keys": {"k1": "ab" * 32},
                    "allowed_skeleton_hashes": ["a" * 64],
                }
            )
        )
        with pytest.raises(SystemExit, match="not 'image:"):
            main(
                [
                    "deploy",
                    "plan",
                    "--artefact",
                    str(tmp_path / "no-such-dir"),
                    "--build-dir",
                    str(tmp_path / "b"),
                    "--planner-endpoint",
                    "http://127.0.0.1:1/plan",
                    "--manifest",
                    str(manifest),
                ]
            )

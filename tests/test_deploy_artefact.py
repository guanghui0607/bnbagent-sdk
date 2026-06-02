"""Tests for bnbagent.deploy.artefact — three input forms with stable hashing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bnbagent.deploy import AgentArtefact, ArtefactKind


class TestFromDeclaration:
    def test_basic_round_trip(self):
        decl = {"runtime": "agentcore", "models": ["claude-sonnet-4-6"]}
        a = AgentArtefact.from_declaration(decl)
        assert a.kind is ArtefactKind.DECLARATION
        assert a.declaration == decl
        assert len(a.content_sha256) == 64

    def test_hash_is_key_order_independent(self):
        a = AgentArtefact.from_declaration({"a": 1, "b": 2})
        b = AgentArtefact.from_declaration({"b": 2, "a": 1})
        assert a.content_sha256 == b.content_sha256

    def test_hash_changes_with_content(self):
        a = AgentArtefact.from_declaration({"a": 1})
        b = AgentArtefact.from_declaration({"a": 2})
        assert a.content_sha256 != b.content_sha256


class TestFromSourceDir:
    def test_basic(self, tmp_path: Path):
        (tmp_path / "main.py").write_text("print('hi')\n")
        (tmp_path / "lib").mkdir()
        (tmp_path / "lib" / "util.py").write_text("def f(): pass\n")

        a = AgentArtefact.from_source_dir(tmp_path)
        assert a.kind is ArtefactKind.SOURCE_DIR
        assert a.source_files is not None
        relpaths = sorted(s.relpath for s in a.source_files)
        assert relpaths == ["lib/util.py", "main.py"]

    def test_hash_is_stable_across_calls(self, tmp_path: Path):
        (tmp_path / "main.py").write_text("print('hi')\n")
        a = AgentArtefact.from_source_dir(tmp_path)
        b = AgentArtefact.from_source_dir(tmp_path)
        assert a.content_sha256 == b.content_sha256

    def test_hash_changes_when_file_content_changes(self, tmp_path: Path):
        f = tmp_path / "main.py"
        f.write_text("print('hi')\n")
        a = AgentArtefact.from_source_dir(tmp_path)
        f.write_text("print('bye')\n")
        b = AgentArtefact.from_source_dir(tmp_path)
        assert a.content_sha256 != b.content_sha256

    def test_default_ignores_skip_vcs_and_caches(self, tmp_path: Path):
        (tmp_path / "main.py").write_text("ok\n")
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n")
        cache = tmp_path / "__pycache__"
        cache.mkdir()
        (cache / "main.cpython.pyc").write_bytes(b"\x00\x01")

        a = AgentArtefact.from_source_dir(tmp_path)
        assert a.source_files is not None
        relpaths = [s.relpath for s in a.source_files]
        assert relpaths == ["main.py"]

    def test_custom_ignore(self, tmp_path: Path):
        (tmp_path / "main.py").write_text("ok\n")
        (tmp_path / "secrets").mkdir()
        (tmp_path / "secrets" / "key.pem").write_text("DO NOT INCLUDE\n")

        a = AgentArtefact.from_source_dir(tmp_path, ignore=["secrets"])
        assert a.source_files is not None
        assert all("secrets" not in s.relpath for s in a.source_files)

    def test_empty_dir_rejected(self, tmp_path: Path):
        with pytest.raises(ValueError):
            AgentArtefact.from_source_dir(tmp_path)

    def test_non_existent_path_rejected(self, tmp_path: Path):
        with pytest.raises(ValueError):
            AgentArtefact.from_source_dir(tmp_path / "does-not-exist")


class TestFromImage:
    def test_basic(self):
        uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/my-agent:v1"
        a = AgentArtefact.from_image(uri)
        assert a.kind is ArtefactKind.IMAGE
        assert a.image_uri == uri
        assert len(a.content_sha256) == 64

    def test_hash_changes_with_uri(self):
        a = AgentArtefact.from_image("repo:v1")
        b = AgentArtefact.from_image("repo:v2")
        assert a.content_sha256 != b.content_sha256

    def test_empty_uri_rejected(self):
        with pytest.raises(ValueError):
            AgentArtefact.from_image("")

    def test_overlong_uri_rejected(self):
        with pytest.raises(ValueError):
            AgentArtefact.from_image("x" * 513)


class TestArtefactClosure:
    def test_extra_field_rejected(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            AgentArtefact(  # type: ignore[call-arg]
                kind=ArtefactKind.IMAGE,
                image_uri="repo:v1",
                content_sha256="0" * 64,
                bogus_extra="x",
            )

    def test_invalid_sha256_rejected(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            AgentArtefact(
                kind=ArtefactKind.IMAGE,
                image_uri="repo:v1",
                content_sha256="not-a-real-hash",
            )

    def test_json_serialization_round_trip(self):
        a = AgentArtefact.from_declaration({"x": 1})
        as_json = a.model_dump_json()
        # Sanity: the JSON is parseable and contains the kind discriminator.
        parsed = json.loads(as_json)
        assert parsed["kind"] == "declaration"
        # Round-trip back into the model.
        b = AgentArtefact.model_validate_json(as_json)
        assert b.content_sha256 == a.content_sha256

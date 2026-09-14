"""Agent artefact — the input to the LLM extractor.

Three input forms (mirrors docs/01-design/10-paas-deployment-model.md): a
declarative spec dict, a source directory, or a container image reference.
This module normalises all three into an ``AgentArtefact`` with a stable
content-hash so the planner client can cache and the moderation pipeline can
verify integrity.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ArtefactKind(str, Enum):
    DECLARATION = "declaration"
    SOURCE_DIR = "source_dir"
    IMAGE = "image"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceFile(_Strict):
    relpath: str = Field(min_length=1, max_length=512)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class AgentArtefact(_Strict):
    """Normalised, hashed representation of an agent's deployable artefact.

    Constructed via the ``from_*`` classmethods. The ``content_sha256`` field
    is byte-stable across machines so the planner can cache responses keyed by
    artefact hash + rule pack version.
    """

    kind: ArtefactKind
    declaration: dict[str, Any] | None = None
    source_files: list[SourceFile] | None = None
    image_uri: str | None = None
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @classmethod
    def from_declaration(cls, declaration: dict[str, Any]) -> AgentArtefact:
        canonical = json.dumps(declaration, sort_keys=True, separators=(",", ":"))
        return cls(
            kind=ArtefactKind.DECLARATION,
            declaration=declaration,
            content_sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )

    @classmethod
    def from_source_dir(
        cls,
        path: str | Path,
        ignore: Iterable[str] = (),
    ) -> AgentArtefact:
        root = Path(path).resolve()
        if not root.is_dir():
            raise ValueError(f"not a directory: {root}")
        ignore_set = set(ignore) | _DEFAULT_IGNORES
        files: list[SourceFile] = []
        rolling = hashlib.sha256()
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root)
            if any(part in ignore_set for part in rel.parts):
                continue
            data = p.read_bytes()
            file_sha = hashlib.sha256(data).hexdigest()
            files.append(
                SourceFile(
                    relpath=str(rel),
                    sha256=file_sha,
                    size_bytes=len(data),
                )
            )
            rolling.update(str(rel).encode("utf-8"))
            rolling.update(b"\0")
            rolling.update(file_sha.encode("ascii"))
            rolling.update(b"\0")
        if not files:
            raise ValueError(f"no readable files under {root}")
        return cls(
            kind=ArtefactKind.SOURCE_DIR,
            source_files=files,
            content_sha256=rolling.hexdigest(),
        )

    @classmethod
    def from_image(cls, image_uri: str) -> AgentArtefact:
        if not image_uri or len(image_uri) > 512:
            raise ValueError("image_uri must be 1..512 chars")
        return cls(
            kind=ArtefactKind.IMAGE,
            image_uri=image_uri,
            content_sha256=hashlib.sha256(image_uri.encode("utf-8")).hexdigest(),
        )


_DEFAULT_IGNORES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".DS_Store",
        ".idea",
        ".vscode",
    }
)


__all__ = ["ArtefactKind", "AgentArtefact", "SourceFile"]

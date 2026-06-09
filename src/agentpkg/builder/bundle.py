"""Bundle format definitions for AgentPkg packages."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class BundleFile:
    """A file within a bundle."""
    path: str
    hash: str
    size: int


@dataclass
class BundleManifest:
    """Manifest listing all files in a bundle with their hashes."""
    files: list[BundleFile] = field(default_factory=list)
    spec_hash: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    algorithm: str = "sha256"


@dataclass
class Bundle:
    """A complete capability package bundle."""
    spec: Any
    manifest: BundleManifest = field(default_factory=BundleManifest)
    contents_dir: Path = field(default_factory=Path)
    bundle_path: Path | None = None

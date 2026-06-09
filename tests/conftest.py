"""Common pytest fixtures for AgentPkg tests."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentpkg.spec.models import (
    CapabilitySpec,
    CapabilityMetadata,
    ToolDeclaration,
    ConstraintBlock,
    AuditConfig,
    LifecycleConfig,
    CapabilityDeclarations,
    RateLimit,
    ParamDef,
)


@pytest.fixture
def tmp_path_custom(tmp_path: Path) -> Path:
    """Provide a clean temporary directory that auto-cleans."""
    return tmp_path


@pytest.fixture
def sample_metadata() -> dict[str, Any]:
    """Sample capability metadata."""
    return {
        "name": "test-capability",
        "version": "1.0.0",
        "description": "A test capability for unit testing",
        "author": "test-author",
        "license": "MIT",
        "repository": "https://github.com/test/test-capability",
        "tags": ["test", "example"],
    }


@pytest.fixture
def sample_tool() -> dict[str, Any]:
    """Sample tool declaration."""
    return {
        "name": "test-tool",
        "description": "A test tool",
        "parameters": [
            {"name": "arg1", "type": "string", "required": True, "description": "First argument"},
            {"name": "arg2", "type": "integer", "required": False, "default": 42},
        ],
        "riskLevel": "medium",
        "requiresApproval": False,
        "destructive": False,
        "rateLimit": {"maxCalls": 100, "windowMinutes": 60},
    }


@pytest.fixture
def sample_constraint() -> dict[str, Any]:
    """Sample constraint block."""
    return {
        "deniedTools": ["dangerous-tool"],
        "deniedNamespaces": ["admin"],
        "maxExecutionTime": 300,
        "networkAccess": "restricted",
        "fileSystemAccess": "read-only",
        "envVarAccess": ["HOME", "PATH"],
    }


@pytest.fixture
def sample_spec_dict(sample_metadata: dict, sample_tool: dict, sample_constraint: dict) -> dict[str, Any]:
    """Complete sample capability spec dict with signature."""
    return {
        "apiVersion": "v1",
        "kind": "Capability",
        "metadata": sample_metadata,
        "signature": {
            "algorithm": "ed25519",
            "digest": "test-digest-placeholder",
        },
        "declares": {
            "tools": [sample_tool],
            "hooks": [],
            "promptFragments": [],
            "memoryHooks": [],
        },
        "constraints": sample_constraint,
        "audit": {
            "logLevel": "standard",
            "retentionDays": 90,
            "exportTo": ["sqlite"],
        },
        "lifecycle": {
            "autoEnable": False,
            "defaultPriority": 50,
            "canary": {"enabled": False, "rolloutPercent": 0},
        },
    }


@pytest.fixture
def minimal_spec_dict() -> dict[str, Any]:
    """Minimal valid capability spec dict with signature."""
    return {
        "apiVersion": "v1",
        "kind": "Capability",
        "metadata": {
            "name": "minimal-cap",
            "version": "0.1.0",
            "description": "Minimal capability",
        },
        "signature": {
            "algorithm": "ed25519",
            "digest": "minimal-digest-placeholder",
        },
    }


@pytest.fixture
def spec_dict_with_high_risk_tool(sample_metadata: dict) -> dict[str, Any]:
    """Spec with a high risk tool requiring approval."""
    return {
        "apiVersion": "v1",
        "kind": "Capability",
        "metadata": sample_metadata,
        "signature": {
            "algorithm": "ed25519",
            "digest": "high-risk-digest-placeholder",
        },
        "declares": {
            "tools": [
                {
                    "name": "dangerous-action",
                    "description": "A dangerous action",
                    "parameters": [],
                    "riskLevel": "high",
                    "requiresApproval": True,
                    "destructive": True,
                }
            ],
            "hooks": [],
            "promptFragments": [],
            "memoryHooks": [],
        },
        "constraints": {
            "deniedTools": [],
            "networkAccess": "restricted",
            "fileSystemAccess": "read-only",
        },
        "lifecycle": {
            "autoEnable": True,
            "defaultPriority": 70,
        },
    }


@pytest.fixture
def spec_dict_with_signature(sample_metadata: dict, sample_tool: dict) -> dict[str, Any]:
    """Spec with a valid signature."""
    spec = {
        "apiVersion": "v1",
        "kind": "Capability",
        "metadata": sample_metadata,
        "declares": {
            "tools": [sample_tool],
            "hooks": [],
            "promptFragments": [],
            "memoryHooks": [],
        },
        "constraints": {
            "networkAccess": "restricted",
            "fileSystemAccess": "read-only",
        },
    }
    spec["signature"] = {
        "algorithm": "ed25519",
        "digest": "abc123def456",
        "certificate": "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
    }
    return spec


@pytest.fixture
def sample_capability_dir(tmp_path: Path, sample_spec_dict: dict) -> Path:
    """Create a sample capability directory with spec file."""
    cap_dir = tmp_path / "sample-capability"
    cap_dir.mkdir(parents=True)
    contents_dir = cap_dir / "contents"
    contents_dir.mkdir()
    (contents_dir / "main.py").write_text('"""Main capability script."""\nprint("hello")\n')
    spec_path = cap_dir / "capability-spec.yaml"
    with open(spec_path, "w") as f:
        yaml.dump(sample_spec_dict, f)
    return cap_dir


@pytest.fixture
def mock_registry_config(tmp_path: Path) -> dict[str, Any]:
    """Mock registry configuration for testing."""
    storage_path = tmp_path / "registry_storage"
    storage_path.mkdir(parents=True)
    cache_path = tmp_path / "registry_cache"
    cache_path.mkdir(parents=True)
    return {
        "storage_path": str(storage_path),
        "cache_path": str(cache_path),
        "verify_signatures": False,
    }


@pytest.fixture
def sample_bundle_path(tmp_path: Path, sample_capability_dir: Path) -> Path:
    """Create a sample .apkg bundle file."""
    import zipfile
    bundle_path = tmp_path / "test-bundle.apkg"
    with zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(sample_capability_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(sample_capability_dir)
                zf.write(file_path, arcname)
    return bundle_path

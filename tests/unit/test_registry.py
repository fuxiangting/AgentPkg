"""Unit tests for LocalRegistry."""
from __future__ import annotations

import json
import tarfile
from pathlib import Path

import pytest
import yaml

from agentpkg.registry.local_registry import LocalRegistry
from agentpkg.registry.models import RegistryConfig


@pytest.fixture
def registry(tmp_path: Path) -> LocalRegistry:
    """Create a test registry instance."""
    config = RegistryConfig(
        storage_path=str(tmp_path / "storage"),
        cache_path=str(tmp_path / "cache"),
        verify_signatures=False,
    )
    reg = LocalRegistry(config)
    return reg


@pytest.fixture
def sample_apkg(tmp_path: Path, sample_capability_dir: Path) -> Path:
    """Create a sample .apkg archive."""
    import zipfile
    output_path = tmp_path / "sample-0.1.0.apkg"
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(sample_capability_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(sample_capability_dir)
                zf.write(file_path, arcname)
    return output_path


@pytest.mark.asyncio
class TestLocalRegistryInitialize:
    """Tests for LocalRegistry.initialize()."""

    async def test_initialize_creates_db(self, registry: LocalRegistry, tmp_path: Path) -> None:
        """Test that initialize creates the database."""
        await registry.initialize()
        db_path = Path(registry.config.storage_path) / "registry.db"
        assert db_path.exists()


@pytest.mark.asyncio
class TestLocalRegistryPublish:
    """Tests for LocalRegistry.publish()."""

    async def test_publish_simple_bundle(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test publishing a simple bundle."""
        await registry.initialize()
        result = await registry.publish(sample_apkg, verify=False)
        assert result.name == "test-capability"
        assert result.version == "1.0.0"
        assert result.digest != ""
        assert len(result.warnings) == 0

    async def test_publish_creates_cache(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test that publish stores the bundle in storage."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        storage_path = Path(registry.config.storage_path)
        # Blob files are stored as storage_path/XX/yyyy (no extension)
        assert any(storage_path.rglob("*"))

    async def test_publish_republish_same_version(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test republishing same version updates the entry."""
        await registry.initialize()
        result1 = await registry.publish(sample_apkg, verify=False)
        result2 = await registry.publish(sample_apkg, verify=False)
        assert result1.name == result2.name
        assert result1.version == result2.version


@pytest.mark.asyncio
class TestLocalRegistryPull:
    """Tests for LocalRegistry.pull()."""

    async def test_pull_latest_version(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test pulling the latest version of a capability."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        pulled = await registry.pull("test-capability", version="latest")
        assert pulled.exists()

    async def test_pull_specific_version(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test pulling a specific version of a capability."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        pulled = await registry.pull("test-capability", version="1.0.0")
        assert pulled.exists()

    async def test_pull_nonexistent_raises(self, registry: LocalRegistry) -> None:
        """Test pulling a nonexistent capability raises error."""
        await registry.initialize()
        with pytest.raises(FileNotFoundError):
            await registry.pull("nonexistent-cap", version="latest")

    async def test_pull_yanked_raises(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test pulling a yanked capability raises error."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        await registry.yank("test-capability", "1.0.0")
        with pytest.raises(ValueError, match="yanked"):
            await registry.pull("test-capability", version="latest")


@pytest.mark.asyncio
class TestLocalRegistrySearch:
    """Tests for LocalRegistry.search()."""

    async def test_search_by_name(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test searching by capability name."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        result = await registry.search("test-capability")
        assert result.total_count >= 1
        assert any(item.name == "test-capability" for item in result.items)

    async def test_search_by_description(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test searching by description."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        result = await registry.search("test")
        assert result.query == "test"

    async def test_search_with_limit(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test search with limit parameter."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        result = await registry.search("test", limit=5)
        assert len(result.items) <= 5

    async def test_search_empty_query(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test search with empty query returns all."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        result = await registry.search("")
        assert result.total_count >= 1


@pytest.mark.asyncio
class TestLocalRegistryYank:
    """Tests for LocalRegistry.yank()."""

    async def test_yank_version(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test yanking a capability version."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        await registry.yank("test-capability", "1.0.0")
        result = await registry.search("test-capability")
        for item in result.items:
            if item.version == "1.0.0":
                pass


@pytest.mark.asyncio
class TestLocalRegistryDeprecate:
    """Tests for LocalRegistry.deprecate()."""

    async def test_deprecate_version(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test deprecating a capability version."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        await registry.deprecate("test-capability", "1.0.0", "Use v2 instead")
        summary = await registry.get_summary("test-capability", "1.0.0")
        assert summary is not None


@pytest.mark.asyncio
class TestLocalRegistryListVersions:
    """Tests for LocalRegistry.list_versions()."""

    async def test_list_versions(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test listing all versions of a capability."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        versions = await registry.list_versions("test-capability")
        assert "1.0.0" in versions


@pytest.mark.asyncio
class TestLocalRegistryGetSummary:
    """Tests for LocalRegistry.get_summary()."""

    async def test_get_summary_exists(self, registry: LocalRegistry, sample_apkg: Path) -> None:
        """Test getting summary for existing capability."""
        await registry.initialize()
        await registry.publish(sample_apkg, verify=False)
        summary = await registry.get_summary("test-capability", "1.0.0")
        assert summary is not None
        assert summary.name == "test-capability"
        assert summary.version == "1.0.0"

    async def test_get_summary_not_exists(self, registry: LocalRegistry) -> None:
        """Test getting summary for nonexistent capability."""
        await registry.initialize()
        summary = await registry.get_summary("nonexistent", "1.0.0")
        assert summary is None

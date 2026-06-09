"""Unit tests for CapabilityBuilder."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentpkg.builder.pack import CapabilityBuilder
from agentpkg.builder.bundle import Bundle, BundleManifest, BundleFile


class TestCapabilityBuilderInit:
    """Tests for CapabilityBuilder.init()."""

    def test_init_tool_template(self, tmp_path: Path) -> None:
        """Test initializing a tool template capability."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        result = builder.init("my-tool", template="tool")
        assert result.exists()
        assert result.is_dir()
        assert (result / "capability-spec.yaml").exists()
        assert (result / "contents").exists()

    def test_init_hook_template(self, tmp_path: Path) -> None:
        """Test initializing a hook template capability."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        result = builder.init("my-hook", template="hook")
        assert result.exists()
        spec = yaml.safe_load(open(result / "capability-spec.yaml"))
        assert len(spec["declares"]["hooks"]) == 1

    def test_init_full_template(self, tmp_path: Path) -> None:
        """Test initializing a full template capability."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        result = builder.init("my-full", template="full")
        assert result.exists()
        assert (result / "contents" / "prompts").exists()
        assert (result / "contents" / "hooks").exists()

    def test_init_creates_valid_spec(self, tmp_path: Path) -> None:
        """Test that init creates a valid capability spec."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        cap_dir = builder.init("valid-cap", template="tool")
        spec_path = cap_dir / "capability-spec.yaml"
        spec = yaml.safe_load(open(spec_path))
        assert spec["apiVersion"] == "v1"
        assert spec["kind"] == "Capability"
        assert spec["metadata"]["name"] == "valid-cap"
        assert "declares" in spec
        assert "constraints" in spec

    def test_init_existing_dir_raises(self, tmp_path: Path) -> None:
        """Test that init raises error for existing directory."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        builder.init("existing", template="tool")
        with pytest.raises(FileExistsError):
            builder.init("existing", template="tool")

    def test_init_custom_output_dir(self, tmp_path: Path) -> None:
        """Test init with custom output directory."""
        builder = CapabilityBuilder()
        custom_dir = tmp_path / "custom"
        custom_dir.mkdir()
        result = builder.init("custom-cap", output_dir=custom_dir)
        assert result.parent == custom_dir


class TestCapabilityBuilderBuild:
    """Tests for CapabilityBuilder.build()."""

    def test_build_valid_capability(self, sample_capability_dir: Path) -> None:
        """Test building a valid capability directory."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        assert isinstance(bundle, Bundle)
        assert bundle.spec is not None
        assert bundle.manifest is not None

    def test_build_missing_spec_raises(self, tmp_path: Path) -> None:
        """Test build raises error when spec file is missing."""
        builder = CapabilityBuilder()
        bad_dir = tmp_path / "no-spec"
        bad_dir.mkdir()
        with pytest.raises(FileNotFoundError):
            builder.build(bad_dir)

    def test_build_invalid_spec_raises(self, tmp_path: Path) -> None:
        """Test build raises error for invalid spec."""
        builder = CapabilityBuilder()
        cap_dir = tmp_path / "bad-spec"
        cap_dir.mkdir()
        contents_dir = cap_dir / "contents"
        contents_dir.mkdir()
        spec_path = cap_dir / "capability-spec.yaml"
        with open(spec_path, "w") as f:
            yaml.dump({"invalid": "spec"}, f)
        with pytest.raises(ValueError):
            builder.build(cap_dir)

    def test_build_creates_manifest(self, sample_capability_dir: Path) -> None:
        """Test that build creates a bundle manifest."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        assert bundle.manifest is not None
        assert bundle.manifest.spec_hash != ""
        assert bundle.manifest.algorithm == "sha256"

    def test_build_collects_files(self, sample_capability_dir: Path) -> None:
        """Test that build collects files from contents directory."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        assert len(bundle.manifest.files) > 0
        file_paths = [f.path for f in bundle.manifest.files]
        assert any("main.py" in p for p in file_paths)


class TestCapabilityBuilderPack:
    """Tests for CapabilityBuilder.pack()."""

    def test_pack_creates_zipball(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test that pack creates a .apkg file."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        output_path = tmp_path / "packed.apkg"
        result = builder.pack(bundle, output_path)
        assert result.exists()
        assert result.suffix == ".apkg"

    def test_pack_adds_suffix_if_missing(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test that pack adds .apkg suffix if missing."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        output_path = tmp_path / "packed"
        result = builder.pack(bundle, output_path)
        assert result.suffix == ".apkg"
        assert result.name.endswith(".apkg")

    def test_pack_sets_bundle_path(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test that pack sets the bundle path on the bundle object."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        assert bundle.bundle_path is None
        output_path = tmp_path / "packed.apkg"
        builder.pack(bundle, output_path)
        assert bundle.bundle_path == output_path


class TestCapabilityBuilderFullWorkflow:
    """Integration tests for builder full workflow."""

    def test_init_build_pack_workflow(self, tmp_path: Path) -> None:
        """Test the complete init -> build -> pack workflow."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        cap_dir = builder.init("workflow-test", template="tool")
        bundle = builder.build(cap_dir)
        output_path = tmp_path / "workflow-test-0.1.0.apkg"
        result = builder.pack(bundle, output_path)
        assert result.exists()
        assert cap_dir.exists()

    def test_init_with_contents_build_pack(self, tmp_path: Path) -> None:
        """Test init with custom contents, then build."""
        builder = CapabilityBuilder(output_dir=tmp_path)
        cap_dir = builder.init("custom-content", template="tool")
        custom_file = cap_dir / "contents" / "scripts" / "custom.py"
        custom_file.write_text("print('custom')")
        bundle = builder.build(cap_dir)
        # Verify the manifest contains the custom file
        file_paths = [f.path for f in bundle.manifest.files]
        assert any("custom.py" in p for p in file_paths)

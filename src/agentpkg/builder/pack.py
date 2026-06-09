"""Capability package builder - scaffolding, packing, and bundling."""
from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

import yaml

from ..spec import CapabilitySpec, SpecValidator, ValidationResult
from .bundle import Bundle, BundleFile, BundleManifest


class CapabilityBuilder:
    """Builds .apkg bundles from capability directories."""

    def __init__(self, output_dir: Path | str | None = None):
        self.output_dir = Path(output_dir) if output_dir else Path.cwd()
        self.validator = SpecValidator()

    def init(self, name: str, template: str = "tool", output_dir: Path | None = None) -> Path:
        """Create a new capability scaffold directory."""
        target_dir = (output_dir or self.output_dir) / name
        if target_dir.exists():
            raise FileExistsError(f"Directory already exists: {target_dir}")

        target_dir.mkdir(parents=True)
        contents_dir = target_dir / "contents"
        contents_dir.mkdir()

        spec = self._generate_template_spec(name, template)
        spec_path = target_dir / "capability-spec.yaml"
        with open(spec_path, "w") as f:
            yaml.dump(spec, f, default_flow_style=False, sort_keys=False)

        if template == "tool":
            self._create_tool_template(target_dir, name)
        elif template == "hook":
            self._create_hook_template(target_dir, name)
        elif template == "full":
            self._create_full_template(target_dir, name)

        return target_dir

    def build(self, capability_dir: Path) -> Bundle:
        """Build a bundle from a capability directory."""
        spec_path = capability_dir / "capability-spec.yaml"
        if not spec_path.exists():
            raise FileNotFoundError(f"capability-spec.yaml not found in {capability_dir}")

        with open(spec_path) as f:
            spec_dict = yaml.safe_load(f)

        validation_result = self.validator.validate(spec_dict)
        if not validation_result.valid:
            raise ValueError(f"Spec validation failed: {validation_result.errors}")

        spec = CapabilitySpec(**spec_dict)

        contents_dir = capability_dir / "contents"
        if not contents_dir.exists():
            contents_dir.mkdir()

        files = self._collect_files(contents_dir)

        spec_json = json.dumps(spec.model_dump(by_alias=True), sort_keys=True)
        spec_hash = hashlib.sha256(spec_json.encode()).hexdigest()

        manifest = BundleManifest(
            files=files,
            spec_hash=spec_hash,
            algorithm="sha256"
        )

        return Bundle(
            spec=spec,
            manifest=manifest,
            contents_dir=contents_dir,
            bundle_path=None
        )

    def pack(self, bundle: Bundle, output_path: Path) -> Path:
        """Pack a bundle into a .apkg (zip) archive."""
        if output_path.suffix not in (".apkg", ".zip"):
            output_path = output_path.with_suffix(".apkg")

        apkg_dir = output_path.with_suffix("")
        try:
            self._write_bundle_to_dir(bundle, apkg_dir)

            with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
                for file_path in sorted(apkg_dir.rglob("*")):
                    if file_path.is_file():
                        arcname = file_path.relative_to(apkg_dir)
                        zf.write(file_path, arcname)

            bundle.bundle_path = output_path
            return output_path
        finally:
            if apkg_dir.exists():
                shutil.rmtree(apkg_dir)

    def _write_bundle_to_dir(self, bundle: Bundle, apkg_dir: Path) -> None:
        apkg_dir.mkdir(parents=True, exist_ok=True)

        spec_path = apkg_dir / "capability-spec.yaml"
        with open(spec_path, "w") as f:
            yaml.dump(bundle.spec.model_dump(by_alias=True, mode="json"), f, default_flow_style=False, sort_keys=False)

        manifest_path = apkg_dir / "metadata.json"
        with open(manifest_path, "w") as f:
            json.dump({
                "files": [{"path": f.path, "hash": f.hash, "size": f.size} for f in bundle.manifest.files],
                "spec_hash": bundle.manifest.spec_hash,
                "created_at": bundle.manifest.created_at,
                "algorithm": bundle.manifest.algorithm
            }, f, indent=2)

        contents_dest = apkg_dir / "contents"
        if bundle.contents_dir.exists():
            shutil.copytree(bundle.contents_dir, contents_dest, dirs_exist_ok=True)

        sigs_dir = apkg_dir / "signatures"
        sigs_dir.mkdir(exist_ok=True)

    def _collect_files(self, contents_dir: Path) -> list[BundleFile]:
        files: list[BundleFile] = []
        for file_path in sorted(contents_dir.rglob("*")):
            if file_path.is_file():
                relative_path = file_path.relative_to(contents_dir)
                file_hash = self._sha256(file_path)
                file_size = file_path.stat().st_size
                files.append(BundleFile(path=str(relative_path), hash=file_hash, size=file_size))
        return files

    def _sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    def _generate_template_spec(self, name: str, template: str) -> dict[str, Any]:
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {
                "name": name,
                "version": "0.1.0",
                "description": f"A capability for {name}",
                "author": "your-name",
                "license": "MIT",
                "tags": []
            },
            "declares": {
                "tools": [],
                "hooks": [],
                "promptFragments": [],
                "memoryHooks": []
            },
            "constraints": {
                "deniedTools": [],
                "deniedNamespaces": [],
                "networkAccess": "restricted",
                "fileSystemAccess": "read-only",
                "envVarAccess": []
            },
            "audit": {
                "logLevel": "standard",
                "retentionDays": 90,
                "exportTo": []
            },
            "lifecycle": {
                "autoEnable": False,
                "defaultPriority": 50
            }
        }

        if template == "tool":
            spec["declares"]["tools"] = [{
                "name": f"{name}-tool",
                "description": "Tool description",
                "parameters": [],
                "riskLevel": "low",
                "requiresApproval": False,
                "destructive": False
            }]
        elif template == "hook":
            spec["declares"]["hooks"] = [{
                "name": f"{name}-hook",
                "trigger": "before_tool_call",
                "selector": 'tool.name == "*"',
                "action": "validate",
                "priority": 50
            }]
        elif template == "full":
            spec["declares"]["tools"] = [{
                "name": f"{name}-action",
                "description": "Main action tool",
                "parameters": [
                    {"name": "param1", "type": "string", "required": True}
                ],
                "riskLevel": "medium",
                "requiresApproval": True,
                "destructive": False
            }]
            spec["declares"]["hooks"] = [{
                "name": f"{name}-pre-check",
                "trigger": "before_tool_call",
                "selector": 'tool.name == "example-action"',
                "action": "validate",
                "priority": 100
            }]

        return spec

    def _create_tool_template(self, target_dir: Path, name: str) -> None:
        scripts_dir = target_dir / "contents" / "scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        (scripts_dir / "main.py").write_text(f'"""Main script for {name} capability."""\n')

    def _create_hook_template(self, target_dir: Path, name: str) -> None:
        hooks_dir = target_dir / "contents" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / f"{name}-hook.py").write_text(f'"""Hook implementation for {name}."""\n')

    def _create_full_template(self, target_dir: Path, name: str) -> None:
        scripts_dir = target_dir / "contents" / "scripts"
        prompts_dir = target_dir / "contents" / "prompts"
        hooks_dir = target_dir / "contents" / "hooks"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        prompts_dir.mkdir(parents=True, exist_ok=True)
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (scripts_dir / "main.py").write_text(f'"""Main script for {name}."""\n')
        (prompts_dir / "context.md").write_text(f"# {name} Context\n")
        (hooks_dir / "pre-check.py").write_text(f'"""Pre-check hook for {name}."""\n')

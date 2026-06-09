"""Capability specification version migrator."""
from __future__ import annotations

import copy
from typing import Any


class SpecMigrator:
    """Migrates capability specs between API versions."""

    SUPPORTED_VERSIONS = ("v1",)

    def migrate(self, spec_dict: dict, target_version: str) -> dict:
        """Migrate spec to target version."""
        if target_version not in self.SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported target version: {target_version}. Supported: {self.SUPPORTED_VERSIONS}")

        source_version = spec_dict.get("apiVersion", "v1")

        if source_version == target_version:
            return copy.deepcopy(spec_dict)

        migrators = {
            ("v1", "v1"): self._migrate_v0_to_v1,
        }

        migrator_key = (source_version, target_version)
        if migrator_key not in migrators:
            raise ValueError(f"No migration path from {source_version} to {target_version}")

        result = migrators[migrator_key](copy.deepcopy(spec_dict))
        result["apiVersion"] = target_version
        return result

    def _migrate_v0_to_v1(self, spec: dict) -> dict:
        """Migrate from v0 to v1."""
        migrated = copy.deepcopy(spec)

        migrated["apiVersion"] = "v1"
        migrated["kind"] = "Capability"

        if "metadata" not in migrated:
            migrated["metadata"] = {}

        meta = migrated["metadata"]
        if "author" not in meta and "authors" in meta:
            meta["author"] = meta.pop("authors")

        if "declares" not in migrated:
            if "tools" in migrated:
                migrated["declares"] = {"tools": migrated.pop("tools")}
            else:
                migrated["declares"] = {"tools": [], "hooks": [], "promptFragments": [], "memoryHooks": []}

        if "constraints" not in migrated:
            migrated["constraints"] = {}

        constraints = migrated["constraints"]
        if "deniedTools" not in constraints:
            constraints["deniedTools"] = []
        if "networkAccess" not in constraints:
            constraints["networkAccess"] = "restricted"
        if "fileSystemAccess" not in constraints:
            constraints["fileSystemAccess"] = "read-only"

        for tool in migrated["declares"].get("tools", []):
            if "riskLevel" not in tool:
                tool["riskLevel"] = "low"

        if "audit" not in migrated:
            migrated["audit"] = {"logLevel": "standard", "retentionDays": 90, "exportTo": []}

        if "lifecycle" not in migrated:
            migrated["lifecycle"] = {"autoEnable": False, "defaultPriority": 50}

        return migrated

    def get_migration_path(self, from_version: str, to_version: str) -> list[str]:
        """Get the migration path between versions."""
        if from_version == to_version:
            return [from_version]

        if from_version not in self.SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported source version: {from_version}")
        if to_version not in self.SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported target version: {to_version}")

        return [from_version, to_version]

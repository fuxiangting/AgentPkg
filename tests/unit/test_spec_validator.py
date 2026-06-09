"""Unit tests for SpecValidator."""
from __future__ import annotations

from typing import Any

import pytest

from agentpkg.spec.validator import SpecValidator
from agentpkg.spec.models import ValidationResult, LintSeverity


class TestSpecValidatorValidate:
    """Tests for SpecValidator.validate()."""

    def test_validate_minimal_valid_spec(self, minimal_spec_dict: dict) -> None:
        """Test validating a minimal valid spec."""
        validator = SpecValidator()
        result = validator.validate(minimal_spec_dict)
        assert result.valid is True
        assert result.errors == []

    def test_validate_full_valid_spec(self, sample_spec_dict: dict) -> None:
        """Test validating a complete valid spec."""
        validator = SpecValidator()
        result = validator.validate(sample_spec_dict)
        assert result.valid is True

    def test_validate_missing_metadata(self) -> None:
        """Test validation fails when metadata is missing."""
        validator = SpecValidator()
        spec = {"apiVersion": "v1", "kind": "Capability"}
        result = validator.validate(spec)
        assert result.valid is False
        assert any("metadata" in e for e in result.errors)

    def test_validate_missing_metadata_name(self) -> None:
        """Test validation fails when metadata.name is missing."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"version": "1.0.0"},
        }
        result = validator.validate(spec)
        assert result.valid is False
        assert any("name" in e for e in result.errors)

    def test_validate_missing_metadata_version(self) -> None:
        """Test validation fails when metadata.version is missing."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "test"},
        }
        result = validator.validate(spec)
        assert result.valid is False
        assert any("version" in e for e in result.errors)

    def test_validate_invalid_risk_level(self) -> None:
        """Test validation fails for invalid risk level."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "test", "version": "1.0.0"},
            "declares": {
                "tools": [{"name": "t", "description": "d", "riskLevel": "invalid"}]
            },
        }
        result = validator.validate(spec)
        assert result.valid is False
        assert any("riskLevel" in e for e in result.errors)

    def test_validate_invalid_network_access(self) -> None:
        """Test validation fails for invalid network access."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "test", "version": "1.0.0"},
            "constraints": {"networkAccess": "invalid"},
        }
        result = validator.validate(spec)
        assert result.valid is False
        assert any("networkAccess" in e for e in result.errors)

    def test_validate_invalid_filesystem_access(self) -> None:
        """Test validation fails for invalid filesystem access."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "test", "version": "1.0.0"},
            "constraints": {"fileSystemAccess": "write-all"},
        }
        result = validator.validate(spec)
        assert result.valid is False
        assert any("fileSystemAccess" in e for e in result.errors)


class TestSpecValidatorLint:
    """Tests for SpecValidator.lint()."""

    def test_lint_auto_enable_high_risk(self, sample_spec_dict: dict) -> None:
        """Test lint detects autoEnable with high risk tool."""
        validator = SpecValidator()
        sample_spec_dict["lifecycle"]["autoEnable"] = True
        sample_spec_dict["declares"]["tools"][0]["riskLevel"] = "high"
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "auto-enable-high-risk" in rule_names

    def test_lint_destructive_without_approval(self, sample_spec_dict: dict) -> None:
        """Test lint detects destructive tool without requiresApproval."""
        validator = SpecValidator()
        sample_spec_dict["declares"]["tools"][0]["destructive"] = True
        sample_spec_dict["declares"]["tools"][0]["requiresApproval"] = False
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "destructive-without-approval" in rule_names

    def test_lint_empty_capability(self) -> None:
        """Test lint detects empty capability with no declarations."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "empty", "version": "1.0.0"},
            "declares": {
                "tools": [],
                "hooks": [],
                "promptFragments": [],
                "memoryHooks": [],
            },
        }
        warnings = validator.lint(spec)
        rule_names = [w.rule for w in warnings]
        assert "empty-capability" in rule_names

    def test_lint_undeclared_denied_tool(self, sample_spec_dict: dict) -> None:
        """Test lint detects denied tools not in declarations."""
        validator = SpecValidator()
        sample_spec_dict["constraints"]["deniedTools"] = ["undeclared-tool", "test-tool"]
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "undeclared-denied-tool" in rule_names

    def test_lint_priority_too_high(self, sample_spec_dict: dict) -> None:
        """Test lint detects defaultPriority exceeding 80."""
        validator = SpecValidator()
        sample_spec_dict["lifecycle"]["defaultPriority"] = 90
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "priority-too-high" in rule_names

    def test_lint_network_full_no_audit(self, sample_spec_dict: dict) -> None:
        """Test lint detects full network access without audit."""
        validator = SpecValidator()
        sample_spec_dict["constraints"]["networkAccess"] = "full"
        del sample_spec_dict["audit"]
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "network-full-no-audit" in rule_names

    def test_lint_filesystem_write_no_audit(self, sample_spec_dict: dict) -> None:
        """Test lint detects read-write filesystem without audit."""
        validator = SpecValidator()
        sample_spec_dict["constraints"]["fileSystemAccess"] = "read-write"
        del sample_spec_dict["audit"]
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "fs-write-no-audit" in rule_names

    def test_lint_critical_rate_limit_too_wide(self, sample_spec_dict: dict) -> None:
        """Test lint detects critical tool with permissive rate limit."""
        validator = SpecValidator()
        sample_spec_dict["declares"]["tools"][0]["riskLevel"] = "critical"
        sample_spec_dict["declares"]["tools"][0]["rateLimit"] = {"maxCalls": 100, "windowMinutes": 60}
        warnings = validator.lint(sample_spec_dict)
        rule_names = [w.rule for w in warnings]
        assert "critical-rate-limit-wide" in rule_names

    def test_lint_no_warnings_for_valid_spec(self, sample_spec_dict: dict) -> None:
        """Test lint produces no warnings for a well-formed spec."""
        validator = SpecValidator()
        sample_spec_dict["declares"]["tools"][0]["riskLevel"] = "low"
        sample_spec_dict["declares"]["tools"][0]["requiresApproval"] = False
        sample_spec_dict["declares"]["tools"][0]["destructive"] = False
        sample_spec_dict["lifecycle"]["autoEnable"] = False
        sample_spec_dict["lifecycle"]["defaultPriority"] = 50
        sample_spec_dict["constraints"]["networkAccess"] = "restricted"
        sample_spec_dict["constraints"]["fileSystemAccess"] = "read-only"
        warnings = validator.lint(sample_spec_dict)
        # Should have no errors (may have info/warning but no critical ones)
        error_warnings = [w for w in warnings if w.severity == LintSeverity.ERROR]
        assert len(error_warnings) == 0

    def test_lint_multiple_warnings(self, sample_spec_dict: dict) -> None:
        """Test lint produces multiple warnings when applicable."""
        validator = SpecValidator()
        sample_spec_dict["lifecycle"]["autoEnable"] = True
        sample_spec_dict["declares"]["tools"][0]["riskLevel"] = "critical"
        sample_spec_dict["declares"]["tools"][0]["requiresApproval"] = False
        sample_spec_dict["declares"]["tools"][0]["destructive"] = True
        warnings = validator.lint(sample_spec_dict)
        assert len(warnings) >= 3


class TestSpecValidatorEdgeCases:
    """Edge case tests for SpecValidator."""

    def test_lint_empty_spec(self) -> None:
        """Test lint with minimal spec."""
        validator = SpecValidator()
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "test", "version": "1.0.0"},
        }
        warnings = validator.lint(spec)
        assert "empty-capability" in [w.rule for w in warnings]

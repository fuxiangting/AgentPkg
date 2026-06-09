"""Unit tests for CapabilitySpec models serialization/deserialization."""
from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest
from pydantic import ValidationError

from agentpkg.spec.models import (
    CapabilitySpec,
    CapabilityMetadata,
    ToolDeclaration,
    ConstraintBlock,
    AuditConfig,
    LifecycleConfig,
    CapabilityDeclarations,
    CapabilitySignature,
    RateLimit,
    ParamDef,
    RiskLevel,
    TriggerType,
    NetworkAccess,
    FileSystemAccess,
    DataType,
    Sensitivity,
    LogLevel,
    ValidationResult,
    LintSeverity,
    LintWarning,
)


class TestCapabilityMetadata:
    """Tests for CapabilityMetadata model."""

    def test_create_minimal_metadata(self) -> None:
        """Test creating metadata with minimal required fields."""
        meta = CapabilityMetadata(name="test", version="1.0.0")
        assert meta.name == "test"
        assert meta.version == "1.0.0"
        assert meta.description is None
        assert meta.author is None
        assert meta.tags == []

    def test_create_full_metadata(self) -> None:
        """Test creating metadata with all fields."""
        meta = CapabilityMetadata(
            name="full-cap",
            version="2.0.0",
            description="Full metadata example",
            author="test-author",
            license="Apache-2.0",
            repository="https://github.com/test/repo",
            tags=["tag1", "tag2", "tag3"],
        )
        assert meta.name == "full-cap"
        assert meta.version == "2.0.0"
        assert meta.description == "Full metadata example"
        assert meta.author == "test-author"
        assert meta.license == "Apache-2.0"
        assert meta.repository == "https://github.com/test/repo"
        assert len(meta.tags) == 3

    def test_metadata_from_dict(self) -> None:
        """Test creating metadata from dictionary."""
        data = {
            "name": "dict-cap",
            "version": "1.0.0",
            "description": "From dict",
            "tags": ["a", "b"],
        }
        meta = CapabilityMetadata(**data)
        assert meta.name == "dict-cap"


class TestParamDef:
    """Tests for ParamDef model."""

    def test_create_param_with_defaults(self) -> None:
        """Test creating parameter with default values."""
        param = ParamDef(name="my_param")
        assert param.name == "my_param"
        assert param.type == "string"
        assert param.required is False
        assert param.default is None

    def test_create_param_full(self) -> None:
        """Test creating parameter with all fields."""
        param = ParamDef(
            name="full_param",
            type="integer",
            required=True,
            default=10,
            description="A full parameter",
        )
        assert param.required is True
        assert param.default == 10
        assert param.description == "A full parameter"


class TestRateLimit:
    """Tests for RateLimit model."""

    def test_rate_limit_defaults(self) -> None:
        """Test rate limit default values."""
        rl = RateLimit()
        assert rl.maxCalls == 100
        assert rl.windowMinutes == 60

    def test_rate_limit_custom(self) -> None:
        """Test rate limit with custom values."""
        rl = RateLimit(maxCalls=50, windowMinutes=30)
        assert rl.maxCalls == 50
        assert rl.windowMinutes == 30

    def test_rate_limit_alias(self) -> None:
        """Test rate limit field aliases."""
        rl = RateLimit.model_validate({"maxCalls": 200, "windowMinutes": 120})
        assert rl.maxCalls == 200


class TestToolDeclaration:
    """Tests for ToolDeclaration model."""

    def test_create_tool_minimal(self) -> None:
        """Test creating tool with minimal fields."""
        tool = ToolDeclaration(name="my-tool", description="A tool")
        assert tool.name == "my-tool"
        assert tool.riskLevel == RiskLevel.LOW
        assert tool.requiresApproval is False
        assert tool.destructive is False
        assert tool.rateLimit is None

    def test_create_tool_full(self) -> None:
        """Test creating tool with all fields."""
        tool = ToolDeclaration(
            name="dangerous-tool",
            description="A dangerous tool",
            parameters=[
                ParamDef(name="arg1", type="string", required=True),
            ],
            riskLevel=RiskLevel.HIGH,
            requiresApproval=True,
            destructive=True,
            rateLimit=RateLimit(maxCalls=10, windowMinutes=60),
        )
        assert tool.riskLevel == RiskLevel.HIGH
        assert tool.requiresApproval is True
        assert tool.destructive is True
        assert tool.rateLimit is not None
        assert tool.rateLimit.maxCalls == 10

    def test_tool_parse_parameters(self) -> None:
        """Test parsing parameters from dict list."""
        tool = ToolDeclaration(
            name="test",
            description="test",
            parameters=[
                {"name": "p1", "type": "integer", "required": True},
                {"name": "p2", "type": "string", "required": False},
            ],
        )
        assert len(tool.parameters) == 2
        assert tool.parameters[0].name == "p1"
        assert tool.parameters[1].required is False


class TestConstraintBlock:
    """Tests for ConstraintBlock model."""

    def test_constraint_defaults(self) -> None:
        """Test constraint default values."""
        constraint = ConstraintBlock()
        assert constraint.deniedTools == []
        assert constraint.deniedNamespaces == []
        assert constraint.networkAccess == NetworkAccess.RESTRICTED
        assert constraint.fileSystemAccess == FileSystemAccess.READ_ONLY
        assert constraint.envVarAccess == []

    def test_constraint_full(self) -> None:
        """Test constraint with all fields."""
        constraint = ConstraintBlock(
            deniedTools=["tool1", "tool2"],
            deniedNamespaces=["admin"],
            maxExecutionTime=300,
            networkAccess=NetworkAccess.FULL,
            fileSystemAccess=FileSystemAccess.READ_WRITE,
            envVarAccess=["API_KEY", "SECRET"],
        )
        assert len(constraint.deniedTools) == 2
        assert constraint.networkAccess == NetworkAccess.FULL
        assert constraint.fileSystemAccess == FileSystemAccess.READ_WRITE


class TestCapabilitySpec:
    """Tests for CapabilitySpec model."""

    def test_create_spec_minimal(self) -> None:
        """Test creating spec with minimal required fields."""
        spec = CapabilitySpec(
            metadata=CapabilityMetadata(name="min", version="1.0.0")
        )
        assert spec.apiVersion == "v1"
        assert spec.kind == "Capability"
        assert spec.signature is None
        assert spec.declares is None
        assert spec.constraints is None

    def test_create_spec_full(self, sample_metadata: dict, sample_tool: dict, sample_constraint: dict) -> None:
        """Test creating spec with all sections."""
        spec = CapabilitySpec(
            metadata=CapabilityMetadata(**sample_metadata),
            declares=CapabilityDeclarations(
                tools=[ToolDeclaration(**sample_tool)],
            ),
            constraints=ConstraintBlock(**sample_constraint),
            audit=AuditConfig(logLevel=LogLevel.DETAILED, retentionDays=30),
            lifecycle=LifecycleConfig(autoEnable=True, defaultPriority=80),
        )
        assert spec.declares is not None
        assert len(spec.declares.tools) == 1
        assert spec.constraints is not None
        assert spec.audit.logLevel == LogLevel.DETAILED

    def test_spec_serialization(self) -> None:
        """Test spec serializes to dict correctly."""
        spec = CapabilitySpec(
            metadata=CapabilityMetadata(name="serialize", version="1.0.0"),
        )
        data = spec.model_dump(by_alias=True)
        assert data["apiVersion"] == "v1"
        assert data["metadata"]["name"] == "serialize"

    def test_spec_deserialization(self, sample_spec_dict: dict) -> None:
        """Test spec deserializes from dict correctly."""
        spec = CapabilitySpec(**sample_spec_dict)
        assert spec.metadata.name == "test-capability"
        assert spec.declares is not None
        assert len(spec.declares.tools) == 1

    def test_spec_invalid_risk_level(self) -> None:
        """Test spec rejects invalid risk level."""
        data = {
            "metadata": {"name": "bad", "version": "1.0.0"},
            "declares": {
                "tools": [{"name": "t", "description": "d", "riskLevel": "invalid"}]
            },
        }
        with pytest.raises(ValidationError):
            CapabilitySpec(**data)


class TestValidationResult:
    """Tests for ValidationResult model."""

    def test_valid_result(self) -> None:
        """Test creating a valid result."""
        result = ValidationResult(valid=True)
        assert result.valid is True
        assert result.errors == []
        assert result.warnings == []

    def test_invalid_result_with_errors(self) -> None:
        """Test creating an invalid result with errors."""
        result = ValidationResult(
            valid=False,
            errors=["Missing required field", "Invalid type"],
            warnings=["Consider adding a description"],
        )
        assert result.valid is False
        assert len(result.errors) == 2
        assert len(result.warnings) == 1


class TestLintWarning:
    """Tests for LintWarning model."""

    def test_create_lint_warning(self) -> None:
        """Test creating a lint warning."""
        warning = LintWarning(
            rule="test-rule",
            message="Test warning message",
            severity=LintSeverity.WARNING,
            location="metadata.name",
        )
        assert warning.rule == "test-rule"
        assert warning.severity == LintSeverity.WARNING

    def test_lint_severity_values(self) -> None:
        """Test all lint severity values."""
        for severity in [LintSeverity.INFO, LintSeverity.WARNING, LintSeverity.ERROR]:
            warning = LintWarning(
                rule="test",
                message="test",
                severity=severity,
            )
            assert warning.severity == severity


class TestRiskLevel:
    """Tests for RiskLevel enum."""

    def test_risk_levels(self) -> None:
        """Test all risk level values."""
        assert RiskLevel.LOW.value == "low"
        assert RiskLevel.MEDIUM.value == "medium"
        assert RiskLevel.HIGH.value == "high"
        assert RiskLevel.CRITICAL.value == "critical"


class TestNetworkAccess:
    """Tests for NetworkAccess enum."""

    def test_network_access_values(self) -> None:
        """Test all network access values."""
        assert NetworkAccess.NONE.value == "none"
        assert NetworkAccess.RESTRICTED.value == "restricted"
        assert NetworkAccess.FULL.value == "full"


class TestCapabilitySignature:
    """Tests for CapabilitySignature model."""

    def test_signature_with_cert(self) -> None:
        """Test signature with certificate."""
        sig = CapabilitySignature(
            algorithm="ed25519",
            digest="abc123",
            certificate="-----BEGIN CERT-----...",
        )
        assert sig.algorithm == "ed25519"
        assert sig.certificate is not None

    def test_signature_without_cert(self) -> None:
        """Test signature without certificate."""
        sig = CapabilitySignature(algorithm="sha256", digest="abc123")
        assert sig.certificate is None

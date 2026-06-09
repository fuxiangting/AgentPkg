"""Unit tests for AgentPkgClient SDK."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentpkg.sdk import AgentPkgClient, ClientConfig, EnforcerSession
from agentpkg.builder.bundle import Bundle


class TestAgentPkgClientConfig:
    """Tests for ClientConfig."""

    def test_default_config(self) -> None:
        """Test default client configuration."""
        config = ClientConfig()
        assert config.fail_closed is True
        assert config.risk_threshold == "high"
        assert config.auto_audit is True

    def test_custom_config(self) -> None:
        """Test custom client configuration."""
        config = ClientConfig(
            fail_closed=False,
            risk_threshold="medium",
        )
        assert config.fail_closed is False
        assert config.risk_threshold == "medium"


class TestAgentPkgClientInit:
    """Tests for AgentPkgClient initialization."""

    def test_create_client(self) -> None:
        """Test creating a client instance."""
        client = AgentPkgClient()
        assert client.config is not None
        assert client._builder is not None
        assert client._signer is not None
        assert client._validator is not None

    def test_create_client_with_config(self) -> None:
        """Test creating client with custom config."""
        config = ClientConfig(fail_closed=False)
        client = AgentPkgClient(config)
        assert client.config.fail_closed is False


class TestAgentPkgClientSpecOperations:
    """Tests for client spec operations."""

    def test_validate_spec(self, sample_spec_dict: dict) -> None:
        """Test validating a spec."""
        client = AgentPkgClient()
        result = client.validate_spec(sample_spec_dict)
        assert result.valid is True

    def test_validate_invalid_spec(self) -> None:
        """Test validating an invalid spec."""
        client = AgentPkgClient()
        result = client.validate_spec({"invalid": "spec"})
        assert result.valid is False

    def test_lint_spec(self, sample_spec_dict: dict) -> None:
        """Test linting a spec."""
        client = AgentPkgClient()
        warnings = client.lint_spec(sample_spec_dict)
        assert isinstance(warnings, list)

    def test_parse_spec(self, sample_spec_dict: dict) -> None:
        """Test parsing a spec."""
        client = AgentPkgClient()
        spec = client.parse_spec(sample_spec_dict)
        assert spec.metadata.name == "test-capability"


class TestAgentPkgClientBuilderOperations:
    """Tests for client builder operations."""

    def test_init_capability(self, tmp_path: Path) -> None:
        """Test initializing a capability."""
        client = AgentPkgClient()
        cap_dir = client.init("sdk-test", template="tool", output_dir=tmp_path)
        assert cap_dir.exists()
        assert (cap_dir / "capability-spec.yaml").exists()

    def test_build_capability(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test building a capability."""
        client = AgentPkgClient()
        bundle = client.build(sample_capability_dir)
        assert isinstance(bundle, Bundle)
        assert bundle.spec is not None

    def test_pack_capability(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test packing a capability."""
        client = AgentPkgClient()
        bundle = client.build(sample_capability_dir)
        output_path = tmp_path / "packed.tar.gz"
        result = client.pack(bundle, output_path)
        assert result.exists()


class TestAgentPkgClientSigningOperations:
    """Tests for client signing operations."""

    def test_generate_keypair(self) -> None:
        """Test generating a keypair."""
        client = AgentPkgClient()
        signing_key, verification_key = client.generate_keypair()
        assert signing_key is not None
        assert verification_key is not None

    def test_sign_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test signing a bundle."""
        client = AgentPkgClient()
        bundle = client.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "signed"
        bundle.bundle_path.mkdir(parents=True, exist_ok=True)
        signing_key, verification_key = client.generate_keypair()
        signed_bundle = client.sign(bundle, signing_key)
        assert signed_bundle is bundle

    def test_verify_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test verifying a bundle."""
        client = AgentPkgClient()
        bundle = client.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "verified"
        bundle.bundle_path.mkdir(parents=True, exist_ok=True)
        signing_key, verification_key = client.generate_keypair()
        client.sign(bundle, signing_key)
        assert client.verify(bundle, verification_key) is True


class TestAgentPkgClientEnforcerOperations:
    """Tests for client enforcer operations."""

    def test_load_capability(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test loading a capability spec."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        spec_path = sample_capability_dir / "capability-spec.yaml"
        loaded = client.load(spec_path)
        assert loaded is not None

    def test_load_spec_dict(self, sample_spec_dict: dict) -> None:
        """Test loading a spec dict."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        loaded = client.load_spec_dict(sample_spec_dict)
        assert loaded is not None

    def test_check_tool_call_allowed(self, sample_spec_dict: dict) -> None:
        """Test checking an allowed tool call."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(sample_spec_dict)
        decision = client.check_tool_call("test-capability", "test-tool", {"arg": "value"})
        assert decision.allowed is True

    def test_check_tool_call_denied(self, sample_spec_dict: dict) -> None:
        """Test checking a denied tool call."""
        sample_spec_dict["constraints"]["deniedTools"].append("test-tool")
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(sample_spec_dict)
        decision = client.check_tool_call("test-capability", "test-tool", {})
        assert decision.allowed is False

    def test_check_constraint(self, sample_spec_dict: dict) -> None:
        """Test checking a constraint."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(sample_spec_dict)
        decision = client.check_constraint("test-capability", "network", "https://example.com")
        assert decision.allowed is True

    def test_unload_capability(self, sample_spec_dict: dict) -> None:
        """Test unloading a capability."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(sample_spec_dict)
        result = client.unload("test-capability")
        assert result is True

    def test_loaded_capabilities(self, sample_spec_dict: dict) -> None:
        """Test listing loaded capabilities."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(sample_spec_dict)
        loaded = client.loaded_capabilities()
        assert "test-capability" in loaded


class TestAgentPkgClientPolicyOperations:
    """Tests for client policy operations."""

    def test_add_policy_rule(self) -> None:
        """Test adding a policy rule."""
        from agentpkg.policy.models import PolicyRule
        client = AgentPkgClient()
        rule = PolicyRule(
            name="test-rule",
            description="Test",
            severity="warn",
            condition='metadata.name==""',
            message="Name required",
        )
        client.add_policy_rule(rule)
        rules = client._policy_engine.list_rules()
        assert len(rules) >= 8

    def test_evaluate_policy(self, sample_spec_dict: dict) -> None:
        """Test evaluating a policy."""
        client = AgentPkgClient()
        decision = client.evaluate_policy(sample_spec_dict, {"environment": "production"})
        assert decision.allowed is not None


class TestAgentPkgClientMCPOperations:
    """Tests for client MCP adapter operations."""

    def test_scan_mcp(self) -> None:
        """Test scanning an MCP server."""
        from agentpkg.adapters.mcp.models import MCPConfig
        client = AgentPkgClient()
        config = MCPConfig(
            server_name="test-server",
            command="python -m mcp.test",
        )
        result = client.scan_mcp(config)
        assert result is not None


class TestEnforcerSession:
    """Tests for EnforcerSession context manager."""

    def test_session_enter_exit(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test entering and exiting an enforcer session."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        spec_path = sample_capability_dir / "capability-spec.yaml"
        with EnforcerSession(client, "test-capability", spec_path=spec_path) as session:
            assert session is not None
            loaded = client.loaded_capabilities()
            assert "test-capability" in loaded
        unloaded = client.loaded_capabilities()
        assert "test-capability" not in unloaded

    def test_session_call_tool(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test calling a tool through session."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        spec_path = sample_capability_dir / "capability-spec.yaml"
        with EnforcerSession(client, "test-capability", spec_path=spec_path) as session:
            decision = session.call_tool("test-tool", {"arg": "value"})
            assert decision.allowed is True

    def test_session_requires_spec(self) -> None:
        """Test that session requires spec_path or spec_dict."""
        client = AgentPkgClient()
        with pytest.raises(ValueError):
            with EnforcerSession(client, "test-cap"):
                pass


class TestAgentPkgClientAuditOperations:
    """Tests for client audit operations."""

    def test_query_audit(self) -> None:
        """Test querying audit events."""
        from agentpkg.audit.models import AuditQuery
        client = AgentPkgClient()
        query = AuditQuery(limit=10)
        events = client.query_audit(query)
        assert isinstance(events, list)

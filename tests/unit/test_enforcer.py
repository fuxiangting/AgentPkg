"""Unit tests for RuntimeEnforcer."""
from __future__ import annotations

from typing import Any

import pytest

from agentpkg.enforcer.enforcer import RuntimeEnforcer
from agentpkg.enforcer.models import TrustLevel, RiskLevel


class TestRuntimeEnforcerLoad:
    """Tests for RuntimeEnforcer.load_capability()."""

    def test_load_signed_spec(self, minimal_spec_dict: dict) -> None:
        """Test loading a signed spec."""
        enforcer = RuntimeEnforcer()
        loaded = enforcer.load_capability(minimal_spec_dict)
        assert loaded.trust_level == TrustLevel.SIGNED
        assert "minimal-cap" in enforcer.get_loaded_capabilities()

    def test_load_unsigned_spec_fail_closed(self) -> None:
        """Test that unsigned spec fails in fail-closed mode."""
        enforcer = RuntimeEnforcer(config={"fail_closed": True})
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "unsigned", "version": "1.0.0"},
        }
        with pytest.raises(ValueError, match="unsigned"):
            enforcer.load_capability(spec)

    def test_load_unsigned_spec_fail_open(self) -> None:
        """Test that unsigned spec loads in fail-open mode."""
        enforcer = RuntimeEnforcer(config={"fail_closed": False})
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "unsigned", "version": "1.0.0"},
        }
        loaded = enforcer.load_capability(spec)
        assert loaded.trust_level == TrustLevel.UNSIGNED

    def test_load_creates_runtime_rules(self, sample_spec_dict: dict) -> None:
        """Test that loading creates runtime rules."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        assert "test-capability" in enforcer._runtime_rules


class TestRuntimeEnforcerCheckToolCall:
    """Tests for RuntimeEnforcer.check_tool_call()."""

    def test_check_tool_allowed(self, sample_spec_dict: dict) -> None:
        """Test checking an allowed tool call."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_tool_call("test-capability", "test-tool", {"arg1": "value"})
        assert decision.allowed is True
        assert decision.audit_event is not None

    def test_check_tool_not_declared(self, sample_spec_dict: dict) -> None:
        """Test checking a tool that is not declared."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_tool_call("test-capability", "undeclared-tool", {})
        assert decision.allowed is False
        assert "not declared" in decision.reason

    def test_check_tool_denied(self, sample_spec_dict: dict) -> None:
        """Test checking a denied tool."""
        sample_spec_dict["constraints"]["deniedTools"].append("test-tool")
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_tool_call("test-capability", "test-tool", {})
        assert decision.allowed is False
        assert "denied" in decision.reason.lower()

    def test_check_tool_requires_approval(self, sample_spec_dict: dict) -> None:
        """Test checking a tool that requires approval."""
        sample_spec_dict["declares"]["tools"][0]["requiresApproval"] = True
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_tool_call("test-capability", "test-tool", {})
        assert decision.allowed is False
        assert decision.audit_event.decision == "pending_approval"

    def test_check_tool_capability_not_loaded(self) -> None:
        """Test checking a tool from unloaded capability."""
        enforcer = RuntimeEnforcer()
        decision = enforcer.check_tool_call("unknown-cap", "some-tool", {})
        assert decision.allowed is False

    def test_check_tool_rate_limited(self, sample_spec_dict: dict) -> None:
        """Test checking a tool that exceeds rate limit."""
        sample_spec_dict["declares"]["tools"][0]["requiresApproval"] = False
        sample_spec_dict["declares"]["tools"][0]["rateLimit"] = {"maxCalls": 2, "windowMinutes": 60}
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        enforcer.check_tool_call("test-capability", "test-tool", {"n": 1})
        enforcer.check_tool_call("test-capability", "test-tool", {"n": 2})
        decision = enforcer.check_tool_call("test-capability", "test-tool", {"n": 3})
        assert decision.allowed is False
        assert "rate limit" in decision.reason.lower()


class TestRuntimeEnforcerCheckHookFire:
    """Tests for RuntimeEnforcer.check_hook_fire()."""

    def test_check_hook_declared(self, sample_spec_dict: dict) -> None:
        """Test checking a declared hook fire."""
        sample_spec_dict["declares"]["hooks"] = [
            {
                "name": "test-hook",
                "trigger": "before_tool_call",
                "selector": 'tool.name == "test-tool"',
                "action": "validate",
                "priority": 50,
            }
        ]
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_hook_fire("test-capability", "test-hook", {"tool": {"name": "test-tool"}})
        assert decision.allowed is True

    def test_check_hook_not_declared(self, sample_spec_dict: dict) -> None:
        """Test checking a hook that is not declared."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_hook_fire("test-capability", "unknown-hook", {})
        assert decision.allowed is False

    def test_check_hook_selector_not_matching(self, sample_spec_dict: dict) -> None:
        """Test checking a hook where selector doesn't match."""
        sample_spec_dict["declares"]["hooks"] = [
            {
                "name": "specific-hook",
                "trigger": "before_tool_call",
                "selector": 'tool.name == "specific-tool"',
                "action": "validate",
                "priority": 50,
            }
        ]
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_hook_fire("test-capability", "specific-hook", {"tool": {"name": "other-tool"}})
        assert decision.allowed is False


class TestRuntimeEnforcerCheckConstraint:
    """Tests for RuntimeEnforcer.check_constraint()."""

    def test_check_network_allowed(self, sample_spec_dict: dict) -> None:
        """Test checking network constraint when allowed."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "network", "https://example.com")
        assert decision.allowed is True

    def test_check_network_denied(self, sample_spec_dict: dict) -> None:
        """Test checking network constraint when denied."""
        sample_spec_dict["constraints"]["networkAccess"] = "none"
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "network", "https://example.com")
        assert decision.allowed is False

    def test_check_filesystem_allowed(self, sample_spec_dict: dict) -> None:
        """Test checking filesystem constraint when allowed."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "filesystem", "/tmp/test.txt")
        assert decision.allowed is True

    def test_check_filesystem_denied(self, sample_spec_dict: dict) -> None:
        """Test checking filesystem constraint when denied."""
        sample_spec_dict["constraints"]["fileSystemAccess"] = "none"
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "filesystem", "/tmp/test.txt")
        assert decision.allowed is False

    def test_check_namespace_denied(self, sample_spec_dict: dict) -> None:
        """Test checking namespace constraint when denied."""
        sample_spec_dict["constraints"]["deniedNamespaces"].append("admin")
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "namespace", "admin")
        assert decision.allowed is False

    def test_check_envvar_allowed(self, sample_spec_dict: dict) -> None:
        """Test checking env var constraint when allowed."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "envvar", "HOME")
        assert decision.allowed is True

    def test_check_envvar_denied(self, sample_spec_dict: dict) -> None:
        """Test checking env var constraint when denied."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_constraint("test-capability", "envvar", "SECRET_KEY")
        assert decision.allowed is False


class TestRuntimeEnforcerUnload:
    """Tests for RuntimeEnforcer.unload_capability()."""

    def test_unload_capability(self, sample_spec_dict: dict) -> None:
        """Test unloading a capability."""
        enforcer = RuntimeEnforcer()
        enforcer.load_capability(sample_spec_dict)
        assert "test-capability" in enforcer.get_loaded_capabilities()
        result = enforcer.unload_capability("test-capability")
        assert result is True
        assert "test-capability" not in enforcer.get_loaded_capabilities()

    def test_unload_nonexistent(self) -> None:
        """Test unloading a nonexistent capability."""
        enforcer = RuntimeEnforcer()
        result = enforcer.unload_capability("nonexistent")
        assert result is False


class TestRuntimeEnforcerRiskThreshold:
    """Tests for risk threshold configuration."""

    def test_risk_threshold_allows_within_threshold(self, sample_spec_dict: dict) -> None:
        """Test that tools within risk threshold are allowed."""
        # sample_spec_dict has medium risk tool by default
        enforcer = RuntimeEnforcer(config={"risk_threshold": "high"})
        enforcer.load_capability(sample_spec_dict)
        decision = enforcer.check_tool_call("test-capability", "test-tool", {})
        assert decision.allowed is True

"""Unit tests for A2AAdapter."""
from __future__ import annotations

from typing import Any

import pytest

from agentpkg.adapters.a2a.adapter import A2AAdapter
from agentpkg.adapters.a2a.models import AgentCard, CapabilitySummary


class TestA2AAdapterFromAgentCard:
    """Tests for A2AAdapter.from_agent_card()."""

    def test_convert_simple_agent_card(self) -> None:
        """Test converting a simple Agent Card."""
        adapter = A2AAdapter()
        card = AgentCard(
            name="test-agent",
            url="https://example.com/agent",
            description="A test agent",
            capabilities=["data-processing", "file-management"],
            version="1.0.0",
            provider="test-provider",
        )
        spec = adapter.from_agent_card(card)
        assert spec["apiVersion"] == "v1"
        assert spec["kind"] == "Capability"
        assert spec["metadata"]["name"] == "test-agent"
        assert spec["metadata"]["author"] == "test-provider"
        assert len(spec["declares"]["tools"]) == 2

    def test_convert_capabilities_to_tools(self) -> None:
        """Test that capabilities are converted to tool declarations."""
        adapter = A2AAdapter()
        card = AgentCard(
            name="multi-agent",
            url="https://example.com/multi",
            capabilities=["process", "analyze", "report"],
        )
        spec = adapter.from_agent_card(card)
        tool_names = [t["name"] for t in spec["declares"]["tools"]]
        assert "process" in tool_names
        assert "analyze" in tool_names
        assert "report" in tool_names

    def test_convert_capability_name_sanitization(self) -> None:
        """Test that capability names are sanitized."""
        adapter = A2AAdapter()
        card = AgentCard(
            name="sanitize-agent",
            url="https://example.com/sanitize",
            capabilities=["process Data", "my_capability", "special-chars"],
        )
        spec = adapter.from_agent_card(card)
        tool_names = [t["name"] for t in spec["declares"]["tools"]]
        assert "process-data" in tool_names
        assert "my-capability" in tool_names
        assert "special-chars" in tool_names

    def test_convert_with_authentication(self) -> None:
        """Test converting Agent Card with authentication."""
        adapter = A2AAdapter()
        card = AgentCard(
            name="auth-agent",
            url="https://example.com/auth",
            capabilities=["secure-action"],
            authentication={"type": "bearer", "header": "Authorization"},
        )
        spec = adapter.from_agent_card(card)
        assert spec["signature"]["algorithm"] == "required"
        assert "authentication" in spec["constraints"]

    def test_convert_without_authentication(self) -> None:
        """Test converting Agent Card without authentication."""
        adapter = A2AAdapter()
        card = AgentCard(
            name="no-auth-agent",
            url="https://example.com/noauth",
            capabilities=["public-action"],
        )
        spec = adapter.from_agent_card(card)
        assert spec["signature"]["algorithm"] == "none"


class TestA2AAdapterDiscoverCapabilities:
    """Tests for A2AAdapter.discover_capabilities()."""

    def test_discover_returns_empty_list(self) -> None:
        """Test that discover returns empty list (stub implementation)."""
        adapter = A2AAdapter()
        result = adapter.discover_capabilities("https://example.com/agent")
        assert result == []


class TestA2AAdapterDelegate:
    """Tests for A2AAdapter.delegate()."""

    def test_delegate_creates_record(self) -> None:
        """Test creating a delegation record."""
        from agentpkg.policy.models import DelegationPolicy
        adapter = A2AAdapter()
        policy = DelegationPolicy(
            allow_delegation=True,
            max_depth=2,
            require_approval=False,
            allowed_targets=["agent-a", "agent-b"],
        )
        result = adapter.delegate("my-capability", "https://target-agent.com", policy)
        assert result["capability"] == "my-capability"
        assert result["target"] == "https://target-agent.com"
        assert result["status"] == "pending"
        assert result["policy"]["allow"] is True
        assert result["policy"]["maxDepth"] == 2

    def test_delegate_with_approval_required(self) -> None:
        """Test delegation with approval requirement."""
        from agentpkg.policy.models import DelegationPolicy
        adapter = A2AAdapter()
        policy = DelegationPolicy(
            allow_delegation=True,
            require_approval=True,
        )
        result = adapter.delegate("approvable-cap", "https://target.com", policy)
        assert result["policy"]["requireApproval"] is True


class TestAgentCard:
    """Tests for AgentCard model."""

    def test_create_minimal_agent_card(self) -> None:
        """Test creating Agent Card with minimal fields."""
        card = AgentCard(
            name="minimal-agent",
            url="https://example.com",
        )
        assert card.name == "minimal-agent"
        assert card.description == ""
        assert card.capabilities == []

    def test_create_full_agent_card(self) -> None:
        """Test creating Agent Card with all fields."""
        card = AgentCard(
            name="full-agent",
            url="https://example.com/full",
            description="A full agent card",
            capabilities=["cap1", "cap2"],
            version="2.0.0",
            provider="Full Corp",
            authentication={"type": "api-key"},
        )
        assert card.version == "2.0.0"
        assert card.provider == "Full Corp"
        assert card.authentication is not None

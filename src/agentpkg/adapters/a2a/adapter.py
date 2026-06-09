"""A2A adapter for capability discovery and delegation."""
from __future__ import annotations

from typing import Any

from ...policy import DelegationPolicy
from .models import AgentCard, CapabilitySummary


class A2AAdapter:
    """Maps A2A Agent Cards to capability specs."""

    def from_agent_card(self, card: AgentCard) -> dict[str, Any]:
        """Convert A2A Agent Card to capability-spec format."""
        tools = []
        for cap in card.capabilities:
            tool_name = cap.lower().replace(" ", "-").replace("_", "-")
            tools.append({
                "name": tool_name,
                "description": f"Capability: {cap}",
                "parameters": [],
                "riskLevel": "medium",
            })
        signature_req = bool(card.authentication)
        spec: dict[str, Any] = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {
                "name": card.name,
                "version": card.version,
                "description": card.description,
                "author": card.provider,
                "tags": card.capabilities,
            },
            "signature": {
                "algorithm": "required" if signature_req else "none",
                "digest": None,
                "certificate": None,
            },
            "declares": {"tools": tools},
            "constraints": {
                "networkAccess": "restricted",
                "fileSystemAccess": "none",
                "deniedTools": [],
            },
            "lifecycle": {
                "autoEnable": False,
                "defaultPriority": 50,
                "canary": {"enabled": False, "rolloutPercent": 0},
            },
        }
        if card.authentication:
            spec["constraints"]["authentication"] = card.authentication
        return spec

    def discover_capabilities(self, agent_url: str) -> list[CapabilitySummary]:
        """Discover capabilities from an A2A Agent endpoint (stub)."""
        return []

    def delegate(
        self,
        capability_name: str,
        target_agent_url: str,
        policy: DelegationPolicy,
    ) -> dict[str, Any]:
        """Create a delegation record with policy constraints."""
        return {
            "capability": capability_name,
            "target": target_agent_url,
            "policy": {
                "allow": policy.allow_delegation,
                "maxDepth": policy.max_depth,
                "requireApproval": policy.require_approval,
                "allowedTargets": policy.allowed_targets,
            },
            "status": "pending",
        }

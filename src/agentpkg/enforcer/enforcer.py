"""Runtime capability enforcement for AgentPkg."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from agentpkg.enforcer.models import (
    AuditEvent,
    EnforcementDecision,
    LoadedCapability,
    RiskLevel,
    TrustLevel,
)
from agentpkg.enforcer.rate_limiter import SlidingWindowRateLimiter
from agentpkg.spec.models import CapabilitySpec


class RuntimeEnforcer:
    """Enforces capability boundaries at runtime."""

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.fail_closed = self.config.get("fail_closed", True)
        self._loaded_capabilities: dict[str, LoadedCapability] = {}
        self._rate_limiter = SlidingWindowRateLimiter()
        self._runtime_rules: dict[str, dict[str, Any]] = {}

    def load_capability(self, spec_dict: dict) -> LoadedCapability:
        """Load a capability spec and build runtime rules."""
        spec = CapabilitySpec(**spec_dict)
        name = spec.metadata.name

        trust_level = self._determine_trust_level(spec)
        if trust_level == TrustLevel.UNSIGNED and self.fail_closed:
            raise ValueError(f"Cannot load unsigned capability {name} in fail-closed mode")

        loaded = LoadedCapability(
            spec=spec_dict,
            loaded_at=datetime.now(timezone.utc),
            trust_level=trust_level,
            session_count=0,
        )
        self._loaded_capabilities[name] = loaded
        self._build_runtime_rules(spec)

        return loaded

    def _determine_trust_level(self, spec: CapabilitySpec) -> TrustLevel:
        if not spec.signature:
            return TrustLevel.UNSIGNED
        if spec.signature.certificate:
            return TrustLevel.VERIFIED
        return TrustLevel.SIGNED

    def _build_runtime_rules(self, spec: CapabilitySpec) -> None:
        name = spec.metadata.name
        rules: dict[str, Any] = {
            "version": spec.metadata.version,
            "denied_tools": set(spec.constraints.deniedTools) if spec.constraints else set(),
            "denied_namespaces": set(spec.constraints.deniedNamespaces) if spec.constraints else set(),
            "network_access": spec.constraints.networkAccess.value if spec.constraints else "restricted",
            "fs_access": spec.constraints.fileSystemAccess.value if spec.constraints else "read-only",
            "env_vars": set(spec.constraints.envVarAccess) if spec.constraints else set(),
            "max_execution_time": spec.constraints.maxExecutionTime if spec.constraints else None,
            "tools": {},
            "hooks": {},
        }

        if spec.declares:
            for tool in spec.declares.tools:
                rules["tools"][tool.name] = {
                    "risk_level": tool.riskLevel.value,
                    "requires_approval": tool.requiresApproval,
                    "destructive": tool.destructive,
                    "rate_limit": tool.rateLimit.model_dump() if tool.rateLimit else None,
                    "parameters": [p.model_dump() for p in tool.parameters],
                }
            for hook in spec.declares.hooks:
                rules["hooks"][hook.name] = {
                    "trigger": hook.trigger.value,
                    "selector": hook.selector,
                    "action": hook.action,
                    "priority": hook.priority,
                }

        self._runtime_rules[name] = rules

    def check_tool_call(
        self, capability_name: str, tool: str, params: dict
    ) -> EnforcementDecision:
        """Check if a tool call is allowed."""
        if capability_name not in self._runtime_rules:
            return self._deny(f"Capability {capability_name} not loaded", params)

        rules = self._runtime_rules[capability_name]

        if tool in rules["denied_tools"]:
            return self._deny(f"Tool {tool} is denied", params)

        if tool not in rules["tools"]:
            return self._deny(f"Tool {tool} not declared", params)

        tool_info = rules["tools"][tool]
        risk_level = tool_info["risk_level"]

        if tool_info["requires_approval"]:
            return self._deny_requires_approval(tool, params, risk_level, capability_name)

        if tool_info["rate_limit"]:
            rl = tool_info["rate_limit"]
            key = f"{capability_name}:{tool}"
            if not self._rate_limiter.check(key, rl["maxCalls"], rl["windowMinutes"]):
                return self._deny(f"Rate limit exceeded for {tool}", params, risk_level)

        if self._check_risk_threshold(risk_level):
            return self._allow(f"Tool {tool} allowed (risk: {risk_level})", params, risk_level, capability_name, tool)

        return self._allow(f"Tool {tool} allowed", params, risk_level, capability_name, tool)

    def check_hook_fire(
        self, capability_name: str, hook: str, context: dict
    ) -> EnforcementDecision:
        """Check if a hook fire is allowed."""
        if capability_name not in self._runtime_rules:
            return self._deny(f"Capability {capability_name} not loaded", context)

        rules = self._runtime_rules[capability_name]

        if hook not in rules["hooks"]:
            return self._deny(f"Hook {hook} not declared", context)

        hook_info = rules["hooks"][hook]

        if hook_info["selector"]:
            if not self._eval_selector(hook_info["selector"], context):
                return self._deny(f"Hook {hook} selector did not match", context)

        return self._allow(
            f"Hook {hook} allowed",
            context,
            RiskLevel.LOW.value,
            capability_name,
            None,
            hook,
        )

    def check_constraint(
        self, capability_name: str, action: str, target: str
    ) -> EnforcementDecision:
        """Check if an action violates constraints."""
        if capability_name not in self._runtime_rules:
            return self._deny(f"Capability {capability_name} not loaded", {})

        rules = self._runtime_rules[capability_name]

        if action == "network":
            if rules["network_access"] == "none":
                return self._deny("Network access denied", {"target": target})
        elif action == "filesystem":
            if rules["fs_access"] == "none":
                return self._deny("Filesystem access denied", {"target": target})
        elif action == "namespace":
            if target in rules["denied_namespaces"]:
                return self._deny(f"Namespace {target} denied", {"target": target})
        elif action == "envvar":
            if target not in rules["env_vars"]:
                return self._deny(f"Env var {target} not allowed", {"target": target})

        return self._allow(f"Action {action} allowed", {"target": target})

    def _check_risk_threshold(self, risk_level: str) -> bool:
        threshold = self.config.get("risk_threshold", RiskLevel.HIGH.value)
        risk_order = [RiskLevel.LOW.value, RiskLevel.MEDIUM.value, RiskLevel.HIGH.value, RiskLevel.CRITICAL.value]
        return risk_order.index(risk_level) <= risk_order.index(threshold)

    def _eval_selector(self, selector: str, context: dict) -> bool:
        try:
            if "tool.name" in selector:
                match = re.search(r"tool\.name\s*==\s*['\"](.+?)['\"]", selector)
                if match:
                    return context.get("tool", {}).get("name") == match.group(1)
            return True
        except Exception:
            return False

    def _deny(
        self,
        reason: str,
        params: dict,
        risk_level: str = RiskLevel.LOW.value,
        capability_name: str = "",
        tool: str | None = None,
        hook: str | None = None,
    ) -> EnforcementDecision:
        return EnforcementDecision(
            allowed=False,
            reason=reason,
            modified_params=None,
            audit_event=AuditEvent(
                timestamp=datetime.now(timezone.utc),
                event_type="tool_denied",
                capability=capability_name,
                tool=tool,
                hook=hook,
                params=params,
                decision="denied",
                reason=reason,
                risk_level=risk_level,
            ),
            risk_level=risk_level,
        )

    def _deny_requires_approval(
        self,
        tool: str,
        params: dict,
        risk_level: str,
        capability_name: str,
    ) -> EnforcementDecision:
        return EnforcementDecision(
            allowed=False,
            reason="requires_approval",
            modified_params=None,
            audit_event=AuditEvent(
                timestamp=datetime.now(timezone.utc),
                event_type="tool_requires_approval",
                capability=capability_name,
                tool=tool,
                params=params,
                decision="pending_approval",
                risk_level=risk_level,
            ),
            risk_level=risk_level,
        )

    def _allow(
        self,
        reason: str,
        params: dict,
        risk_level: str = RiskLevel.LOW.value,
        capability_name: str = "",
        tool: str | None = None,
        hook: str | None = None,
        action: str | None = None,
        target: str | None = None,
    ) -> EnforcementDecision:
        return EnforcementDecision(
            allowed=True,
            reason=reason,
            modified_params=None,
            audit_event=AuditEvent(
                timestamp=datetime.now(timezone.utc),
                event_type="tool_allowed",
                capability=capability_name,
                tool=tool,
                hook=hook,
                action=action,
                target=target,
                params=params,
                decision="allowed",
                reason=reason,
                risk_level=risk_level,
            ),
            risk_level=risk_level,
        )

    def unload_capability(self, capability_name: str) -> bool:
        """Unload a capability."""
        if capability_name in self._loaded_capabilities:
            del self._loaded_capabilities[capability_name]
            if capability_name in self._runtime_rules:
                del self._runtime_rules[capability_name]
            return True
        return False

    def get_loaded_capabilities(self) -> list[str]:
        """List all loaded capability names."""
        return list(self._loaded_capabilities.keys())

"""Policy engine for capability evaluation."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .models import PolicyDecision, PolicyRule


class PolicyEngine:
    """OPA-style policy evaluation engine."""

    def __init__(self, policy_dir: Path | None = None):
        self.rules: list[PolicyRule] = []
        self._built_in_rules: list[PolicyRule] = [
            PolicyRule(
                name="critical_risk_requires_approval",
                description="riskLevel=critical tools must require approval",
                severity="deny",
                condition='declares.tools[?riskLevel="critical"].requiresApproval==true',
                message="Critical tools must require approval",
            ),
            PolicyRule(
                name="no_full_network_access",
                description="full network access is not allowed",
                severity="deny",
                condition='constraints.networkAccess=="full"',
                message="Full network access is not allowed",
            ),
            PolicyRule(
                name="no_full_filesystem_access",
                description="read-write filesystem without audit is not allowed",
                severity="deny",
                condition='constraints.fileSystemAccess=="read-write" and constraints.audit.logLevel!="detailed"',
                message="read-write filesystem access requires detailed audit logging",
            ),
            PolicyRule(
                name="canary_limit",
                description="canary rollout percent cannot exceed 50",
                severity="deny",
                condition="lifecycle.canary.rolloutPercent > 50",
                message="Canary rollout percent cannot exceed 50",
            ),
            PolicyRule(
                name="auto_enable_limit",
                description="autoEnable=true with high priority is risky",
                severity="warn",
                condition='lifecycle.autoEnable==true and lifecycle.defaultPriority > 60',
                message="autoEnable=true with defaultPriority > 60 is risky",
            ),
            PolicyRule(
                name="denied_tools_valid",
                description="denied tools must exist in declared tools",
                severity="warn",
                condition="_denied_tools_valid",
                message="deniedTools must be in declared tools",
            ),
            PolicyRule(
                name="signature_required_for_production",
                description="production environment requires signature",
                severity="deny",
                condition='environment=="production" and signature.digest==null',
                message="Production environment requires signature",
            ),
        ]
        if policy_dir:
            self._load_dir(policy_dir)

    def _load_dir(self, policy_dir: Path) -> None:
        if not policy_dir.exists():
            return
        for path in policy_dir.glob("*.yaml"):
            self.load_policy(path)

    def evaluate(self, spec_dict: dict, context: dict | None = None) -> PolicyDecision:
        """Evaluate all rules against a capability spec."""
        denials: list[str] = []
        warnings: list[str] = []
        conditions: list[str] = []
        ctx = context or {}
        ctx["environment"] = ctx.get("environment", "production")
        all_rules = self._built_in_rules + self.rules
        all_rules.sort(key=lambda r: (["deny", "warn", "allow"].index(r.severity)))
        for rule in all_rules:
            result = self._eval_rule(rule, spec_dict, ctx)
            if rule.severity == "deny" and result:
                denials.append(rule.message)
            elif rule.severity == "warn" and result:
                warnings.append(rule.message)
            if result:
                conditions.append(rule.name)
        return PolicyDecision(
            allowed=len(denials) == 0,
            denials=denials,
            warnings=warnings,
            conditions=conditions,
        )

    def _eval_rule(self, rule: PolicyRule, spec: dict, ctx: dict) -> bool:
        cond = rule.condition
        if cond == "_denied_tools_valid":
            declared_names = {t.get("name") for t in spec.get("declares", {}).get("tools", [])}
            denied_names = set(spec.get("constraints", {}).get("deniedTools", []))
            return bool(denied_names - declared_names)
        if cond == 'environment=="production" and signature.digest==null':
            return ctx.get("environment") == "production" and not spec.get("signature", {}).get("digest")
        if "==" in cond:
            try:
                left, right = cond.split("==", 1)
                right = right.strip('"')
                val = self._get_nested(spec, left.strip())
                return str(val) == right
            except (ValueError, KeyError):
                return False
        if ">" in cond and "<" not in cond:
            try:
                left, right = cond.split(">", 1)
                return float(self._get_nested(spec, left.strip())) > float(right.strip())
            except (ValueError, KeyError, TypeError):
                return False
        return False

    def _get_nested(self, d: dict, path: str) -> Any:
        parts = path.split(".")
        val = d
        for part in parts:
            if isinstance(val, dict):
                val = val.get(part, {})
            else:
                return None
        return val

    def load_policy(self, policy_path: Path) -> None:
        """Load external policy file."""
        import yaml
        with open(policy_path) as f:
            data = yaml.safe_load(f)
        if "rules" in data:
            for r in data["rules"]:
                self.rules.append(PolicyRule(**r))

    def add_rule(self, rule: PolicyRule) -> None:
        """Add a custom rule."""
        self.rules.append(rule)

    def list_rules(self) -> list[PolicyRule]:
        """List all rules."""
        return self._built_in_rules + self.rules

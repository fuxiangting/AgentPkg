"""Unit tests for PolicyEngine."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentpkg.policy.engine import PolicyEngine
from agentpkg.policy.models import PolicyRule, PolicyDecision


class TestPolicyEngineBuiltinRules:
    """Tests for PolicyEngine built-in rules."""

    def test_network_full_deny(self, sample_spec_dict: dict) -> None:
        """Test full network access is denied."""
        engine = PolicyEngine()
        sample_spec_dict["constraints"]["networkAccess"] = "full"
        decision = engine.evaluate(sample_spec_dict)
        assert decision.allowed is False
        assert any("Full network access" in d for d in decision.denials)

    def test_restricted_network_allowed(self, sample_spec_dict: dict) -> None:
        """Test restricted network access is allowed."""
        engine = PolicyEngine()
        sample_spec_dict["constraints"]["networkAccess"] = "restricted"
        decision = engine.evaluate(sample_spec_dict)
        assert decision.allowed is True

    def test_production_requires_signature_deny(self, sample_spec_dict: dict) -> None:
        """Test production environment requires signature."""
        engine = PolicyEngine()
        sample_spec_dict["signature"] = {"algorithm": "none", "digest": None}
        context = {"environment": "production"}
        decision = engine.evaluate(sample_spec_dict, context)
        assert decision.allowed is False

    def test_production_with_signature_allowed(self, spec_dict_with_signature: dict) -> None:
        """Test production with signature is allowed."""
        engine = PolicyEngine()
        context = {"environment": "production"}
        decision = engine.evaluate(spec_dict_with_signature, context)
        assert decision.allowed is True

    def test_non_production_no_signature_allowed(self, minimal_spec_dict: dict) -> None:
        """Test non-production environment allows unsigned."""
        engine = PolicyEngine()
        context = {"environment": "development"}
        decision = engine.evaluate(minimal_spec_dict, context)
        assert decision.allowed is True

    def test_canary_over_50_percent_deny(self, sample_spec_dict: dict) -> None:
        """Test canary rollout over 50% is denied."""
        engine = PolicyEngine()
        sample_spec_dict["lifecycle"]["canary"] = {"enabled": True, "rolloutPercent": 75}
        decision = engine.evaluate(sample_spec_dict)
        assert decision.allowed is False

    def test_canary_under_50_percent_allowed(self, sample_spec_dict: dict) -> None:
        """Test canary rollout under 50% is allowed."""
        engine = PolicyEngine()
        sample_spec_dict["lifecycle"]["canary"] = {"enabled": True, "rolloutPercent": 30}
        decision = engine.evaluate(sample_spec_dict)
        assert decision.allowed is True


class TestPolicyEngineAddRule:
    """Tests for PolicyEngine.add_rule()."""

    def test_add_custom_rule(self) -> None:
        """Test adding a custom rule."""
        engine = PolicyEngine()
        custom_rule = PolicyRule(
            name="custom-rule",
            description="Custom rule",
            severity="warn",
            condition='metadata.name==""',
            message="Name required",
        )
        engine.add_rule(custom_rule)
        assert len(engine.rules) >= 1
        assert any(r.name == "custom-rule" for r in engine.rules)

    def test_list_rules_includes_builtin(self) -> None:
        """Test that list_rules includes built-in rules."""
        engine = PolicyEngine()
        rules = engine.list_rules()
        assert len(rules) >= 7


class TestPolicyEngineLoadPolicy:
    """Tests for PolicyEngine.load_policy()."""

    def test_load_external_policy(self, tmp_path: Path) -> None:
        """Test loading external policy file."""
        policy_file = tmp_path / "custom-policy.yaml"
        policy_data = {
            "rules": [
                {
                    "name": "external-rule",
                    "description": "Loaded from file",
                    "severity": "warn",
                    "condition": 'metadata.description==""',
                    "message": "Add a description",
                }
            ]
        }
        with open(policy_file, "w") as f:
            yaml.dump(policy_data, f)
        engine = PolicyEngine()
        engine.load_policy(policy_file)
        assert len(engine.rules) == 1
        assert engine.rules[0].name == "external-rule"


class TestPolicyEngineContext:
    """Tests for PolicyEngine context handling."""

    def test_environment_context(self, minimal_spec_dict: dict) -> None:
        """Test that environment context affects evaluation."""
        engine = PolicyEngine()
        minimal_spec_dict["signature"] = {"algorithm": "none"}
        context_dev = {"environment": "development"}
        context_prod = {"environment": "production"}
        decision_dev = engine.evaluate(minimal_spec_dict, context_dev)
        decision_prod = engine.evaluate(minimal_spec_dict, context_prod)
        assert decision_dev.allowed is True
        assert decision_prod.allowed is False


class TestPolicyEngineDecision:
    """Tests for PolicyDecision structure."""

    def test_decision_has_all_fields(self, sample_spec_dict: dict) -> None:
        """Test that decision has all expected fields."""
        engine = PolicyEngine()
        decision = engine.evaluate(sample_spec_dict)
        assert isinstance(decision.allowed, bool)
        assert isinstance(decision.denials, list)
        assert isinstance(decision.warnings, list)
        assert isinstance(decision.conditions, list)

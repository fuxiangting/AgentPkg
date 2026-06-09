"""End-to-end integration tests for AgentPkg."""
from __future__ import annotations

from pathlib import Path
import tarfile

import pytest
import yaml

from agentpkg.sdk import AgentPkgClient, ClientConfig, EnforcerSession
from agentpkg.spec.validator import SpecValidator
from agentpkg.policy.engine import PolicyEngine
from agentpkg.policy.models import PolicyRule, DelegationPolicy
from agentpkg.adapters.mcp.models import MCPConfig, MCPToolSchema
from agentpkg.adapters.a2a.models import AgentCard


class TestE2EInitBuildSignPublish:
    """End-to-end test: init -> build -> sign -> publish."""

    def test_full_workflow(self, tmp_path: Path) -> None:
        """Test the complete capability lifecycle."""
        client = AgentPkgClient(config=ClientConfig(
            registry_path=str(tmp_path / "registry"),
            audit_db_path=str(tmp_path / "audit.db"),
            fail_closed=False,
        ))

        cap_name = "e2e-capability"
        cap_dir = client.init(cap_name, template="tool", output_dir=tmp_path)
        assert cap_dir.exists()

        bundle = client.build(cap_dir)
        assert bundle is not None

        signing_key, verification_key = client.generate_keypair()
        bundle.bundle_path = tmp_path / "signed-e2e"
        bundle.bundle_path.mkdir(parents=True, exist_ok=True)
        signed_bundle = client.sign(bundle, signing_key)
        assert client.verify(signed_bundle, verification_key) is True

    def test_workflow_with_custom_tool(self, tmp_path: Path) -> None:
        """Test workflow with custom tool configuration."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))

        cap_dir = client.init("custom-tool-cap", template="full", output_dir=tmp_path)

        spec_path = cap_dir / "capability-spec.yaml"
        with open(spec_path) as f:
            spec = yaml.safe_load(f)

        spec["declares"]["tools"][0]["riskLevel"] = "high"
        spec["declares"]["tools"][0]["requiresApproval"] = True
        with open(spec_path, "w") as f:
            yaml.dump(spec, f)

        bundle = client.build(cap_dir)
        assert bundle.spec.metadata.name == "custom-tool-cap"

        signing_key, verification_key = client.generate_keypair()
        bundle.bundle_path = tmp_path / "signed-custom"
        bundle.bundle_path.mkdir(parents=True, exist_ok=True)
        client.sign(bundle, signing_key)
        assert client.verify(bundle, verification_key) is True


class TestE2EValidateBuildEnforce:
    """End-to-end test: validate -> build -> enforce."""

    def test_validate_and_enforce(self, tmp_path: Path) -> None:
        """Test validation followed by enforcement."""
        spec_dict = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {
                "name": "enforce-test",
                "version": "1.0.0",
                "description": "Enforcement test capability",
            },
            "declares": {
                "tools": [
                    {
                        "name": "safe-tool",
                        "description": "A safe tool",
                        "parameters": [],
                        "riskLevel": "low",
                        "requiresApproval": False,
                    },
                    {
                        "name": "risky-tool",
                        "description": "A risky tool",
                        "parameters": [],
                        "riskLevel": "high",
                        "requiresApproval": True,
                    },
                ],
                "hooks": [],
                "promptFragments": [],
                "memoryHooks": [],
            },
            "constraints": {
                "deniedTools": [],
                "networkAccess": "restricted",
                "fileSystemAccess": "read-only",
            },
            "lifecycle": {
                "autoEnable": False,
                "defaultPriority": 50,
            },
        }

        validator = SpecValidator()
        validation_result = validator.validate(spec_dict)
        assert validation_result.valid is True

        lint_warnings = validator.lint(spec_dict)
        assert isinstance(lint_warnings, list)

        client = AgentPkgClient(config=ClientConfig(fail_closed=False))
        client.load_spec_dict(spec_dict)

        safe_decision = client.check_tool_call("enforce-test", "safe-tool", {})
        assert safe_decision.allowed is True

        risky_decision = client.check_tool_call("enforce-test", "risky-tool", {})
        assert risky_decision.allowed is False
        assert risky_decision.audit_event is not None

        network_decision = client.check_constraint("enforce-test", "network", "https://example.com")
        assert network_decision.allowed is True


class TestE2EPolicyEnforcement:
    """End-to-end test: policy engine integration."""

    def test_policy_blocks_violations(self, tmp_path: Path) -> None:
        """Test that policy engine blocks spec violations."""
        engine = PolicyEngine()

        bad_spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "bad-cap", "version": "1.0.0"},
            "declares": {
                "tools": [{
                    "name": "critical-tool",
                    "description": "Critical",
                    "parameters": [],
                    "riskLevel": "critical",
                    "requiresApproval": False,
                }],
            },
            "constraints": {"networkAccess": "full"},
            "signature": {"algorithm": "none"},
            "lifecycle": {"canary": {"enabled": True, "rolloutPercent": 75}},
        }

        decision = engine.evaluate(bad_spec, {"environment": "production"})
        assert decision.allowed is False
        assert len(decision.denials) >= 2

        good_spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "good-cap", "version": "1.0.0"},
            "declares": {
                "tools": [{
                    "name": "safe-tool",
                    "description": "Safe",
                    "parameters": [],
                    "riskLevel": "low",
                    "requiresApproval": False,
                }],
            },
            "constraints": {"networkAccess": "restricted"},
            "signature": {"algorithm": "ed25519", "digest": "abc123"},
            "lifecycle": {"canary": {"enabled": True, "rolloutPercent": 10}},
        }

        decision = engine.evaluate(good_spec, {"environment": "production"})
        assert decision.allowed is True

    def test_custom_policy_rules(self, tmp_path: Path) -> None:
        """Test custom policy rules integration."""
        engine = PolicyEngine()

        custom_rule = PolicyRule(
            name="require-description",
            description="Capabilities must have descriptions",
            severity="deny",
            condition='metadata.description==""',
            message="Description is required",
        )
        engine.add_rule(custom_rule)

        spec_no_desc = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "no-desc", "version": "1.0.0"},
        }
        decision = engine.evaluate(spec_no_desc)
        assert decision.allowed is False


class TestE2EMCPAdapter:
    """End-to-end test: MCP adapter integration."""

    def test_mcp_to_capability(self, tmp_path: Path) -> None:
        """Test converting MCP server to capability."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))

        config = MCPConfig(
            server_name="data-processor",
            command="python -m mcp.data",
            transport="stdio",
            env={"API_KEY": "secret"},
        )
        tools = [
            MCPToolSchema(
                name="fetch-data",
                description="Fetch data from API",
                inputSchema={
                    "type": "object",
                    "required": ["url"],
                    "properties": {
                        "url": {"type": "string", "description": "Data URL"},
                    },
                },
            ),
            MCPToolSchema(
                name="process-data",
                description="Process fetched data",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "data": {"type": "string"},
                    },
                },
            ),
        ]

        scan_result = client.scan_mcp(config)
        assert scan_result is not None

        spec = client._mcp_adapter.from_mcp_server(config, tools)
        assert spec["metadata"]["name"] == "data-processor"
        assert len(spec["declares"]["tools"]) == 2

        # fetch-data has URL param so it's high risk and requires approval
        client.load_spec_dict(spec)

        # High risk tool with URL should require approval
        fetch_decision = client.check_tool_call("data-processor", "fetch-data", {"url": "https://api.example.com"})
        assert fetch_decision.allowed is False
        assert fetch_decision.reason == "requires_approval"

        # process-data should be allowed
        process_decision = client.check_tool_call("data-processor", "process-data", {"data": "test"})
        assert process_decision.allowed is True


class TestE2EA2AAdapter:
    """End-to-end test: A2A adapter integration."""

    def test_agent_card_to_capability(self, tmp_path: Path) -> None:
        """Test converting A2A Agent Card to capability."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))

        card = AgentCard(
            name="data-agent",
            url="https://agent.example.com",
            description="Data processing agent",
            capabilities=["fetch", "process", "store"],
            version="1.0.0",
            provider="Example Corp",
        )

        spec = client._a2a_adapter.from_agent_card(card)
        assert spec["metadata"]["name"] == "data-agent"
        assert len(spec["declares"]["tools"]) == 3

        client.load_spec_dict(spec)

        fetch_decision = client.check_tool_call("data-agent", "fetch", {})
        assert fetch_decision.allowed is True


class TestE2EEnforcerSession:
    """End-to-end test: EnforcerSession integration."""

    def test_session_workflow(self, tmp_path: Path) -> None:
        """Test EnforcerSession workflow."""
        client = AgentPkgClient(config=ClientConfig(fail_closed=False))

        spec_dict = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {"name": "session-test", "version": "1.0.0"},
            "declares": {
                "tools": [{
                    "name": "session-tool",
                    "description": "Session tool",
                    "parameters": [],
                    "riskLevel": "low",
                    "requiresApproval": False,
                }],
            },
        }

        with EnforcerSession(client, "session-test", spec_dict=spec_dict) as session:
            loaded = client.loaded_capabilities()
            assert "session-test" in loaded

            decision = session.call_tool("session-tool", {"arg": "value"})
            assert decision.allowed is True

            hook_decision = session.fire_hook("test-hook", {"tool": {"name": "session-tool"}})
            assert hook_decision.allowed is False

            check_decision = session.check("network", "https://example.com")
            assert check_decision.allowed is True

        unloaded = client.loaded_capabilities()
        assert "session-test" not in unloaded


class TestE2EComplexScenario:
    """End-to-end test: Complex realistic scenario."""

    def test_full_agent_capability_lifecycle(self, tmp_path: Path) -> None:
        """Test a realistic agent capability lifecycle."""
        client = AgentPkgClient(config=ClientConfig(
            fail_closed=False,
            risk_threshold="high",
        ))

        cap_dir = client.init("data-agent", template="full", output_dir=tmp_path)

        spec_path = cap_dir / "capability-spec.yaml"
        with open(spec_path) as f:
            spec = yaml.safe_load(f)

        spec["metadata"]["description"] = "Data processing agent capability"
        spec["declares"]["tools"] = [
            {
                "name": "fetch-data",
                "description": "Fetch data from URLs",
                "parameters": [
                    {"name": "url", "type": "string", "required": True, "description": "Data URL"},
                ],
                "riskLevel": "high",
                "requiresApproval": True,
            },
            {
                "name": "process-data",
                "description": "Process fetched data",
                "parameters": [
                    {"name": "data", "type": "string", "required": True},
                ],
                "riskLevel": "medium",
                "requiresApproval": False,
            },
            {
                "name": "store-result",
                "description": "Store processed result",
                "parameters": [
                    {"name": "result", "type": "string", "required": True},
                ],
                "riskLevel": "low",
                "requiresApproval": False,
            },
        ]

        spec["declares"]["hooks"] = [
            {
                "name": "validate-url",
                "trigger": "before_tool_call",
                "selector": 'tool.name == "fetch-data"',
                "action": "validate",
                "priority": 100,
            },
        ]

        spec["constraints"]["networkAccess"] = "restricted"
        spec["constraints"]["fileSystemAccess"] = "read-only"
        spec["constraints"]["envVarAccess"] = ["API_KEY"]

        spec["audit"]["logLevel"] = "detailed"

        spec["lifecycle"]["autoEnable"] = False
        spec["lifecycle"]["defaultPriority"] = 50
        spec["lifecycle"]["canary"] = {"enabled": True, "rolloutPercent": 10}

        spec["signature"] = {
            "algorithm": "ed25519",
            "digest": "test-digest-value",
        }

        with open(spec_path, "w") as f:
            yaml.dump(spec, f)

        validation_result = client.validate_spec(spec)
        assert validation_result.valid is True

        lint_warnings = client.lint_spec(spec)
        assert isinstance(lint_warnings, list)

        policy_engine = PolicyEngine()
        policy_decision = policy_engine.evaluate(spec, {"environment": "production"})
        assert policy_decision.allowed is True

        bundle = client.build(cap_dir)
        assert bundle is not None

        signing_key, verification_key = client.generate_keypair()
        bundle.bundle_path = tmp_path / "signed-data-agent"
        bundle.bundle_path.mkdir(parents=True, exist_ok=True)
        client.sign(bundle, signing_key)
        assert client.verify(bundle, verification_key) is True

        output_path = tmp_path / "data-agent-0.1.0.apkg"
        client.pack(bundle, output_path)
        assert output_path.exists()

        client.load_spec_dict(spec)
        loaded = client.loaded_capabilities()
        assert "data-agent" in loaded

        process_decision = client.check_tool_call("data-agent", "process-data", {"data": "test"})
        assert process_decision.allowed is True

        fetch_decision = client.check_tool_call("data-agent", "fetch-data", {"url": "https://example.com"})
        assert fetch_decision.allowed is False
        assert fetch_decision.audit_event.decision == "pending_approval"

        denied_decision = client.check_constraint("data-agent", "network", "https://untrusted.com")
        assert denied_decision.allowed is True  # Network access is restricted, not denied

        client.unload("data-agent")
        unloaded = client.loaded_capabilities()
        assert "data-agent" not in unloaded

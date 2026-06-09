"""Unit tests for MCPAdapter."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentpkg.adapters.mcp.adapter import MCPAdapter
from agentpkg.adapters.mcp.models import MCPConfig, MCPToolSchema, SecurityScanResult


class TestMCPAdapterFromMCPServer:
    """Tests for MCPAdapter.from_mcp_server()."""

    def test_convert_simple_tool(self) -> None:
        """Test converting a simple MCP tool."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="test-server",
            command="python -m mcp.test",
            transport="stdio",
        )
        tools = [
            MCPToolSchema(
                name="simple-tool",
                description="A simple tool",
                inputSchema={"type": "object", "properties": {}},
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["apiVersion"] == "v1"
        assert spec["kind"] == "Capability"
        assert spec["metadata"]["name"] == "test-server"
        assert len(spec["declares"]["tools"]) == 1
        assert spec["declares"]["tools"][0]["name"] == "simple-tool"

    def test_infer_risk_level_low(self) -> None:
        """Test risk level inference for low-risk tools."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="safe-server", command="python -m mcp.safe")
        tools = [
            MCPToolSchema(
                name="get-info",
                description="Get some information",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                },
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["declares"]["tools"][0]["riskLevel"] == "low"

    def test_infer_risk_level_medium(self) -> None:
        """Test risk level inference for medium-risk tools."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="write-server", command="python -m mcp.write")
        tools = [
            MCPToolSchema(
                name="write-data",
                description="Write data to storage",
                inputSchema={"type": "object", "properties": {}},
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["declares"]["tools"][0]["riskLevel"] == "medium"

    def test_infer_risk_level_high_with_url(self) -> None:
        """Test risk level inference for tools with URL parameters."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="api-server", command="python -m mcp.api")
        tools = [
            MCPToolSchema(
                name="fetch-url",
                description="Fetch from URL",
                inputSchema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                },
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["declares"]["tools"][0]["riskLevel"] == "high"

    def test_infer_risk_level_high_with_destructive(self) -> None:
        """Test risk level inference for destructive actions."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="admin-server", command="python -m mcp.admin")
        tools = [
            MCPToolSchema(
                name="delete-record",
                description="Delete a record from database",
                inputSchema={"type": "object", "properties": {}},
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["declares"]["tools"][0]["riskLevel"] == "high"

    def test_requires_approval_for_high_risk(self) -> None:
        """Test that high risk tools require approval."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="risky-server", command="python -m mcp.risky")
        tools = [
            MCPToolSchema(
                name="execute-command",
                description="Execute a shell command with url parameter",
                inputSchema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                },
            )
        ]
        spec = adapter.from_mcp_server(config, tools)
        assert spec["declares"]["tools"][0]["requiresApproval"] is True

    def test_schema_to_params(self) -> None:
        """Test converting JSON schema to parameters."""
        adapter = MCPAdapter()
        schema = {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "description": "The name"},
                "count": {"type": "integer", "description": "Number of items", "default": 10},
            },
        }
        params = adapter._schema_to_params(schema)
        assert len(params) == 2
        assert params[0]["name"] == "name"
        assert params[0]["required"] is True
        assert params[1]["name"] == "count"
        assert params[1]["default"] == 10


class TestMCPAdapterScanSecurity:
    """Tests for MCPAdapter.scan_security()."""

    def test_scan_empty_config(self) -> None:
        """Test scanning an empty MCP config."""
        adapter = MCPAdapter()
        config = MCPConfig(server_name="empty-server", command="echo test")
        result = adapter.scan_security(config)
        assert isinstance(result, SecurityScanResult)
        assert result.ssrf_vulnerable is False

    def test_scan_sensitive_env_vars(self) -> None:
        """Test detecting sensitive environment variables."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="secure-server",
            command="python -m mcp.server",
            env={"API_TOKEN": "secret123", "HOME": "/home/user"},
        )
        result = adapter.scan_security(config)
        assert len(result.recommendations) > 0

    def test_scan_ssrf_vulnerable(self) -> None:
        """Test detecting SSRF vulnerability with curl/wget."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="fetch-server",
            command="curl -s $URL",
            env={},
        )
        result = adapter.scan_security(config)
        assert result.ssrf_vulnerable is True
        assert any("SSRF" in r for r in result.recommendations)

    def test_scan_auth_required(self) -> None:
        """Test detecting auth requirement."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="auth-server",
            command="python -m mcp.auth",
            env={},
        )
        result = adapter.scan_security(config)
        assert result.auth_required is True

    def test_scan_rate_limited(self) -> None:
        """Test detecting rate limiting configuration."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="api-server",
            command="python -m mcp.api",
            env={"RATE_LIMIT": "100"},
        )
        result = adapter.scan_security(config)
        assert result.rate_limited is True

    def test_scan_data_sensitivity(self) -> None:
        """Test detecting data sensitivity."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="payment",
            command="python -m mcp.payment",
            env={},
        )
        result = adapter.scan_security(config)
        assert result.data_sensitivity == "confidential"


class TestMCPAdapterWrap:
    """Tests for MCPAdapter.wrap()."""

    def test_wrap_creates_directory(self, tmp_path: Path) -> None:
        """Test that wrap creates the output directory."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="wrap-test",
            command="python -m mcp.test",
            transport="stdio",
        )
        tools = [
            MCPToolSchema(
                name="test-tool",
                description="Test tool",
                inputSchema={"type": "object", "properties": {}},
            )
        ]
        output_dir = tmp_path / "wrapped-capability"
        result = adapter.wrap(config, tools, output_dir)
        assert result.exists()
        assert (result / "capability-spec.yaml").exists()
        assert (result / "mcp-mapping.json").exists()

    def test_wrap_creates_valid_spec(self, tmp_path: Path) -> None:
        """Test that wrap creates a valid capability spec."""
        adapter = MCPAdapter()
        config = MCPConfig(
            server_name="spec-test",
            command="python -m mcp.spec",
            transport="stdio",
        )
        tools = [
            MCPToolSchema(
                name="spec-tool",
                description="Spec tool",
                inputSchema={"type": "object", "properties": {}},
            )
        ]
        output_dir = tmp_path / "spec-capability"
        adapter.wrap(config, tools, output_dir)
        spec_path = output_dir / "capability-spec.yaml"
        with open(spec_path) as f:
            spec = yaml.safe_load(f)
        assert spec["apiVersion"] == "v1"
        assert spec["metadata"]["name"] == "spec-test"

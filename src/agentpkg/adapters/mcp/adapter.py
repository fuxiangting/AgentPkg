"""MCP adapter for wrapping MCP servers as capabilities."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .models import MCPConfig, MCPToolSchema, SecurityScanResult


class MCPAdapter:
    """Wraps MCP servers as AgentPkg capabilities."""

    SENSITIVE_ENV_KEYS = {"password", "secret", "token", "key", "api_key", "private", "credential"}

    def from_mcp_server(self, server_config: MCPConfig, tools: list[MCPToolSchema]) -> dict[str, Any]:
        """Convert MCP server tools to capability-spec format."""
        declared_tools = []
        for tool in tools:
            risk_level = self._infer_risk_level(tool)
            requires_approval = risk_level in ("high", "critical")
            declared_tools.append({
                "name": tool.name,
                "description": tool.description,
                "parameters": self._schema_to_params(tool.inputSchema),
                "riskLevel": risk_level,
                "requiresApproval": requires_approval,
                "rateLimit": {"maxCalls": 60, "windowMinutes": 60} if risk_level == "high" else None,
                "destructive": False,
            })
        spec = {
            "apiVersion": "v1",
            "kind": "Capability",
            "metadata": {
                "name": server_config.server_name,
                "version": "1.0.0",
                "description": f"MCP server: {server_config.server_name}",
                "tags": ["mcp", server_config.transport],
            },
            "signature": {"algorithm": "none", "digest": None, "certificate": None},
            "declares": {"tools": declared_tools},
            "constraints": {
                "networkAccess": "restricted",
                "fileSystemAccess": "none",
                "envVarAccess": list(server_config.env.keys()),
                "deniedTools": [],
            },
            "audit": {"logLevel": "standard", "retentionDays": 90, "exportTo": ["sqlite"]},
            "lifecycle": {
                "autoEnable": False,
                "defaultPriority": 50,
                "canary": {"enabled": False, "rolloutPercent": 0},
            },
        }
        return spec

    def _infer_risk_level(self, tool: MCPToolSchema) -> str:
        schema = tool.inputSchema
        props = schema.get("properties", {})
        has_url = any("url" in k.lower() or "uri" in k.lower() or "endpoint" in k.lower() for k in props)
        if has_url:
            return "high"
        desc_lower = tool.description.lower()
        if any(k in desc_lower for k in ["delete", "remove", "destroy", "drop", "exec", "sudo"]):
            return "high"
        if any(k in desc_lower for k in ["write", "create", "update", "modify", "deploy"]):
            return "medium"
        return "low"

    def _schema_to_params(self, schema: dict) -> list[dict]:
        params = []
        required = set(schema.get("required", []))
        for name, spec in schema.get("properties", {}).items():
            params.append({
                "name": name,
                "type": spec.get("type", "string"),
                "required": name in required,
                "description": spec.get("description", ""),
                "default": spec.get("default"),
            })
        return params

    def scan_security(self, server_config: MCPConfig) -> SecurityScanResult:
        """Scan MCP server configuration for security issues."""
        result = SecurityScanResult()
        env = server_config.env
        has_sensitive = any(k.lower() in self.SENSITIVE_ENV_KEYS or v and len(v) > 0 for k, v in env.items())
        if has_sensitive and "auth" not in server_config.server_name.lower():
            result.recommendations.append("Consider using authentication for servers with sensitive env vars")
        if env.get("ALLOWED_URLS"):
            result.recommendations.append("Server supports URL allowlisting - verify configuration")
        command_lower = server_config.command.lower()
        if "curl" in command_lower or "wget" in command_lower:
            result.ssrf_vulnerable = True
            result.recommendations.append("Server uses curl/wget - potential SSRF risk")
        if "api" in server_config.server_name.lower() or "auth" in server_config.server_name.lower():
            result.auth_required = True
        if "rate" in str(env).lower() or "limit" in str(env).lower():
            result.rate_limited = True
        if server_config.server_name in ("github", "slack", "database", "payment"):
            result.data_sensitivity = "confidential"
        return result

    def wrap(self, server_config: MCPConfig, tools: list[MCPToolSchema], output_dir: Path) -> Path:
        """Create a complete capability package from MCP server config."""
        output_dir.mkdir(parents=True, exist_ok=True)
        spec = self.from_mcp_server(server_config, tools)
        import yaml
        with open(output_dir / "capability-spec.yaml", "w") as f:
            yaml.dump(spec, f, default_flow_style=False)
        mapping = {
            "mcp_server": server_config.model_dump(),
            "tools": [{"mcp_name": t.name, "capability_name": t.name} for t in tools],
        }
        with open(output_dir / "mcp-mapping.json", "w") as f:
            import json
            json.dump(mapping, f, indent=2)
        return output_dir

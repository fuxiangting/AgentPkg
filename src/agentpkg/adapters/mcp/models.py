"""MCP adapter models."""
from __future__ import annotations

from pydantic import BaseModel, Field


class MCPConfig(BaseModel):
    """Configuration for an MCP server."""
    server_name: str
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    transport: str = "stdio"  # stdio | sse


class MCPToolSchema(BaseModel):
    """Schema for an MCP tool."""
    name: str
    description: str = ""
    inputSchema: dict = Field(default_factory=dict)


class SecurityScanResult(BaseModel):
    """Result of security scanning an MCP server."""
    ssrf_vulnerable: bool = False
    auth_required: bool = False
    rate_limited: bool = False
    data_sensitivity: str = "public"
    recommendations: list[str] = Field(default_factory=list)

"""MCP adapter for wrapping MCP servers as capabilities."""
from __future__ import annotations

from .models import MCPConfig, MCPToolSchema, SecurityScanResult
from .adapter import MCPAdapter

__all__ = ["MCPConfig", "MCPToolSchema", "SecurityScanResult", "MCPAdapter"]

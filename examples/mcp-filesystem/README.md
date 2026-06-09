# MCP Filesystem Adapter Example

Demonstrates how to package a Model Context Protocol (MCP) server as an AgentPkg capability.

## Overview

This example shows how to:
- Define an MCP server configuration
- Package MCP tools as AgentPkg capabilities
- Use `agentpkg mcp-scan` to auto-generate capability specs

## MCP Configuration

The `mcp-config.json` defines a filesystem MCP server:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-filesystem", "/workspace"],
      "description": "File system access via MCP",
      "capabilities": ["read", "write", "list"],
      "enabled": true
    }
  }
}
```

## MCP Server Options

| Server Type     | Command                          | Capabilities          |
|-----------------|----------------------------------|-----------------------|
| filesystem      | @modelcontextprotocol/server-filesystem | read, write, list |
| github          | @modelcontextprotocol/server-github  | issues, repos, search |
| brave-search    | @modelcontextprotocol/server-brave-search | search          |
| slack           | @modelcontextprotocol/server-slack    | channels, messages |

## Scanning MCP Servers

Use `agentpkg mcp-scan` to discover and package MCP servers:

```bash
# Scan for available MCP servers
agentpkg mcp-scan

# Scan specific server
agentpkg mcp-scan --server filesystem

# Auto-generate capability spec
agentpkg mcp-scan --generate --output mcp-filesystem.capability.yaml
```

The scan will:
1. Detect installed MCP servers
2. Extract server metadata and capabilities
3. Generate AgentPkg-compatible capability specification

## Manual Packaging

Alternatively, manually create the capability spec:

```bash
# Import MCP config
agentpkg mcp-import mcp-config.json

# Package for distribution
agentpkg pack --source mcp-filesystem/
```

## MCP Tools Available

After installation, the agent will have access to:

| Tool        | Description                    |
|-------------|--------------------------------|
| fs_read     | Read file contents             |
| fs_write    | Write content to file          |
| fs_list     | List directory contents        |
| fs_create_dir | Create directory             |
| fs_delete   | Delete file or directory       |

## Security Considerations

- MCP servers have full file system access
- Consider restricting ALLOWED_DIRECTORIES
- Review server permissions before enabling
- Use read-only mode when possible

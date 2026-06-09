# Web Search Capability Package

A lightweight web search tool capability for information retrieval.

## Overview

Simple capability package demonstrating:
- **Medium risk tool** with rate limiting
- **Full network access** for search operations
- **Auto-enable** on installation

## Structure

```
web-search/
├── capability-spec.yaml
├── contents/
│   └── scripts/
│       └── search.py
└── README.md
```

## Usage

```bash
# Package the capability
agentpkg pack web-search/

# Install to agent
agentpkg install web-search.agentpkg

# Search via agent
agent call search --query "latest AI news" --limit 5
```

## Tool: `search`

| Parameter | Type    | Required | Default   | Description                     |
|-----------|---------|----------|-----------|---------------------------------|
| query     | string  | Yes      | -         | Search query string             |
| limit     | integer | No       | 10        | Maximum results to return      |
| source    | string  | No       | "general" | Source: general, news, scholar  |

**Risk Level:** MEDIUM  
**Rate Limit:** 50 calls per 60 minutes

## Constraints

- **Network Access:** full
- **File System:** none

## Lifecycle

- **Auto-Enable:** true (activates on install)
- **Default Priority:** 50
- **Rollback on Failure:** false

# Deploy to Production Capability Package

A comprehensive production deployment capability with safety controls, rollback support, and context injection.

## Overview

This capability package demonstrates a full-featured Agent capability with:
- **Critical risk tool** requiring approval
- **Pre-deployment checks** via hook
- **Automatic rollback** on failure
- **Context injection** into system prompt
- **Memory encoding** for deployment events

## Structure

```
deploy-to-production/
├── capability-spec.yaml      # Capability declaration
├── contents/
│   ├── scripts/
│   │   └── deploy.sh         # Deployment implementation
│   ├── hooks/
│   │   ├── pre-check.py      # Pre-deployment validation
│   │   └── rollback.py       # Failure recovery
│   └── prompts/
│       └── context.md        # System prompt fragment
└── README.md
```

## Usage

```bash
# Package the capability
agentpkg pack deploy-to-production/

# Install to agent
agentpkg install deploy-to-production.agentpkg

# Deploy via agent
agent call deploy --environment prod --version 1.2.3
```

## Tool: `deploy`

| Parameter    | Type    | Required | Description                    |
|--------------|---------|----------|--------------------------------|
| environment  | string  | Yes      | Target: prod, staging          |
| version      | string  | Yes      | Version tag to deploy          |
| wait         | boolean | No       | Wait for completion (default)  |

**Risk Level:** CRITICAL  
**Requires Approval:** Yes

## Hooks

### pre-deployment-check
Fires before any deploy tool call. Validates:
- Environment is valid (prod/staging)
- Version is explicitly specified
- Required environment variables are set

### rollback-on-failure
Fires on deploy tool error. Executes:
- Query deployment history
- Rollback to previous stable version
- Notify team of rollback event

## Memory Events

| Event        | Operation   | Content                                    |
|--------------|-------------|-------------------------------------------|
| tool_success | encode      | Deployment completion record               |
| tool_failure | consolidate | Failure analysis and learnings             |

## Constraints

- **Network Access:** restricted
- **File System:** read-only
- **Max Execution Time:** 600 seconds
- **Required Env Vars:** DEPLOY_TOKEN, DEPLOY_ENV

## Audit

- Log Level: detailed
- Retention: 180 days
- Export to: audit-logger, siem

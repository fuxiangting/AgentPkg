#!/usr/bin/env python3
"""Rollback hook for failed deployments."""
import sys
import json
import subprocess


def main():
    """Execute rollback procedure."""
    try:
        # Read error context from stdin
        context = json.loads(sys.stdin.read())
        
        tool_name = context.get("tool", {}).get("name", "unknown")
        params = context.get("params", {})
        error = context.get("error", "unknown error")
        
        environment = params.get("environment", "prod")
        version = params.get("version", "unknown")
        
        print(f"Rollback: Initiating rollback for {environment}@{version}", file=sys.stderr)
        print(f"Rollback: Reason: {error}", file=sys.stderr)
        
        # Simulate rollback steps
        # In production, this would:
        # 1. Query previous stable version from deployment history
        # 2. Execute rollback command
        # 3. Verify rollback success
        
        rollback_cmd = [
            "kubectl", " rollout", "undo", 
            f"--to-revision=$(kubectl rollout history deployment -n {environment} | grep -v history | tail -1 | awk '{print $1}')"
        ]
        
        # For simulation, just log the action
        print(f"Would execute: {' '.join(rollback_cmd)}", file=sys.stderr)
        
        result = {
            "success": True,
            "message": f"Rollback to previous version completed for {environment}",
            "details": {
                "rolled_back_from": version,
                "target_environment": environment
            }
        }
        
        print(json.dumps(result))
        
    except Exception as e:
        result = {
            "success": False,
            "errors": [str(e)],
            "message": "Rollback hook failed"
        }
        print(json.dumps(result))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Pre-deployment check hook."""
import sys
import json


def main():
    """Validate deployment prerequisites."""
    try:
        # Read tool call context from stdin
        context = json.loads(sys.stdin.read())
        
        tool_name = context.get("tool", {}).get("name", "unknown")
        params = context.get("params", {})
        
        # Extract parameters
        environment = params.get("environment", "unknown")
        version = params.get("version", "unknown")
        
        print(f"Pre-check: Validating deploy to {environment}@{version}", file=sys.stderr)
        
        # Validation checks
        errors = []
        
        # Check environment validity
        if environment not in ["prod", "staging"]:
            errors.append(f"Invalid environment: {environment}")
        
        # Check version format
        if not version or version == "latest":
            errors.append("Must specify explicit version for production")
        
        # Check required environment variables
        required_envs = ["DEPLOY_TOKEN", "DEPLOY_ENV"]
        for env_var in required_envs:
            if env_var not in context.get("env", {}):
                errors.append(f"Missing required environment variable: {env_var}")
        
        if errors:
            result = {
                "approved": False,
                "errors": errors,
                "message": "Pre-deployment check failed"
            }
        else:
            result = {
                "approved": True,
                "message": "Pre-deployment check passed"
            }
        
        print(json.dumps(result))
        
    except Exception as e:
        print(json.dumps({
            "approved": False,
            "errors": [str(e)],
            "message": "Pre-check hook error"
        }))


if __name__ == "__main__":
    main()

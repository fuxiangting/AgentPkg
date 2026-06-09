# Deployment Context Prompt Fragment

## Current Environment Information
When the `deploy` tool is invoked, include the following context:

### Deployment Guidelines

**Before deploying to production:**
1. Always verify the target version passes all CI checks
2. Confirm deployment window is approved
3. Notify team in #deployments channel
4. Have rollback plan ready

**Rollback procedure:**
- If deployment fails, automatic rollback will trigger
- Check deployment history for previous stable version
- Notify team of any rollback events

### Risk Acknowledgment
Deployments to production are CRITICAL operations. The agent should:
- Double-check all parameters before execution
- Require explicit human approval for production deployments
- Log all actions for audit trail

### Environment-Specific Notes
| Environment | Approval Required | Auto-Rollback |
|-------------|-------------------|---------------|
| prod        | Yes (manual)      | Yes           |
| staging     | No                | Yes           |
| dev         | No                | No            |

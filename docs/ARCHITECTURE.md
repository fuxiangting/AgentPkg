# AgentPkg Architecture

## 1. Design Philosophy

AgentPkg follows one principle: **capabilities are the atomic unit of Agent governance**. Just as npm packages made JavaScript dependency management tractable, and Docker images made deployment reproducible, AgentPkg makes Agent capabilities auditable, versionable, and safe to distribute.

Three observations drive the design:

1. **You can't govern what you can't package** — Agent capabilities (skills, tools, hooks, prompt fragments) are scattered across codebases, env vars, and database rows with no standard artifact format
2. **Capabilities need cryptographic provenance** — Without signatures and content-addressable storage, any MCP server can claim to be anything
3. **Runtime enforcement is the last mile** — A capability spec is just a document until the runtime ensures it can only do what it declares

## 2. System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Developer CLI                         │
│   agentpkg init / build / publish / install / run / audit   │
├──────────┬──────────┬──────────┬──────────┬────────────────┤
│  spec    │ builder  │ registry │ enforcer │     policy     │
│          │          │          │          │                │
│ • YAML   │ • pack   │ • CAS    │ • scope  │ • OPA-style   │
│ • schema │ • sign   │ • verify │ • limit  │ • admission   │
│ • validate│ • hash  │ • version│ • sandbox│ • rollback    │
│ • lint   │ • bundle │ • search │ • audit  │ • canary      │
├──────────┴──────────┴──────────┴──────────┴────────────────┤
│                    Audit Bus (OTLP-native)                    │
│   every capability load / tool call / hook fire → event     │
├──────────────────────┬──────────────────────────────────────┤
│    MCP Adapter       │          A2A Adapter                  │
│  • auto-wrap MCP     │  • Agent Card → Capability Spec      │
│    servers as caps   │  • cross-agent capability discovery   │
│  • security scan     │  • A2A delegation policies            │
├──────────────────────┴──────────────────────────────────────┤
│                      Storage Backends                        │
│  ┌─────────────────┬──────────────────┬──────────────────┐ │
│  │ Local (SQLite)  │ Remote (S3/HTTP) │ Enterprise (PG)  │ │
│  └─────────────────┴──────────────────┴──────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

## 3. Capability Spec (capability-spec.yaml)

The central artifact. Every capability package contains one:

```yaml
apiVersion: v1
kind: Capability

metadata:
  name: deploy-to-production
  version: 1.2.3
  description: "Deploy project to production with safety checks"
  author: devops-team
  license: MIT
  repository: https://github.com/org/deploy-cap
  tags: [deploy, production, kubernetes]

signature:
  algorithm: sigstore
  certificate: "-----BEGIN CERTIFICATE-----..."
  digest: sha256:a1b2c3...

compatibility:
  agentFramework: ">=1.0.0"    # framework version constraint
  runtime: "python>=3.10"       # runtime requirement
  capabilities:                  # required peer capabilities
    - name: kubectl-access
      version: ">=1.0.0"

# What this capability CAN do (allowlist)
declares:
  tools:
    - name: kubectl-rollout
      description: "Rollout restart deployment"
      parameters:
        - name: deployment
          type: string
          required: true
        - name: namespace
          type: string
          default: default
      riskLevel: high              # low | medium | high | critical
      requiresApproval: true       # must get human approval before execution
      rateLimit:
        maxCalls: 5
        windowMinutes: 60
      destructive: true            # flag for destructive operations

  hooks:
    - name: pre-deploy-check
      trigger: before_tool_call
      selector: "tool.name == 'kubectl-rollout'"
      action: validate
      priority: 100

  promptFragments:
    - name: deploy-context
      description: "Context about current deployment state"
      inject: system_prompt
      condition: "topic contains 'deploy'"

  memoryHooks:
    - event: tool_success
      selector: "tool.name == 'kubectl-rollout'"
      operation: encode            # CogMem operation
      content: "Deployed {deployment} to {namespace}"

# What this capability CANNOT do (hard boundary)
constraints:
  deniedTools:
    - kubectl-delete               # never allow delete
  deniedNamespaces:
    - kube-system                  # never touch system namespace
  maxExecutionTime: 300s           # 5 minute timeout
  networkAccess: restricted         # none | restricted | full
  fileSystemAccess: read-only       # none | read-only | read-write
  envVarAccess:                     # only these env vars
    - KUBECONFIG
    - DEPLOY_ENV

# Data classification
dataClassification:
  inputs:
    - type: config
      sensitivity: internal
    - type: credentials
      sensitivity: confidential
      handling: mask-in-logs
  outputs:
    - type: deployment-status
      sensitivity: internal

# Audit configuration
audit:
  logLevel: detailed               # minimal | standard | detailed
  retentionDays: 90
  exportTo: [otlp, file]          # audit bus targets

# Lifecycle
lifecycle:
  autoEnable: false                # require explicit enable
  defaultPriority: 60              # max for auto-generated rules
  canary:
    enabled: true
    rolloutPercent: 10             # enable for 10% of requests first
  rollbackOnFailure: true
  deprecationNotice: null          # set version when deprecated
  sunsetDate: null                 # set date for forced removal
```

## 4. Core Modules

### 4.1 Spec Module (spec/)

Responsible for:
- YAML schema definition and validation
- Default value filling and normalization
- Lint rules (unused tools, conflicting constraints, missing signatures)
- Schema evolution and backward compatibility checking

Key classes:
```python
class CapabilitySpec:
    """Parsed and validated capability specification."""
    metadata: CapabilityMetadata
    signature: CapabilitySignature
    compatibility: CompatibilityConstraints
    declares: CapabilityDeclarations
    constraints: CapabilityConstraints
    data_classification: DataClassification
    audit: AuditConfig
    lifecycle: LifecycleConfig

class SpecValidator:
    """Validates a CapabilitySpec against the schema."""
    def validate(spec: dict) -> ValidationResult
    def lint(spec: dict) -> list[LintWarning]

class SpecMigrator:
    """Migrates specs between API versions."""
    def migrate(spec: dict, target_version: str) -> dict
```

### 4.2 Builder Module (builder/)

Responsible for:
- Packing capability directory into agentpkg bundle (.apkg)
- Content-addressable hashing (sha256 of every file)
- Cryptographic signing (Sigstore/cosign compatible)
- Dependency resolution and lockfile generation
- Bundle structure:

```
my-capability-1.0.0.apkg/
├── capability-spec.yaml       # the manifest
├── contents/                  # actual files
│   ├── scripts/
│   │   └── deploy.sh
│   ├── prompts/
│   │   └── deploy-context.md
│   └── hooks/
│       └── pre-deploy-check.py
├── deps.lock                  # pinned dependencies
├── signatures/
│   ├── spec.sig               # signature of the spec
│   └── contents.manifest.sig  # signature of the file manifest
└── metadata.json              # bundle metadata (hashes, timestamps)
```

Key classes:
```python
class CapabilityBuilder:
    """Builds .apkg bundles from capability directories."""
    def init(name: str, template: str) -> Path         # scaffold new capability
    def build(capability_dir: Path) -> Bundle           # build bundle
    def sign(bundle: Bundle, key: SigningKey) -> Bundle  # sign bundle
    def verify(bundle: Bundle, key: VerificationKey) -> bool  # verify signature
```

### 4.3 Registry Module (registry/)

Responsible for:
- Content-addressable storage (SHA256 → blob)
- Version management (semver, with tag support)
- Search and discovery (full-text + semantic)
- Access control (public/private/org-scoped)
- Vulnerability scanning on ingest
- Deprecation and sunsetting

Key classes:
```python
class CapabilityRegistry:
    """Content-addressable capability registry."""
    def publish(bundle: Bundle) -> PublishResult
    def pull(name: str, version: str) -> Bundle
    def search(query: str, filters: dict) -> list[CapabilitySummary]
    def yank(name: str, version: str) -> None           # mark as unsafe
    def deprecate(name: str, version: str, notice: str) -> None
    def list_versions(name: str) -> list[str]

class LocalRegistry(CapabilityRegistry):
    """SQLite-backed local registry for development."""

class RemoteRegistry(CapabilityRegistry):
    """HTTP/S3-backed remote registry."""
```

### 4.4 Runtime Enforcer Module (enforcer/)

Responsible for:
- Loading capability specs into runtime enforcement rules
- Intercepting tool calls and checking against declared tools
- Enforcing constraints (denied tools, rate limits, timeouts)
- Sandboxing capability execution (resource isolation)
- Emitting enforcement events to audit bus

Key classes:
```python
class RuntimeEnforcer:
    """Enforces capability boundaries at runtime."""
    def load_capability(spec: CapabilitySpec) -> LoadedCapability
    def check_tool_call(tool: str, params: dict) -> EnforcementDecision
    def check_hook_fire(hook: str, context: dict) -> EnforcementDecision
    def check_constraint(action: str, target: str) -> EnforcementDecision

class EnforcementDecision:
    allowed: bool
    reason: str
    modified_params: dict | None    # if params were sanitized
    audit_event: AuditEvent

class SandboxManager:
    """Manages execution sandboxes for capability code."""
    def create_sandbox(spec: CapabilitySpec) -> SandboxHandle
    def execute(handle: SandboxHandle, code: str, timeout: int) -> ExecutionResult
    def destroy(handle: SandboxHandle) -> None
```

### 4.5 Audit Bus Module (audit/)

Responsible for:
- Structured event emission (OTLP-native)
- Event types: capability_load, tool_call, tool_result, hook_fire, constraint_violation, policy_decision, capability_error
- Queryable event store (SQLite local, PostgreSQL enterprise)
- Event aggregation and metrics
- Retention and archival policies

Event schema:
```json
{
  "timestamp": "2026-06-08T17:00:00Z",
  "event_type": "tool_call",
  "capability": "deploy-to-production",
  "version": "1.2.3",
  "tool": "kubectl-rollout",
  "params": {"deployment": "api-server", "namespace": "prod"},
  "decision": "allowed",
  "enforcer_version": "1.0.0",
  "session_id": "abc123",
  "trace_id": "def456",
  "risk_level": "high",
  "duration_ms": 234,
  "outcome": "success"
}
```

Key classes:
```python
class AuditBus:
    """Structured audit event bus with OTLP export."""
    def emit(event: AuditEvent) -> None
    def query(filters: AuditQuery) -> list[AuditEvent]
    def aggregate(metric: str, window: str) -> dict
    def export(format: str, since: datetime) -> Path

class AuditEvent:
    timestamp: datetime
    event_type: str
    capability: str
    version: str
    session_id: str
    trace_id: str
    payload: dict
```

### 4.6 Policy Sidecar Module (policy/)

Responsible for:
- Policy definition language (OPA/Rego-compatible DSL)
- Admission control: can this capability be loaded?
- Runtime policy: can this action proceed?
- Canary deployments: enable for N% of traffic
- Rollback: revert to previous version on failure
- Policy inheritance: child capabilities can't exceed parent scope

Policy example:
```rego
package agentpkg.policy

# Deny any capability with critical risk level that doesn't require approval
deny[msg] {
    input.declares.tools[_].riskLevel == "critical"
    not input.declares.tools[_].requiresApproval
    msg := "Critical tools must require approval"
}

# Deny capabilities that request full network access
deny[msg] {
    input.constraints.networkAccess == "full"
    msg := "Full network access is not allowed"
}

# Allow canary at 10% for new capabilities
allow_canary {
    input.lifecycle.canary.enabled == true
    input.lifecycle.canary.rolloutPercent <= 10
}
```

Key classes:
```python
class PolicyEngine:
    """OPA-style policy evaluation engine."""
    def evaluate(spec: CapabilitySpec, context: dict) -> PolicyDecision
    def load_policy(policy_path: Path) -> None
    def add_rule(rule: PolicyRule) -> None

class PolicyDecision:
    allowed: bool
    denials: list[str]
    warnings: list[str]
    conditions: list[str]      # conditions that must hold

class AdmissionController:
    """Controls which capabilities can be loaded."""
    def admit(spec: CapabilitySpec) -> AdmissionDecision
    def canary_filter(session_id: str, rollout_percent: float) -> bool
```

### 4.7 MCP Adapter (adapters/mcp/)

Responsible for:
- Auto-wrapping MCP servers as capability packages
- Generating capability-spec.yaml from MCP server metadata
- Security scanning: check for SSRF, auth requirements, rate limits
- MCP tool → declared tool mapping
- MCP resource → data classification mapping

Key classes:
```python
class MCPAdapter:
    """Wraps MCP servers as AgentPkg capabilities."""
    def from_mcp_server(config: MCPConfig) -> CapabilitySpec
    def scan_security(server: MCPConfig) -> SecurityScanResult
    def wrap(server: MCPConfig, output_dir: Path) -> Path

class SecurityScanResult:
    ssrf_vulnerable: bool
    auth_required: bool
    rate_limited: bool
    data_sensitivity: str
    recommendations: list[str]
```

### 4.8 A2A Adapter (adapters/a2a/)

Responsible for:
- A2A Agent Card → CapabilitySpec mapping
- Cross-agent capability discovery via A2A protocol
- Delegation policy: what can be delegated to remote agents
- A2A communication security and encryption

Key classes:
```python
class A2AAdapter:
    """Maps A2A Agent Cards to capability specs."""
    def from_agent_card(card: AgentCard) -> CapabilitySpec
    def discover_capabilities(agent_url: str) -> list[CapabilitySummary]
    def delegate(capability: str, target_agent: str, policy: DelegationPolicy) -> DelegationResult
```

### 4.9 CLI Module (cli/)

```bash
# Initialize a new capability
agentpkg init my-capability --template tool

# Build the capability package
agentpkg build ./my-capability

# Sign the package
agentpkg sign ./my-capability-1.0.0.apkg --key ~/.agentpkg/signing-key

# Publish to registry
agentpkg publish ./my-capability-1.0.0.apkg --registry http://registry.agentpkg.dev

# Install a capability
agentpkg install deploy-to-production --version 1.2.3

# Run a capability with enforcement
agentpkg run deploy-to-production --params '{"deployment": "api-server"}'

# Audit capability usage
agentpkg audit --capability deploy-to-production --last 24h

# Scan MCP server security
agentpkg mcp-scan ./mcp-config.json

# Generate capability spec from A2A Agent Card
agentpkg a2a-import https://agent.example.com/card

# Validate a capability spec
agentpkg lint ./capability-spec.yaml
```

## 5. Integration with Existing Projects

```
AgentPkg (Governance Layer)
│
├── AgentForge → exports Harness constraints as capability-spec constraints
│   └── Five-layer Harness → maps to declares/constraints/lifecycle
│
├── CogMem → provides memory_hooks for capability packages
│   └── encode/recall/consolidate/forget/reflect → memory hook events
│
├── easy-lagent → serves as runtime-enforcer execution backend
│   └── Tool execution → sandboxed within capability boundaries
│
├── Hermes → A2A adapter enables cross-agent capability distribution
│   └── Three-agent coordination → capability delegation policies
│
├── harness-skills → first-class capability packages published to registry
│   └── 5 skills → 5 capability packages with constraints
│
└── cogmem-skills → first-class capability packages with memory hooks
    └── 5 skills → 5 capability packages with memory_hooks
```

## 6. Security Model

### 6.1 Threat Model

| Threat | Mitigation |
|--------|-----------|
| Supply chain: malicious capability | Cryptographic signatures + registry verification |
| Capability escalation | Runtime enforcer checks every action against spec |
| Data exfiltration | Data classification + PII masking + network restrictions |
| Denial of service | Rate limits + execution timeouts + resource quotas |
| Dependency confusion | Namespace scoping + integrity verification |
| Stale/vulnerable capabilities | Deprecation notices + sunset dates + vulnerability scanning |

### 6.2 Trust Levels

| Level | Requirements | Allowed Actions |
|-------|-------------|-----------------|
| Unsigned | No signature | Load only in dev mode, no production |
| Signed | Valid signature from known author | Load with warnings, restricted tools |
| Verified | Signed + author in trust store | Full load, all declared tools |
| Audited | Verified + security review passed | Production deployment, canary eligible |

## 7. Data Flow

```
Developer                    Registry                  Runtime
    │                           │                         │
    │  1. agentpkg init         │                         │
    │  2. edit spec + code      │                         │
    │  3. agentpkg build        │                         │
    │  4. agentpkg sign         │                         │
    │  5. agentpkg publish ────►│ 6. verify signature     │
    │                           │ 7. scan for vulns       │
    │                           │ 8. store (CAS)          │
    │                           │                         │
    │                           │◄──── 9. agentpkg install│
    │                           │ 10. send bundle ───────►│
    │                           │                         │ 11. verify signature
    │                           │                         │ 12. load spec
    │                           │                         │ 13. admission control
    │                           │                         │ 14. enforce runtime
    │                           │                         │ 15. emit audit events
```

## 8. Configuration

```yaml
# ~/.agentpkg/config.yaml
registry:
  default: "https://registry.agentpkg.dev"
  local_cache: "~/.agentpkg/cache"
  auth:
    type: "token"  # token | oauth | none
    token: "${AGENTPKG_TOKEN}"

signing:
  default_key: "~/.agentpkg/signing-key"
  algorithm: "sigstore"

enforcer:
  enabled: true
  sandbox: "landlock"  # landlock | docker | none
  default_timeout: 300
  fail_closed: true    # deny on enforcement failure

audit:
  enabled: true
  backend: "sqlite"   # sqlite | postgres | otlp
  retention_days: 90
  otlp_endpoint: "http://localhost:4317"

policy:
  engine: "opa"       # opa | built-in
  policy_dir: "~/.agentpkg/policies"
  admission: "strict" # strict | permissive | disabled

mcp:
  auto_wrap: true
  security_scan: true
  trusted_servers: []

a2a:
  enabled: true
  discovery: "local"  # local | dns | registry
  delegation_policy: "require-approval"
```

## 9. Technology Stack

- **Core**: Python 3.10+ (Agent ecosystem mainstream)
- **CLI**: Click + Rich (beautiful terminal output)
- **Schema Validation**: Pydantic v2 + jsonschema
- **Signing**: Sigstore/cosign (OCI ecosystem compatible)
- **Content-Addressable Storage**: SHA256-based CAS
- **Registry Storage**: SQLite (local) / PostgreSQL (enterprise) / S3 (remote blobs)
- **Policy Engine**: OPA/Rego (via opa-python) or built-in DSL
- **Audit**: OpenTelemetry Python SDK (OTLP-native export)
- **Sandbox**: Landlock (Linux) / Docker (cross-platform)
- **Testing**: pytest + pytest-asyncio
- **MCP Integration**: mcp-sdk-python
- **A2A Integration**: a2a-sdk-python

## 10. Module Dependency Graph

```
spec ─────────────────────────────────────────────┐
  │                                                │
  ├──► builder (depends on spec for validation)    │
  │     │                                          │
  │     ├──► registry (depends on builder bundles) │
  │     │                                          │
  │     └──► enforcer (depends on spec for rules)  │
  │           │                                    │
  │           ├──► audit (receives events)         │
  │           │                                    │
  │           └──► policy (evaluates decisions)    │
  │                                                │
  ├──► adapters/mcp (generates specs)              │
  │                                                │
  └──► adapters/a2a (generates specs)              │
                                                   │
cli ──► uses all modules ◄────────────────────────┘
sdk ──► wraps cli + enforcer for programmatic use
```

## 11. Testing Strategy

| Level | Scope | Tools |
|-------|-------|-------|
| Unit | Individual functions/classes | pytest |
| Integration | Module interactions | pytest + fixtures |
| E2E | Full CLI workflows | subprocess + assertions |
| Security | Signing, verification, sandbox | pytest + security fixtures |
| Performance | Registry search, audit query | pytest-benchmark |

## 12. Design Decisions

| Decision | Rationale | Trade-off |
|----------|-----------|-----------|
| YAML for spec | Human-readable, familiar from K8s | Less strict than protobuf |
| Sigstore for signing | Industry standard, keyless signing possible | External dependency |
| SQLite as default local store | Zero-config, portable | Not distributed |
| OTLP for audit | Standardized, integrates with existing observability | Requires OTLP collector |
| Fail-closed enforcement | Security > convenience | May block valid operations |
| Content-addressable storage | Integrity by design, deduplication | Can't update in place |
| Capability-scoped constraints | Principle of least privilege | More spec boilerplate |
| Canary deployment built-in | Safe rollout in production | Adds lifecycle complexity |

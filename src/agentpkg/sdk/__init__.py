"""AgentPkg SDK - Python SDK for programmatic Agent capability management."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..spec import CapabilitySpec, SpecValidator, SpecMigrator, ValidationResult
from ..builder import CapabilityBuilder, Signer, SigningKey, VerificationKey, Bundle
from ..registry import LocalRegistry, RegistryConfig, PublishResult, CapabilitySummary
from ..enforcer import RuntimeEnforcer, EnforcementDecision, LoadedCapability
from ..audit import AuditBus, AuditConfig, AuditEvent, AuditQuery
from ..policy import PolicyEngine, PolicyRule, PolicyDecision, AdmissionController
from ..adapters.mcp import MCPAdapter, MCPConfig, SecurityScanResult
from ..adapters.a2a import A2AAdapter, AgentCard


@dataclass
class ClientConfig:
    """SDK client configuration."""
    registry_path: str = str(Path.home() / ".agentpkg" / "registry")
    audit_db_path: str = str(Path.home() / ".agentpkg" / "audit.db")
    fail_closed: bool = True
    risk_threshold: str = "high"
    auto_audit: bool = True


class AgentPkgClient:
    """High-level SDK client for AgentPkg.

    Provides a unified programming interface over all AgentPkg modules:
    spec validation, building, signing, registry, enforcement, audit, policy,
    and adapters (MCP, A2A).

    Usage:
        client = AgentPkgClient()
        # Create a capability
        client.init("my-capability", template="tool")
        # Build it
        bundle = client.build("./my-capability")
        # Sign it
        client.sign(bundle, key_path="./signing-key.pem")
        # Publish it
        client.publish("./my-capability-0.1.0.tar.gz")
        # Install and run with enforcement
        client.install("my-capability")
        loaded = client.load("./my-capability/capability-spec.yaml")
        decision = client.check_tool_call("my-capability", "my-tool", {"arg": "value"})
    """

    def __init__(self, config: ClientConfig | None = None):
        self.config = config or ClientConfig()
        self._builder = CapabilityBuilder()
        self._signer = Signer()
        self._validator = SpecValidator()
        self._migrator = SpecMigrator()
        self._enforcer = RuntimeEnforcer(
            config={"fail_closed": self.config.fail_closed,
                    "risk_threshold": self.config.risk_threshold}
        )
        self._policy_engine = PolicyEngine()
        self._mcp_adapter = MCPAdapter()
        self._a2a_adapter = A2AAdapter()
        self._registry: LocalRegistry | None = None

    # ── Spec Operations ──────────────────────────────────────────────

    def validate_spec(self, spec_dict: dict) -> ValidationResult:
        """Validate a capability spec dict."""
        return self._validator.validate(spec_dict)

    def validate_spec_file(self, path: str | Path) -> ValidationResult:
        """Validate a capability-spec.yaml file."""
        with open(path) as f:
            spec_dict = yaml.safe_load(f)
        return self.validate_spec(spec_dict)

    def lint_spec(self, spec_dict: dict) -> list:
        """Lint a capability spec for best practices."""
        return self._validator.lint(spec_dict)

    def migrate_spec(self, spec_dict: dict, target_version: str = "v1") -> dict:
        """Migrate a spec to a target API version."""
        return self._migrator.migrate(spec_dict, target_version)

    def parse_spec(self, spec_dict: dict) -> CapabilitySpec:
        """Parse a spec dict into a CapabilitySpec model."""
        return CapabilitySpec(**spec_dict)

    # ── Builder Operations ───────────────────────────────────────────

    def init(self, name: str, template: str = "tool", output_dir: str | Path = ".") -> Path:
        """Create a new capability scaffold."""
        return self._builder.init(name, template=template, output_dir=Path(output_dir))

    def build(self, capability_dir: str | Path, output: str | Path | None = None) -> Bundle:
        """Build a capability package from a directory."""
        bundle = self._builder.build(Path(capability_dir))
        if output:
            self._builder.pack(bundle, Path(output))
        return bundle

    def pack(self, bundle: Bundle, output_path: str | Path) -> Path:
        """Pack a bundle into a .tar.gz archive."""
        return self._builder.pack(bundle, Path(output_path))

    # ── Signing Operations ───────────────────────────────────────────

    def generate_keypair(self) -> tuple[SigningKey, VerificationKey]:
        """Generate an ed25519 signing keypair."""
        return self._signer.generate_keypair()

    def sign(self, bundle: Bundle, key: SigningKey) -> Bundle:
        """Sign a bundle with a signing key."""
        return self._signer.sign_bundle(bundle, key)

    def verify(self, bundle: Bundle, key: VerificationKey) -> bool:
        """Verify a bundle signature."""
        return self._signer.verify_bundle(bundle, key)

    def sign_with_key_file(self, bundle: Bundle, key_path: str | Path) -> Bundle:
        """Sign a bundle using a PEM key file."""
        key_data = Path(key_path).read_bytes()
        signing_key = SigningKey.from_pem(key_data)
        return self.sign(bundle, signing_key)

    # ── Registry Operations ──────────────────────────────────────────

    def _get_registry(self) -> LocalRegistry:
        if self._registry is None:
            config = RegistryConfig(storage_path=self.config.registry_path)
            self._registry = LocalRegistry(config)
        return self._registry

    def publish(self, bundle_path: str | Path, verify: bool = False) -> PublishResult:
        """Publish a package to the registry."""
        reg = self._get_registry()
        return asyncio.run(reg.publish(Path(bundle_path), verify=verify))

    def install(self, name: str, version: str | None = None) -> Path | None:
        """Install a capability from the registry."""
        reg = self._get_registry()
        return asyncio.run(reg.pull(name, version))

    def search(self, query: str, limit: int = 10) -> list[SearchResult]:
        """Search the registry for capabilities."""
        reg = self._get_registry()
        return asyncio.run(reg.search(query, limit=limit))

    def list_capabilities(self) -> list[CapabilitySummary]:
        """List all capabilities in the registry."""
        reg = self._get_registry()
        return asyncio.run(reg.list_capabilities())

    def yank(self, name: str, version: str) -> bool:
        """Yank a capability version from the registry."""
        reg = self._get_registry()
        return asyncio.run(reg.yank(name, version))

    # ── Enforcer Operations ──────────────────────────────────────────

    def load(self, spec_path: str | Path) -> LoadedCapability:
        """Load a capability spec into the enforcer."""
        with open(spec_path) as f:
            spec_dict = yaml.safe_load(f)
        return self._enforcer.load_capability(spec_dict)

    def load_spec_dict(self, spec_dict: dict) -> LoadedCapability:
        """Load a capability spec dict into the enforcer."""
        return self._enforcer.load_capability(spec_dict)

    def check_tool_call(self, capability_name: str, tool: str,
                        params: dict | None = None) -> EnforcementDecision:
        """Check if a tool call is allowed under enforcement."""
        return self._enforcer.check_tool_call(capability_name, tool, params or {})

    def check_hook_fire(self, capability_name: str, hook: str,
                        context: dict | None = None) -> EnforcementDecision:
        """Check if a hook fire is allowed."""
        return self._enforcer.check_hook_fire(capability_name, hook, context or {})

    def check_constraint(self, capability_name: str, action: str,
                         target: str) -> EnforcementDecision:
        """Check if an action violates constraints."""
        return self._enforcer.check_constraint(capability_name, action, target)

    def unload(self, capability_name: str) -> bool:
        """Unload a capability from the enforcer."""
        return self._enforcer.unload_capability(capability_name)

    def loaded_capabilities(self) -> list[str]:
        """List currently loaded capability names."""
        return self._enforcer.get_loaded_capabilities()

    # ── Policy Operations ────────────────────────────────────────────

    def add_policy_rule(self, rule: PolicyRule) -> None:
        """Add a policy rule."""
        self._policy_engine.add_rule(rule)

    def evaluate_policy(self, capability_name: str, context: dict) -> PolicyDecision:
        """Evaluate policy for a capability in a given context."""
        return self._policy_engine.evaluate(capability_name, context)

    # ── Audit Operations ─────────────────────────────────────────────

    def query_audit(self, query: AuditQuery) -> list[AuditEvent]:
        """Query audit events."""
        bus = AuditBus(AuditConfig(db_path=self.config.audit_db_path))
        return asyncio.run(bus.query(query))

    # ── MCP Adapter Operations ───────────────────────────────────────

    def scan_mcp(self, config: MCPConfig) -> SecurityScanResult:
        """Scan an MCP server config for security issues."""
        return self._mcp_adapter.scan_security(config)

    def package_mcp(self, config: MCPConfig, name: str | None = None) -> Bundle:
        """Package an MCP server as a capability."""
        return self._mcp_adapter.package_as_capability(config, name)

    # ── A2A Adapter Operations ───────────────────────────────────────

    def import_a2a_card(self, card_dict: dict) -> dict:
        """Import an A2A Agent Card."""
        return self._a2a_adapter.convert_agent_card(card_dict)


class EnforcerSession:
    """Context manager for an enforced capability session.

    Usage:
        client = AgentPkgClient()
        with EnforcerSession(client, "my-capability", spec_path="./spec.yaml") as session:
            decision = session.call_tool("my-tool", {"arg": "value"})
            if decision.allowed:
                # proceed with the tool call
                ...
    """

    def __init__(self, client: AgentPkgClient, capability_name: str,
                 spec_path: str | Path | None = None,
                 spec_dict: dict | None = None):
        self.client = client
        self.capability_name = capability_name
        self.spec_path = spec_path
        self.spec_dict = spec_dict
        self._loaded: LoadedCapability | None = None

    def __enter__(self) -> EnforcerSession:
        if self.spec_path:
            self._loaded = self.client.load(self.spec_path)
        elif self.spec_dict:
            self._loaded = self.client.load_spec_dict(self.spec_dict)
        else:
            raise ValueError("Provide spec_path or spec_dict")
        return self

    def __exit__(self, *args) -> None:
        if self._loaded:
            self.client.unload(self.capability_name)

    def call_tool(self, tool: str, params: dict | None = None) -> EnforcementDecision:
        """Check if a tool call is allowed."""
        return self.client.check_tool_call(self.capability_name, tool, params)

    def fire_hook(self, hook: str, context: dict | None = None) -> EnforcementDecision:
        """Check if a hook fire is allowed."""
        return self.client.check_hook_fire(self.capability_name, hook, context)

    def check(self, action: str, target: str) -> EnforcementDecision:
        """Check constraint for an action."""
        return self.client.check_constraint(self.capability_name, action, target)

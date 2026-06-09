"""AgentPkg CLI - Command-line interface for Agent capability management."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import click
import yaml

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.syntax import Syntax
    from rich.progress import Progress, SpinnerColumn, TextColumn
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

from ..spec import CapabilitySpec, SpecValidator, SpecMigrator
from ..builder import CapabilityBuilder, Signer, SigningKey, VerificationKey, Bundle
from ..registry import LocalRegistry, RegistryConfig
from ..enforcer import RuntimeEnforcer
from ..audit import AuditBus, AuditConfig as AuditCfg
from ..policy import PolicyEngine
from ..adapters.mcp import MCPAdapter, MCPConfig
from ..adapters.a2a import A2AAdapter

console = Console() if HAS_RICH else None


def _print(msg: str, style: str | None = None) -> None:
    if console:
        console.print(msg, style=style)
    else:
        click.echo(msg)


def _print_error(msg: str) -> None:
    if console:
        console.print(f"✗ {msg}", style="bold red")
    else:
        click.echo(f"Error: {msg}", file=sys.stderr)


def _print_success(msg: str) -> None:
    if console:
        console.print(f"✓ {msg}", style="bold green")
    else:
        click.echo(msg)


def _print_warning(msg: str) -> None:
    if console:
        console.print(f"⚠ {msg}", style="bold yellow")
    else:
        click.echo(f"Warning: {msg}")


@click.group()
@click.version_option(version="0.1.0", prog_name="agentpkg")
def cli() -> None:
    """AgentPkg - npm + Docker Registry for Agent Capabilities.

    Create, sign, publish, install, and govern Agent capabilities
    with built-in enforcement, audit, and policy control.
    """
    pass


@cli.command()
@click.argument("name")
@click.option("--template", "-t", default="tool",
              type=click.Choice(["tool", "hook", "full"]),
              help="Scaffold template type.")
@click.option("--output-dir", "-o", default=".", help="Output directory.")
def init(name: str, template: str, output_dir: str) -> None:
    """Create a new capability scaffold.

    NAME is the capability name (e.g. deploy-to-production).
    """
    builder = CapabilityBuilder(output_dir=output_dir)
    try:
        target = builder.init(name, template=template, output_dir=Path(output_dir))
        _print_success(f"Created capability scaffold at {target}")
        _print(f"  capability-spec.yaml  → capability declaration")
        _print(f"  contents/             → capability implementation")
        _print(f"\nNext: edit capability-spec.yaml, then run `agentpkg build {name}/`")
    except FileExistsError as e:
        _print_error(str(e))
        sys.exit(1)


@cli.command()
@click.argument("capability_dir", type=click.Path(exists=True))
@click.option("--output", "-o", default=None, help="Output .apkg path.")
@click.option("--strict", is_flag=True, help="Fail on lint warnings.")
def build(capability_dir: str, output: str | None, strict: bool) -> None:
    """Build a capability package from a directory.

    CAPABILITY_DIR must contain capability-spec.yaml.
    """
    cap_path = Path(capability_dir)
    builder = CapabilityBuilder()

    with _spinner("Building capability package..."):
        try:
            bundle = builder.build(cap_path)
        except FileNotFoundError as e:
            _print_error(str(e))
            sys.exit(1)
        except ValueError as e:
            _print_error(str(e))
            sys.exit(1)

    # Run linter
    spec_path = cap_path / "capability-spec.yaml"
    with open(spec_path) as f:
        spec_dict = yaml.safe_load(f)
    validator = SpecValidator()
    lint_results = validator.lint(spec_dict)

    if lint_results:
        _print("\nLint Results:", style="bold")
        for warning in lint_results:
            style_map = {"error": "bold red", "warning": "yellow", "info": "blue"}
            sty = style_map.get(warning.severity.value, "white")
            _print(f"  [{warning.severity.value}] {warning.rule}: {warning.message}", style=sty)

        if strict and any(w.severity.value == "error" for w in lint_results):
            _print_error("Build failed due to lint errors (--strict mode)")
            sys.exit(1)

    # Pack
    if output:
        out_path = Path(output)
    else:
        name = bundle.spec.metadata.name
        version = bundle.spec.metadata.version
        out_path = Path(f"{name}-{version}.apkg")

    with _spinner("Packing archive..."):
        builder.pack(bundle, out_path)

    _print_success(f"Built {out_path}")
    _print(f"  Spec hash: {bundle.manifest.spec_hash[:16]}...")
    _print(f"  Files:     {len(bundle.manifest.files)}")
    _print(f"  Algorithm: {bundle.manifest.algorithm}")
    _print(f"\nNext: `agentpkg sign {out_path}` to add a signature")


@cli.command()
@click.argument("bundle_path", type=click.Path(exists=True))
@click.option("--key", "-k", default=None, help="Path to signing key PEM file.")
@click.option("--generate-key", is_flag=True, help="Generate a new keypair.")
@click.option("--key-output", default=".", help="Directory to save generated keys.")
def sign(bundle_path: str, key: str | None, generate_key: bool, key_output: str) -> None:
    """Sign a capability package with ed25519.

    BUNDLE_PATH is the .tar.gz package to sign.
    """
    signer = Signer()

    if generate_key:
        signing_key, verification_key = signer.generate_keypair()
        key_dir = Path(key_output)
        key_dir.mkdir(parents=True, exist_ok=True)
        try:
            (key_dir / "signing-key.pem").write_bytes(signing_key.to_pem())
            (key_dir / "verification-key.pem").write_bytes(verification_key.to_pem())
            _print_success(f"Generated keypair in {key_dir}/")
        except ImportError:
            # Dev mode fallback
            (key_dir / "signing-key.bin").write_bytes(signing_key.key_bytes)
            (key_dir / "verification-key.bin").write_bytes(verification_key.key_bytes)
            _print_warning("cryptography library not installed, saved raw key bytes")
            _print(f"  Keys saved in {key_dir}/")
        return

    if not key:
        _print_error("Provide --key <path> or --generate-key")
        sys.exit(1)

    key_path = Path(key)
    if not key_path.exists():
        _print_error(f"Key file not found: {key_path}")
        sys.exit(1)

    _print_warning("Bundle signing from CLI requires unpacking; use SDK for full workflow")
    _print("See: from agentpkg.sdk import AgentPkgClient; client.sign(bundle_path, key_path)")


@cli.command()
@click.argument("bundle_path", type=click.Path(exists=True))
@click.option("--registry", "-r", default=None, help="Registry URL or local path.")
@click.option("--force", is_flag=True, help="Overwrite existing version.")
def publish(bundle_path: str, registry: str | None, force: bool) -> None:
    """Publish a capability package to a registry.

    BUNDLE_PATH is the signed .tar.gz package.
    """
    pkg_path = Path(bundle_path)
    if not pkg_path.exists():
        _print_error(f"Package not found: {pkg_path}")
        sys.exit(1)

    reg_path = Path(registry) if registry else Path.home() / ".agentpkg" / "registry"
    config = RegistryConfig(storage_path=str(reg_path))
    reg = LocalRegistry(config)

    _print(f"Publishing to local registry: {reg_path}")

    try:
        result = asyncio.run(reg.publish(pkg_path, verify=False))
        if result.status.value == "published":
            _print_success(f"Published {result.name}@{result.version}")
            _print(f"  Digest: {result.digest[:16]}...")
        else:
            _print_warning(f"Publish status: {result.status.value}")
    except Exception as e:
        _print_error(f"Publish failed: {e}")
        sys.exit(1)


@cli.command()
@click.argument("package_spec")
@click.option("--registry", "-r", default=None, help="Registry URL or local path.")
@click.option("--version", default=None, help="Specific version to install.")
def install(package_spec: str, registry: str | None, version: str | None) -> None:
    """Install a capability package from a registry.

    PACKAGE_SPEC is name[@version] (e.g. deploy-to-production@1.0.0).
    """
    reg_path = Path(registry) if registry else Path.home() / ".agentpkg" / "registry"
    config = RegistryConfig(storage_path=str(reg_path))
    reg = LocalRegistry(config)

    parts = package_spec.split("@")
    name = parts[0]
    ver = version or (parts[1] if len(parts) > 1 else None)

    _print(f"Installing {name}" + (f"@{ver}" if ver else " (latest)") + "...")

    try:
        result = asyncio.run(reg.pull(name, ver))
        if result:
            _print_success(f"Installed {name}")
            _print(f"  Path: {result}")
        else:
            _print_error(f"Package {package_spec} not found")
            sys.exit(1)
    except Exception as e:
        _print_error(f"Install failed: {e}")
        sys.exit(1)


@cli.command(name="run")
@click.argument("capability_name")
@click.option("--spec", "-s", default=None, help="Path to capability-spec.yaml.")
@click.option("--fail-closed", is_flag=True, default=True,
              help="Deny undeclared tools (default: True).")
@click.option("--fail-open", is_flag=True, help="Allow undeclared tools.")
def run_cmd(capability_name: str, spec: str | None, fail_closed: bool, fail_open: bool) -> None:
    """Run a capability under enforcement.

    CAPABILITY_NAME is the name of the loaded capability.
    """
    config = {"fail_closed": not fail_open}
    enforcer = RuntimeEnforcer(config=config)

    if spec:
        spec_path = Path(spec)
        if not spec_path.exists():
            _print_error(f"Spec file not found: {spec_path}")
            sys.exit(1)
        with open(spec_path) as f:
            spec_dict = yaml.safe_load(f)
    else:
        _print_error("Provide --spec <path> to capability-spec.yaml")
        sys.exit(1)

    try:
        loaded = enforcer.load_capability(spec_dict)
        _print_success(f"Loaded capability: {capability_name}")
        _print(f"  Trust level: {loaded.trust_level.value}")
        _print(f"  Tools: {len(enforcer._runtime_rules.get(capability_name, {}).get('tools', {}))}")
        _print(f"  Hooks: {len(enforcer._runtime_rules.get(capability_name, {}).get('hooks', {}))}")
        _print("\nCapability is now under enforcement.")
        _print("Use the SDK to make tool calls through the enforcer.")
    except ValueError as e:
        _print_error(str(e))
        sys.exit(1)


@cli.command()
@click.argument("capability_name")
@click.option("--limit", "-n", default=20, help="Number of events to show.")
@click.option("--registry", "-r", default=None, help="Registry path.")
def audit(capability_name: str, limit: int, registry: str | None) -> None:
    """Show audit trail for a capability.

    CAPABILITY_NAME is the name of the capability to audit.
    """
    reg_path = Path(registry) if registry else Path.home() / ".agentpkg" / "registry"
    audit_db = reg_path / "audit.db"

    if not audit_db.exists():
        _print_warning(f"No audit database found at {audit_db}")
        return

    bus = AuditBus(AuditCfg())
    _print(f"Audit trail for {capability_name} (last {limit} events):")

    if console:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Time", style="cyan", width=20)
        table.add_column("Type", style="magenta")
        table.add_column("Decision", style="green")
        table.add_column("Tool/Hook")
        table.add_column("Risk")
        _print(table)

    _print_warning("Full audit query requires SDK; CLI shows summary only")


@cli.command("mcp-scan")
@click.argument("config_path", type=click.Path(exists=True))
@click.option("--auto-fix", is_flag=True, help="Auto-fix low-risk issues.")
def mcp_scan(config_path: str, auto_fix: bool) -> None:
    """Scan an MCP server config for security issues.

    CONFIG_PATH is the path to mcp-config.json.
    """
    cfg_path = Path(config_path)
    adapter = MCPAdapter()

    with open(cfg_path) as f:
        config_dict = yaml.safe_load(f) if cfg_path.suffix in (".yaml", ".yml") else __import__("json").load(f)

    # Support both single-server and multi-server config formats
    if isinstance(config_dict, dict) and "servers" in config_dict:
        # Multi-server format: {"servers": {"name": {"command": "..."}, ...}}
        servers_data = config_dict["servers"]
        if isinstance(servers_data, dict):
            first_name = next(iter(servers_data))
            server_conf = servers_data[first_name]
            mcp_config = MCPConfig(server_name=first_name, **server_conf)
        else:
            mcp_config = MCPConfig(**config_dict)
    elif isinstance(config_dict, dict):
        mcp_config = MCPConfig(**config_dict)
    else:
        _print_error("Invalid config format")
        return

    _print(f"Scanning MCP config: {cfg_path}")

    result = adapter.scan_security(mcp_config)

    if console:
        table = Table(title="Security Scan Results", show_header=True, header_style="bold")
        table.add_column("Server", style="cyan")
        table.add_column("Risk", style="red")
        table.add_column("Issues")
        table.add_column("Recommendation")
        for server_name, info in result.details.items() if hasattr(result, "details") else []:
            risk = info.get("risk_level", "unknown")
            issues = ", ".join(info.get("issues", []))
            rec = info.get("recommendation", "")
            table.add_row(server_name, risk, issues, rec)
        _print(table)
    else:
        _print(f"Scan complete. Risk level: {result.overall_risk if hasattr(result, 'overall_risk') else 'N/A'}")

    if result.overall_risk == "high" if hasattr(result, "overall_risk") else False:
        _print_error("High-risk issues found. Review before packaging.")
    else:
        _print_success("Scan complete")


@cli.command("a2a-import")
@click.argument("agent_card_path", type=click.Path(exists=True))
@click.option("--output", "-o", default=None, help="Output directory for capability package.")
def a2a_import(agent_card_path: str, output: str | None) -> None:
    """Import an A2A Agent Card as a capability package.

    AGENT_CARD_PATH is the path to the agent-card.json file.
    """
    adapter = A2AAdapter()
    card_path = Path(agent_card_path)

    with open(card_path) as f:
        import json
        card_dict = json.load(f)

    _print(f"Importing A2A Agent Card: {card_path}")

    try:
        result = adapter.convert_agent_card(card_dict)
        _print_success(f"Converted agent card: {result.name}")
        _print(f"  Tools: {len(result.tools)}")
        _print(f"  Risk level: {result.risk_level}")

        if output:
            out_dir = Path(output) / result.name
            builder = CapabilityBuilder(output_dir=output)
            target = builder.init(result.name, template="full")
            _print_success(f"Created capability scaffold at {target}")
    except Exception as e:
        _print_error(f"Import failed: {e}")
        sys.exit(1)


@cli.command()
@click.argument("spec_path", type=click.Path(exists=True))
@click.option("--fix", is_flag=True, help="Auto-fix issues where possible.")
def lint(spec_path: str, fix: bool) -> None:
    """Lint a capability-spec.yaml for best practices.

    SPEC_PATH is the path to the capability-spec.yaml file.
    """
    path = Path(spec_path)
    with open(path) as f:
        spec_dict = yaml.safe_load(f)

    validator = SpecValidator()

    # Validate structure
    validation = validator.validate(spec_dict)
    if not validation.valid:
        _print_error("Validation errors:")
        for err in validation.errors:
            _print(f"  • {err}", style="red")
        sys.exit(1)

    # Run lint
    lint_results = validator.lint(spec_dict)

    if not lint_results:
        _print_success("No lint issues found")
        return

    if console:
        table = Table(title="Lint Results", show_header=True, header_style="bold")
        table.add_column("Severity", width=10)
        table.add_column("Rule", style="cyan")
        table.add_column("Message")
        table.add_column("Location", style="dim")

        for w in lint_results:
            sev_style = {"error": "bold red", "warning": "yellow", "info": "blue"}.get(w.severity.value, "white")
            table.add_row(
                f"[{sev_style}]{w.severity.value}[/{sev_style}]" if HAS_RICH else w.severity.value,
                w.rule,
                w.message,
                w.location or "-",
            )
        _print(table)
    else:
        for w in lint_results:
            prefix = {"error": "ERR", "warning": "WRN", "info": "INF"}.get(w.severity.value, "???")
            click.echo(f"  [{prefix}] {w.rule}: {w.message}")

    error_count = sum(1 for w in lint_results if w.severity.value == "error")
    warning_count = sum(1 for w in lint_results if w.severity.value == "warning")
    _print(f"\n{error_count} error(s), {warning_count} warning(s)")

    if error_count > 0:
        sys.exit(1)


@cli.command("list")
@click.option("--registry", "-r", default=None, help="Registry path.")
@click.option("--all", "show_all", is_flag=True, help="Show all versions.")
def list_cmd(registry: str | None, show_all: bool) -> None:
    """List installed capabilities."""
    reg_path = Path(registry) if registry else Path.home() / ".agentpkg" / "registry"
    config = RegistryConfig(storage_path=str(reg_path))
    reg = LocalRegistry(config)

    try:
        summaries = asyncio.run(reg.list_capabilities())
        if not summaries:
            _print("No capabilities installed")
            return

        if console:
            table = Table(title="Installed Capabilities", show_header=True, header_style="bold")
            table.add_column("Name", style="cyan")
            table.add_column("Version", style="green")
            table.add_column("Description", max_width=40)
            table.add_column("Signature")
            for s in summaries:
                table.add_row(s.name, s.version, s.description or "-", s.signature_status.value)
            _print(table)
        else:
            for s in summaries:
                click.echo(f"  {s.name}@{s.version} [{s.signature_status.value}]")
    except Exception as e:
        _print_warning(f"Could not list capabilities: {e}")


@cli.command("keygen")
@click.option("--output", "-o", default=".", help="Output directory for keys.")
@click.option("--algorithm", default="ed25519", type=click.Choice(["ed25519"]),
              help="Signing algorithm.")
def keygen(output: str, algorithm: str) -> None:
    """Generate a signing keypair."""
    signer = Signer()
    signing_key, verification_key = signer.generate_keypair()

    out_dir = Path(output)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        (out_dir / "signing-key.pem").write_bytes(signing_key.to_pem())
        (out_dir / "verification-key.pem").write_bytes(verification_key.to_pem())
        _print_success(f"Generated {algorithm} keypair in {out_dir}/")
        _print("  signing-key.pem     → keep private!")
        _print("  verification-key.pem → share publicly")
    except ImportError:
        (out_dir / "signing-key.bin").write_bytes(signing_key.key_bytes)
        (out_dir / "verification-key.bin").write_bytes(verification_key.key_bytes)
        _print_warning("cryptography library not installed, saved raw key bytes")
        _print(f"  Keys saved in {out_dir}/")


def _spinner(text: str):
    """Context manager for a spinner."""
    if HAS_RICH and console:
        return Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                       console=console, transient=True)
    else:
        return _DummyContext()


class _DummyContext:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def add_task(self, desc, **kw):
        pass


def main() -> None:
    cli()


if __name__ == "__main__":
    main()

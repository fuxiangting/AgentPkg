"""Capability specification validator and linter."""
from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from .models import (
    CapabilitySpec,
    ConstraintBlock,
    DataClassification,
    LintSeverity,
    LintWarning,
    RiskLevel,
    ToolDeclaration,
    ValidationResult,
)


class SpecValidator:
    """Validates and lints capability specifications."""

    def validate(self, spec_dict: dict) -> ValidationResult:
        """Validate spec structure, types, and required fields."""
        errors: list[str] = []
        warnings: list[str] = []

        try:
            CapabilitySpec(**spec_dict)
        except ValidationError as e:
            for err in e.errors():
                loc = ".".join(str(l) for l in err["loc"])
                errors.append(f"{loc}: {err['msg']} (type={err['type']})")
        except Exception as e:
            errors.append(f"Validation error: {e}")

        errors.extend(self._validate_required_fields(spec_dict))
        errors.extend(self._validate_enums(spec_dict))

        return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)

    def lint(self, spec_dict: dict) -> list[LintWarning]:
        """Run lint rules against the spec."""
        warnings: list[LintWarning] = []

        warnings.extend(self._lint_auto_enable_high_risk(spec_dict))
        warnings.extend(self._lint_destructive_without_approval(spec_dict))
        warnings.extend(self._lint_empty_capability(spec_dict))
        warnings.extend(self._lint_undeclared_denied_tools(spec_dict))
        warnings.extend(self._lint_priority_too_high(spec_dict))
        warnings.extend(self._lint_network_full_no_audit(spec_dict))
        warnings.extend(self._lint_filesystem_write_no_audit(spec_dict))
        warnings.extend(self._lint_critical_rate_limit_too_wide(spec_dict))

        return warnings

    def _validate_required_fields(self, spec: dict) -> list[str]:
        errors = []
        if "metadata" not in spec:
            errors.append("Missing required field: metadata")
        elif not isinstance(spec["metadata"], dict):
            errors.append("metadata must be an object")
        else:
            if "name" not in spec["metadata"]:
                errors.append("metadata.name is required")
            if "version" not in spec["metadata"]:
                errors.append("metadata.version is required")
        return errors

    def _validate_enums(self, spec: dict) -> list[str]:
        errors = []
        valid_risk_levels = {"low", "medium", "high", "critical"}
        valid_network = {"none", "restricted", "full"}
        valid_fs = {"none", "read-only", "read-write"}

        declares = spec.get("declares", {})
        for i, tool in enumerate(declares.get("tools", [])):
            if "riskLevel" in tool and tool["riskLevel"] not in valid_risk_levels:
                errors.append(f"tools[{i}].riskLevel must be one of {valid_risk_levels}")

        constraints = spec.get("constraints", {})
        if "networkAccess" in constraints and constraints["networkAccess"] not in valid_network:
            errors.append(f"constraints.networkAccess must be one of {valid_network}")
        if "fileSystemAccess" in constraints and constraints["fileSystemAccess"] not in valid_fs:
            errors.append(f"constraints.fileSystemAccess must be one of {valid_fs}")

        return errors

    def _lint_auto_enable_high_risk(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        lifecycle = spec.get("lifecycle", {})
        declares = spec.get("declares", {})

        if lifecycle.get("autoEnable", False):
            for i, tool in enumerate(declares.get("tools", [])):
                if tool.get("riskLevel") in ("high", "critical"):
                    warnings.append(LintWarning(
                        rule="auto-enable-high-risk",
                        message=f"autoEnable=true with high/critical risk tool '{tool.get('name')}'",
                        severity=LintSeverity.WARNING,
                        location=f"declares.tools[{i}]"
                    ))
        return warnings

    def _lint_destructive_without_approval(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        for i, tool in enumerate(spec.get("declares", {}).get("tools", [])):
            if tool.get("destructive", False) and not tool.get("requiresApproval", False):
                warnings.append(LintWarning(
                    rule="destructive-without-approval",
                    message=f"Destructive tool '{tool.get('name')}' requires requiresApproval=true",
                    severity=LintSeverity.ERROR,
                    location=f"declares.tools[{i}]"
                ))
        return warnings

    def _lint_empty_capability(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        declares = spec.get("declares", {})
        tools = declares.get("tools", [])
        hooks = declares.get("hooks", [])
        prompts = declares.get("promptFragments", [])
        mem_hooks = declares.get("memoryHooks", [])

        if not any([tools, hooks, prompts, mem_hooks]):
            warnings.append(LintWarning(
                rule="empty-capability",
                message="Capability declares no tools, hooks, promptFragments, or memoryHooks",
                severity=LintSeverity.WARNING,
                location="declares"
            ))
        return warnings

    def _lint_undeclared_denied_tools(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        declares = spec.get("declares", {})
        constraints = spec.get("constraints", {})

        declared_names = {t["name"] for t in declares.get("tools", [])}
        denied = constraints.get("deniedTools", [])

        for denied_tool in denied:
            if denied_tool not in declared_names:
                warnings.append(LintWarning(
                    rule="undeclared-denied-tool",
                    message=f"deniedTools contains '{denied_tool}' but it is not declared",
                    severity=LintSeverity.WARNING,
                    location="constraints.deniedTools"
                ))
        return warnings

    def _lint_priority_too_high(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        lifecycle = spec.get("lifecycle", {})
        priority = lifecycle.get("defaultPriority", 50)

        if priority > 80:
            warnings.append(LintWarning(
                rule="priority-too-high",
                message=f"defaultPriority={priority} exceeds recommended maximum of 80",
                severity=LintSeverity.WARNING,
                location="lifecycle.defaultPriority"
            ))
        return warnings

    def _lint_network_full_no_audit(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        constraints = spec.get("constraints", {})
        audit = spec.get("audit", {})

        if constraints.get("networkAccess") == "full" and not audit.get("logLevel"):
            warnings.append(LintWarning(
                rule="network-full-no-audit",
                message="networkAccess=full requires audit.logLevel to be set",
                severity=LintSeverity.ERROR,
                location="constraints.networkAccess"
            ))
        return warnings

    def _lint_filesystem_write_no_audit(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        constraints = spec.get("constraints", {})
        audit = spec.get("audit", {})

        if constraints.get("fileSystemAccess") == "read-write" and not audit.get("logLevel"):
            warnings.append(LintWarning(
                rule="fs-write-no-audit",
                message="fileSystemAccess=read-write requires audit.logLevel to be set",
                severity=LintSeverity.ERROR,
                location="constraints.fileSystemAccess"
            ))
        return warnings

    def _lint_critical_rate_limit_too_wide(self, spec: dict) -> list[LintWarning]:
        warnings: list[LintWarning] = []
        for i, tool in enumerate(spec.get("declares", {}).get("tools", [])):
            if tool.get("riskLevel") == "critical":
                rate = tool.get("rateLimit", {})
                max_calls = rate.get("maxCalls", 100) if rate else 100
                if max_calls > 10:
                    warnings.append(LintWarning(
                        rule="critical-rate-limit-wide",
                        message=f"Critical tool '{tool.get('name')}' rateLimit.maxCalls={max_calls} may be too permissive",
                        severity=LintSeverity.WARNING,
                        location=f"declares.tools[{i}].rateLimit"
                    ))
        return warnings

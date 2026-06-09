"""Policy models for evaluation and admission control."""
from __future__ import annotations

from pydantic import BaseModel, Field


class PolicyRule(BaseModel):
    """A policy rule for capability evaluation."""
    name: str
    description: str = ""
    severity: str = "warn"  # deny | warn | allow
    condition: str
    message: str = ""


class PolicyDecision(BaseModel):
    """Result of policy evaluation."""
    allowed: bool
    denials: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    conditions: list[str] = Field(default_factory=list)


class AdmissionDecision(BaseModel):
    """Admission control decision."""
    admitted: bool
    trust_level: str = "unsigned"
    denials: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    canary: bool = False


class DelegationPolicy(BaseModel):
    """Delegation policy for cross-agent capability sharing."""
    allow_delegation: bool = True
    max_depth: int = 2
    require_approval: bool = False
    allowed_targets: list[str] = Field(default_factory=list)

"""Enforcer data models for AgentPkg."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TrustLevel(str, Enum):
    UNSIGNED = "unsigned"
    SIGNED = "signed"
    VERIFIED = "verified"
    AUDITED = "audited"


class AuditEvent(BaseModel):
    timestamp: datetime
    event_type: str
    capability: str
    version: str | None = None
    tool: str | None = None
    hook: str | None = None
    action: str | None = None
    target: str | None = None
    params: dict[str, Any] | None = None
    decision: str
    reason: str | None = None
    risk_level: str | None = None
    session_id: str | None = None


class EnforcementDecision(BaseModel):
    allowed: bool
    reason: str
    modified_params: dict[str, Any] | None = None
    audit_event: AuditEvent | None = None
    risk_level: str = RiskLevel.LOW.value


class LoadedCapability(BaseModel):
    spec: dict[str, Any]
    loaded_at: datetime
    trust_level: TrustLevel
    session_count: int = 0


class SandboxHandle(BaseModel):
    capability_name: str
    sandbox_id: str
    resource_limits: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ExecutionResult(BaseModel):
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False

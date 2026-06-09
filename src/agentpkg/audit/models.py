"""Audit event models for structured audit logging."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class AuditEvent(BaseModel):
    """A structured audit event."""
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_type: str
    capability: str
    version: str = ""
    session_id: str = ""
    trace_id: str = ""
    payload: dict = Field(default_factory=dict)
    risk_level: str | None = None


class AuditQuery(BaseModel):
    """Query filters for audit events."""
    event_types: list[str] | None = None
    capability: str | None = None
    since: datetime | None = None
    until: datetime | None = None
    session_id: str | None = None
    limit: int = 100


class AuditConfig(BaseModel):
    """Audit configuration."""
    enabled: bool = True
    backend: Literal["sqlite", "postgres", "otlp"] = "sqlite"
    storage_path: str = "/tmp/agentpkg/audit"
    retention_days: int = 90
    otlp_endpoint: str | None = None
    export_formats: list[str] = Field(default_factory=lambda: ["json"])

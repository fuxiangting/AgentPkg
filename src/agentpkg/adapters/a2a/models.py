"""A2A adapter models."""
from __future__ import annotations

from pydantic import BaseModel, Field


class AgentCard(BaseModel):
    """A2A Agent Card describing agent capabilities."""
    name: str
    url: str
    description: str = ""
    capabilities: list[str] = Field(default_factory=list)
    version: str = "1.0.0"
    provider: str = ""
    authentication: dict | None = None


class CapabilitySummary(BaseModel):
    """Summary of a discovered capability."""
    name: str
    version: str
    description: str = ""
    provider: str = ""
    trust_level: str = "unsigned"

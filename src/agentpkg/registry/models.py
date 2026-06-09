"""Registry data models for AgentPkg."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, Field


class SignatureStatus(str, Enum):
    UNSIGNED = "unsigned"
    SIGNED = "signed"
    VERIFIED = "verified"
    AUDITED = "audited"


class PublishStatus(str, Enum):
    PUBLISHED = "published"
    YANKED = "yanked"
    DEPRECATED = "deprecated"


class RegistryBackend(str, Enum):
    LOCAL = "local"
    REMOTE = "remote"


class CapabilitySummary(BaseModel):
    name: str
    version: str
    description: str | None = None
    author: str | None = None
    tags: list[str] = Field(default_factory=list)
    signature_status: SignatureStatus = SignatureStatus.UNSIGNED
    published_at: datetime
    size_bytes: int | None = None


class PublishResult(BaseModel):
    name: str
    version: str
    digest: str
    status: PublishStatus = PublishStatus.PUBLISHED
    warnings: list[str] = Field(default_factory=list)


class SearchResult(BaseModel):
    items: list[CapabilitySummary]
    total_count: int
    query: str


class RegistryConfig(BaseModel):
    backend: RegistryBackend = RegistryBackend.LOCAL
    storage_path: str = "./.agentpkg/storage"
    auth_token: str | None = None
    verify_signatures: bool = True
    cache_path: str = "./.agentpkg/cache"

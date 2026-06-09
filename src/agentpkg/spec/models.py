"""Capability specification data models using Pydantic v2."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any

from pydantic import BaseModel, Field, field_validator


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TriggerType(str, Enum):
    BEFORE_TOOL_CALL = "before_tool_call"
    AFTER_TOOL_CALL = "after_tool_call"
    ON_ERROR = "on_error"
    ON_LOAD = "on_load"


class MemoryOperation(str, Enum):
    ENCODE = "encode"
    RECALL = "recall"
    CONSOLIDATE = "consolidate"
    FORGET = "forget"
    REFLECT = "reflect"


class MemoryEvent(str, Enum):
    TOOL_SUCCESS = "tool_success"
    TOOL_FAILURE = "tool_failure"
    HOOK_FIRE = "hook_fire"


class InjectTarget(str, Enum):
    SYSTEM_PROMPT = "system_prompt"
    USER_PROMPT = "user_prompt"


class NetworkAccess(str, Enum):
    NONE = "none"
    RESTRICTED = "restricted"
    FULL = "full"


class FileSystemAccess(str, Enum):
    NONE = "none"
    READ_ONLY = "read-only"
    READ_WRITE = "read-write"


class Sensitivity(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class LogLevel(str, Enum):
    MINIMAL = "minimal"
    STANDARD = "standard"
    DETAILED = "detailed"


class DataType(str, Enum):
    CONFIG = "config"
    CREDENTIALS = "credentials"
    DEPLOYMENT_STATUS = "deployment-status"
    USER_DATA = "user-data"


class ParamDef(BaseModel):
    name: str
    type: str = "string"
    required: bool = False
    default: Any | None = None
    description: str | None = None


class RateLimit(BaseModel):
    maxCalls: int = Field(alias="maxCalls", default=100)
    windowMinutes: int = Field(alias="windowMinutes", default=60)


class ToolDeclaration(BaseModel):
    name: str
    description: str
    parameters: list[ParamDef] = Field(default_factory=list)
    riskLevel: RiskLevel = RiskLevel.LOW
    requiresApproval: bool = False
    rateLimit: RateLimit | None = None
    destructive: bool = False

    @field_validator("parameters", mode="before")
    @classmethod
    def parse_parameters(cls, v: Any) -> list[ParamDef]:
        if isinstance(v, list):
            return [ParamDef(**p) if isinstance(p, dict) else p for p in v]
        return v


class HookDeclaration(BaseModel):
    name: str
    trigger: TriggerType
    selector: str | None = None
    action: str
    priority: int = 50


class PromptFragment(BaseModel):
    name: str
    description: str
    inject: InjectTarget
    condition: str | None = None


class MemoryHook(BaseModel):
    event: MemoryEvent
    selector: str | None = None
    operation: MemoryOperation
    content: str | None = None


class ConstraintBlock(BaseModel):
    deniedTools: list[str] = Field(default_factory=list, alias="deniedTools")
    deniedNamespaces: list[str] = Field(default_factory=list, alias="deniedNamespaces")
    maxExecutionTime: int | None = Field(default=None, alias="maxExecutionTime")
    networkAccess: NetworkAccess = NetworkAccess.RESTRICTED
    fileSystemAccess: FileSystemAccess = FileSystemAccess.READ_ONLY
    envVarAccess: list[str] = Field(default_factory=list, alias="envVarAccess")


class DataSensitivityItem(BaseModel):
    type: DataType | str
    sensitivity: Sensitivity
    handling: str | None = None


class DataClassification(BaseModel):
    inputs: list[DataSensitivityItem] = Field(default_factory=list)
    outputs: list[DataSensitivityItem] = Field(default_factory=list)


class AuditConfig(BaseModel):
    logLevel: LogLevel = LogLevel.STANDARD
    retentionDays: int = Field(default=90, alias="retentionDays")
    exportTo: list[str] = Field(default_factory=list, alias="exportTo")


class CanaryConfig(BaseModel):
    enabled: bool = False
    rolloutPercent: int = Field(default=10, alias="rolloutPercent")


class LifecycleConfig(BaseModel):
    autoEnable: bool = Field(default=False, alias="autoEnable")
    defaultPriority: int = Field(default=50, alias="defaultPriority")
    canary: CanaryConfig | None = None
    rollbackOnFailure: bool = Field(default=True, alias="rollbackOnFailure")
    deprecationNotice: str | None = Field(default=None, alias="deprecationNotice")
    sunsetDate: str | None = Field(default=None, alias="sunsetDate")


class CapabilityConstraint(BaseModel):
    name: str
    version: str


class Compatibility(BaseModel):
    agentFramework: str | None = Field(default=None, alias="agentFramework")
    runtime: str | None = None
    capabilities: list[CapabilityConstraint] = Field(default_factory=list)


class CapabilityMetadata(BaseModel):
    name: str
    version: str
    description: str | None = None
    author: str | None = None
    license: str | None = None
    repository: str | None = None
    tags: list[str] = Field(default_factory=list)


class CapabilitySignature(BaseModel):
    algorithm: str
    certificate: str | None = None
    digest: str | None = None


class CapabilityDeclarations(BaseModel):
    tools: list[ToolDeclaration] = Field(default_factory=list)
    hooks: list[HookDeclaration] = Field(default_factory=list)
    promptFragments: list[PromptFragment] = Field(default_factory=list, alias="promptFragments")
    memoryHooks: list[MemoryHook] = Field(default_factory=list, alias="memoryHooks")


class CapabilitySpec(BaseModel):
    apiVersion: str = Field(default="v1", alias="apiVersion")
    kind: str = Field(default="Capability", alias="kind")
    metadata: CapabilityMetadata
    signature: CapabilitySignature | None = None
    compatibility: Compatibility | None = None
    declares: CapabilityDeclarations | None = None
    constraints: ConstraintBlock | None = None
    dataClassification: DataClassification | None = Field(default=None, alias="dataClassification")
    audit: AuditConfig | None = None
    lifecycle: LifecycleConfig | None = None

    model_config = {"populate_by_name": True}


class ValidationResult(BaseModel):
    valid: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class LintSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class LintWarning(BaseModel):
    rule: str
    message: str
    severity: LintSeverity
    location: str | None = None

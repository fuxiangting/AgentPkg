"""Sandbox management for capability execution."""
from __future__ import annotations

import resource
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentpkg.enforcer.models import ExecutionResult, SandboxHandle


class SandboxManager:
    """Manages execution sandboxes for capability code."""

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self._handles: dict[str, SandboxHandle] = {}

    def create_sandbox(
        self, capability_name: str, spec_dict: dict
    ) -> SandboxHandle:
        """Create a sandbox with resource limits based on spec."""
        constraints = spec_dict.get("constraints", {})
        max_time = constraints.get("maxExecutionTime", 300)
        network = constraints.get("networkAccess", "restricted")
        fs_access = constraints.get("fileSystemAccess", "read-only")

        limits: dict[str, Any] = {
            "max_execution_time": max_time,
            "network_access": network,
            "fs_access": fs_access,
            "memory_mb": self.config.get("default_memory_mb", 512),
        }

        sandbox_id = str(uuid.uuid4())[:8]
        handle = SandboxHandle(
            capability_name=capability_name,
            sandbox_id=sandbox_id,
            resource_limits=limits,
            created_at=datetime.now(timezone.utc),
        )
        self._handles[sandbox_id] = handle
        return handle

    def execute(
        self,
        handle: SandboxHandle,
        code: str,
        timeout: int | None = None,
    ) -> ExecutionResult:
        """Execute code in a sandboxed environment."""
        if timeout is None:
            timeout = handle.resource_limits.get("max_execution_time", 300)

        if handle.sandbox_id not in self._handles:
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr="Sandbox not found",
                duration_ms=0,
                timed_out=False,
            )

        import time
        start = time.monotonic()

        try:
            result = subprocess.run(
                ["python", "-c", code],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self._get_sandbox_env(handle),
            )
            duration = int((time.monotonic() - start) * 1000)
            return ExecutionResult(
                exit_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                duration_ms=duration,
                timed_out=False,
            )
        except subprocess.TimeoutExpired:
            duration = int((time.monotonic() - start) * 1000)
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=f"Execution timed out after {timeout}s",
                duration_ms=duration,
                timed_out=True,
            )
        except Exception as e:
            duration = int((time.monotonic() - start) * 1000)
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=str(e),
                duration_ms=duration,
                timed_out=False,
            )

    def _get_sandbox_env(self, handle: SandboxHandle) -> dict:
        base_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp",
        }
        network = handle.resource_limits.get("network_access", "restricted")
        if network == "none":
            base_env["http_proxy"] = ""
            base_env["https_proxy"] = ""
            base_env["HTTP_PROXY"] = ""
            base_env["HTTPS_PROXY"] = ""
        return base_env

    def destroy(self, handle: SandboxHandle) -> None:
        """Destroy a sandbox and clean up resources."""
        if handle.sandbox_id in self._handles:
            del self._handles[handle.sandbox_id]

    def get_active_sandboxes(self) -> list[SandboxHandle]:
        """List all active sandbox handles."""
        return list(self._handles.values())

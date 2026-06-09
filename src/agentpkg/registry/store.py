"""Storage backends for content-addressable storage."""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from pathlib import Path


class StorageBackend(ABC):
    """Abstract base class for content-addressable storage backends."""

    @abstractmethod
    async def write_blob(self, digest: str, data: bytes) -> None:
        """Write a blob to storage."""
        pass

    @abstractmethod
    async def read_blob(self, digest: str) -> bytes:
        """Read a blob from storage."""
        pass

    @abstractmethod
    async def list_blobs(self, prefix: str | None = None) -> list[str]:
        """List blobs, optionally filtered by prefix."""
        pass

    @abstractmethod
    async def delete_blob(self, digest: str) -> bool:
        """Delete a blob from storage. Returns True if deleted."""
        pass

    @abstractmethod
    async def blob_exists(self, digest: str) -> bool:
        """Check if a blob exists."""
        pass


class LocalStorage(StorageBackend):
    """Filesystem-based CAS storage."""

    def __init__(self, storage_path: str | Path):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)

    def _get_blob_path(self, digest: str) -> Path:
        prefix = digest[:2]
        return self.storage_path / prefix / digest[2:]

    async def write_blob(self, digest: str, data: bytes) -> None:
        blob_path = self._get_blob_path(digest)
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        blob_path.write_bytes(data)

    async def read_blob(self, digest: str) -> bytes:
        blob_path = self._get_blob_path(digest)
        if not blob_path.exists():
            raise FileNotFoundError(f"Blob {digest} not found")
        return blob_path.read_bytes()

    async def list_blobs(self, prefix: str | None = None) -> list[str]:
        blobs = []
        search_path = self.storage_path
        if prefix:
            prefix_path = self.storage_path / prefix[:2]
            if prefix_path.exists():
                search_path = prefix_path
        if not search_path.exists():
            return []
        for item in search_path.rglob("*"):
            if item.is_file():
                rel_path = item.relative_to(self.storage_path)
                blob_digest = f"{rel_path.parts[0]}{rel_path.name}"
                blobs.append(blob_digest)
        return blobs

    async def delete_blob(self, digest: str) -> bool:
        blob_path = self._get_blob_path(digest)
        if blob_path.exists():
            blob_path.unlink()
            return True
        return False

    async def blob_exists(self, digest: str) -> bool:
        return self._get_blob_path(digest).exists()

    @staticmethod
    def compute_digest(data: bytes) -> str:
        """Compute SHA256 digest of data."""
        return hashlib.sha256(data).hexdigest()


class RemoteStorage(StorageBackend):
    """HTTP/S3 remote storage backend (stub implementation)."""

    def __init__(
        self,
        endpoint: str,
        bucket: str | None = None,
        auth_token: str | None = None,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.bucket = bucket
        self.auth_token = auth_token

    def _get_blob_url(self, digest: str) -> str:
        base = f"{self.endpoint}/{self.bucket}" if self.bucket else self.endpoint
        return f"{base}/blobs/{digest}"

    async def write_blob(self, digest: str, data: bytes) -> None:
        raise NotImplementedError("Remote write not implemented in stub")

    async def read_blob(self, digest: str) -> bytes:
        raise NotImplementedError("Remote read not implemented in stub")

    async def list_blobs(self, prefix: str | None = None) -> list[str]:
        raise NotImplementedError("Remote listing not implemented in stub")

    async def delete_blob(self, digest: str) -> bool:
        raise NotImplementedError("Remote delete not implemented in stub")

    async def blob_exists(self, digest: str) -> bool:
        raise NotImplementedError("Remote existence check not implemented in stub")

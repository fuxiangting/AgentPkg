"""Local registry implementation using SQLite."""
from __future__ import annotations

import json
import zipfile
import yaml
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite

from agentpkg.registry.models import (
    CapabilitySummary,
    PublishResult,
    PublishStatus,
    RegistryConfig,
    SearchResult,
    SignatureStatus,
)
from agentpkg.registry.store import LocalStorage, StorageBackend
from agentpkg.spec.models import CapabilitySpec


class LocalRegistry:
    """SQLite-backed local capability registry."""

    def __init__(self, config: RegistryConfig):
        self.config = config
        self.storage: StorageBackend = LocalStorage(config.storage_path)
        self.cache_path = Path(config.cache_path)
        self.cache_path.mkdir(parents=True, exist_ok=True)
        self.db_path = self.storage.storage_path / "registry.db"
        self._db_initialized = False

    async def _get_db(self) -> aiosqlite.Connection:
        if not self._db_initialized:
            await self._init_db()
            self._db_initialized = True
        db = await aiosqlite.connect(str(self.db_path))
        db.row_factory = aiosqlite.Row
        return db

    async def _init_db(self) -> None:
        """Initialize SQLite schema."""
        db = await aiosqlite.connect(str(self.db_path))
        try:
            await db.executescript("""
                CREATE TABLE IF NOT EXISTS capabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    description TEXT,
                    author TEXT,
                    license TEXT,
                    repository TEXT,
                    signature_status TEXT DEFAULT 'unsigned',
                    digest TEXT NOT NULL,
                    bundle_size INTEGER,
                    spec_yaml TEXT,
                    published_at TEXT NOT NULL,
                    yanked INTEGER DEFAULT 0,
                    deprecated INTEGER DEFAULT 0,
                    deprecation_notice TEXT,
                    UNIQUE(name, version)
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS capabilities_fts USING fts5(
                    name, description, author,
                    content='capabilities',
                    content_rowid='id'
                );

                CREATE TABLE IF NOT EXISTS capability_tags (
                    capability_id INTEGER NOT NULL,
                    tag TEXT NOT NULL,
                    FOREIGN KEY (capability_id) REFERENCES capabilities(id),
                    PRIMARY KEY (capability_id, tag)
                );

                CREATE TRIGGER IF NOT EXISTS capabilities_ai AFTER INSERT ON capabilities BEGIN
                    INSERT INTO capabilities_fts(rowid, name, description, author)
                    VALUES (new.id, new.name, new.description, new.author);
                END;

                CREATE TRIGGER IF NOT EXISTS capabilities_ad AFTER DELETE ON capabilities BEGIN
                    DELETE FROM capabilities_fts WHERE rowid = old.id;
                END;
            """)
            await db.commit()
        finally:
            await db.close()

    async def initialize(self) -> None:
        """Initialize the registry."""
        await self._init_db()

    async def publish(self, bundle_path: Path, verify: bool = True) -> PublishResult:
        """Publish a capability bundle to the registry."""
        await self._init_db()
        warnings = []

        with zipfile.ZipFile(bundle_path, "r") as zf:
            spec_yaml = zf.read("capability-spec.yaml").decode("utf-8")
            spec_dict = yaml.safe_load(spec_yaml)
            spec = CapabilitySpec(**spec_dict)

            if verify and self.config.verify_signatures:
                if not spec.signature:
                    warnings.append("Capability is not signed")
                elif spec.signature.digest:
                    bundle_data = bundle_path.read_bytes()
                    import hashlib
                    computed = hashlib.sha256(bundle_data).hexdigest()
                    if computed != spec.signature.digest:
                        raise ValueError("Bundle digest mismatch")

            bundle_data = bundle_path.read_bytes()
            digest = LocalStorage.compute_digest(bundle_data)

            await self.storage.write_blob(digest, bundle_data)

        db = await self._get_db()
        try:
            now = datetime.now(timezone.utc).isoformat()
            await db.execute("""
                INSERT OR REPLACE INTO capabilities
                (name, version, description, author, license, repository,
                 signature_status, digest, bundle_size, spec_yaml, published_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                spec.metadata.name,
                spec.metadata.version,
                spec.metadata.description,
                spec.metadata.author,
                spec.metadata.license,
                spec.metadata.repository,
                self._get_signature_status(spec),
                digest,
                len(bundle_data),
                spec_yaml,
                now,
            ))
            cursor = await db.execute(
                "SELECT id FROM capabilities WHERE name = ? AND version = ?",
                (spec.metadata.name, spec.metadata.version)
            )
            cap_row = await cursor.fetchone()
            cap_id = cap_row[0] if cap_row else None

            for tag in spec.metadata.tags:
                await db.execute(
                    "INSERT OR IGNORE INTO capability_tags (capability_id, tag) VALUES (?, ?)",
                    (cap_id, tag)
                )
            await db.commit()
        finally:
            await db.close()

        return PublishResult(
            name=spec.metadata.name,
            version=spec.metadata.version,
            digest=digest,
            status=PublishStatus.PUBLISHED,
            warnings=warnings,
        )

    def _get_signature_status(self, spec: CapabilitySpec) -> str:
        if not spec.signature:
            return SignatureStatus.UNSIGNED.value
        if spec.signature.certificate:
            return SignatureStatus.VERIFIED.value
        return SignatureStatus.SIGNED.value

    async def pull(self, name: str, version: str = "latest") -> Path:
        """Pull a capability bundle from the registry."""
        db = await self._get_db()
        try:
            if version == "latest":
                cursor = await db.execute("""
                    SELECT digest, yanked FROM capabilities
                    WHERE name = ?
                    ORDER BY published_at DESC LIMIT 1
                """, (name,))
            else:
                cursor = await db.execute("""
                    SELECT digest, yanked FROM capabilities
                    WHERE name = ? AND version = ?
                """, (name, version))

            row = await cursor.fetchone()

            if not row:
                raise FileNotFoundError(f"Capability {name}@{version} not found")

            digest = row[0]
            yanked = row[1]

            if yanked:
                raise ValueError(f"Capability {name}@{version} has been yanked")

            cache_file = self.cache_path / f"{name}-{version}.apkg"

            if not cache_file.exists():
                blob_data = await self.storage.read_blob(digest)
                cache_file.write_bytes(blob_data)

            return cache_file
        finally:
            await db.close()

    async def search(
        self,
        query: str,
        tags: list[str] | None = None,
        limit: int = 20,
    ) -> SearchResult:
        """Search capabilities using FTS5 and tag filtering."""
        db = await self._get_db()
        try:
            base_query = """
                SELECT c.name, c.version, c.description, c.author,
                       c.signature_status, c.published_at, c.bundle_size
                FROM capabilities c
            """
            params: list = []
            conditions = ["c.yanked = 0"]

            if query:
                conditions.append("(c.name LIKE ? OR c.description LIKE ? OR c.author LIKE ?)")
                params.extend([f"%{query}%", f"%{query}%", f"%{query}%"])

            if tags:
                placeholders = ",".join("?" * len(tags))
                conditions.append(f"c.id IN (SELECT capability_id FROM capability_tags WHERE tag IN ({placeholders}))")
                params.extend(tags)

            where_clause = " AND ".join(conditions)

            count_query = f"""
                SELECT COUNT(*) FROM capabilities c WHERE {where_clause}
            """
            cursor = await db.execute(count_query, params)
            count_row = await cursor.fetchone()
            total = count_row[0] if count_row else 0

            search_query = f"""
                {base_query}
                WHERE {where_clause}
                ORDER BY c.published_at DESC
                LIMIT ?
            """
            params.append(limit)
            cursor = await db.execute(search_query, params)
            rows = await cursor.fetchall()

            items = []
            for row in rows:
                cursor2 = await db.execute(
                    "SELECT tag FROM capability_tags WHERE capability_id = (SELECT id FROM capabilities WHERE name = ? AND version = ?)",
                    (row[0], row[1])
                )
                tag_rows = await cursor2.fetchall()
                items.append(CapabilitySummary(
                    name=row[0],
                    version=row[1],
                    description=row[2],
                    author=row[3],
                    tags=[t[0] for t in tag_rows],
                    signature_status=SignatureStatus(row[4]),
                    published_at=datetime.fromisoformat(row[5]),
                    size_bytes=row[6],
                ))

            return SearchResult(items=items, total_count=total, query=query)
        finally:
            await db.close()

    async def yank(self, name: str, version: str) -> None:
        """Mark a capability version as yanked (unsafe)."""
        db = await self._get_db()
        try:
            await db.execute(
                "UPDATE capabilities SET yanked = 1 WHERE name = ? AND version = ?",
                (name, version)
            )
            await db.commit()
        finally:
            await db.close()

    async def deprecate(self, name: str, version: str, notice: str) -> None:
        """Mark a capability version as deprecated."""
        db = await self._get_db()
        try:
            await db.execute(
                "UPDATE capabilities SET deprecated = 1, deprecation_notice = ? WHERE name = ? AND version = ?",
                (notice, name, version)
            )
            await db.commit()
        finally:
            await db.close()

    async def list_versions(self, name: str) -> list[str]:
        """List all versions of a capability."""
        db = await self._get_db()
        try:
            cursor = await db.execute(
                "SELECT version FROM capabilities WHERE name = ? ORDER BY published_at DESC",
                (name,)
            )
            rows = await cursor.fetchall()
            return [r[0] for r in rows]
        finally:
            await db.close()

    async def get_summary(self, name: str, version: str) -> CapabilitySummary | None:
        """Get a capability summary."""
        db = await self._get_db()
        try:
            cursor = await db.execute("""
                SELECT name, version, description, author, signature_status,
                       published_at, bundle_size FROM capabilities
                WHERE name = ? AND version = ?
            """, (name, version))
            row = await cursor.fetchone()

            if not row:
                return None

            cursor2 = await db.execute(
                "SELECT tag FROM capability_tags WHERE capability_id = (SELECT id FROM capabilities WHERE name = ? AND version = ?)",
                (name, version)
            )
            tag_rows = await cursor2.fetchall()

            return CapabilitySummary(
                name=row[0],
                version=row[1],
                description=row[2],
                author=row[3],
                tags=[t[0] for t in tag_rows],
                signature_status=SignatureStatus(row[4]),
                published_at=datetime.fromisoformat(row[5]),
                size_bytes=row[6],
            )
        finally:
            await db.close()

    async def list_capabilities(self) -> list[CapabilitySummary]:
        """List all capabilities in the registry (latest version of each)."""
        db = await self._get_db()
        try:
            cursor = await db.execute("""
                SELECT c.name, c.version, c.description, c.author,
                       c.signature_status, c.published_at, c.bundle_size
                FROM capabilities c
                INNER JOIN (
                    SELECT name, MAX(published_at) as latest
                    FROM capabilities
                    WHERE yanked = 0 AND deprecated = 0
                    GROUP BY name
                ) latest ON c.name = latest.name AND c.published_at = latest.latest
                ORDER BY c.name
            """)
            rows = await cursor.fetchall()
            results: list[CapabilitySummary] = []
            for row in rows:
                results.append(CapabilitySummary(
                    name=row[0],
                    version=row[1],
                    description=row[2],
                    author=row[3],
                    signature_status=SignatureStatus(row[4]),
                    published_at=datetime.fromisoformat(row[5]),
                    size_bytes=row[6],
                ))
            return results
        finally:
            await db.close()


def yaml_to_dict(yaml_str: str) -> dict:
    """Simple YAML to dict conversion for spec parsing."""
    import re
    result = {}
    lines = yaml_str.strip().split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith(" ") or line.startswith("\t"):
            i += 1
            continue
        if ":" in line:
            key, rest = line.split(":", 1)
            key = key.strip()
            if rest.strip() == "":
                j = i + 1
                indent = len(lines[j]) - len(lines[j].lstrip()) if j < len(lines) else 0
                nested = {}
                while j < len(lines):
                    if lines[j].strip() == "":
                        j += 1
                        continue
                    next_indent = len(lines[j]) - len(lines[j].lstrip())
                    if next_indent <= indent and lines[j].strip():
                        break
                    if lines[j].strip().startswith("- "):
                        items = []
                        while j < len(lines):
                            if lines[j].strip().startswith("- "):
                                val = lines[j].strip()[1:].strip()
                                if val.startswith("{") and val.endswith("}"):
                                    items.append(json.loads(val.replace("'", '"')))
                                elif ":" in val:
                                    k, v = val.split(":", 1)
                                    items.append({k.strip(): v.strip().strip("'\"")})
                                else:
                                    items.append(val.strip("'\""))
                                j += 1
                            else:
                                break
                        result[key] = items
                        i = j - 1
                        break
                    elif ":" in lines[j]:
                        k, v = lines[j].strip().split(":", 1)
                        v = v.strip().strip("'\"")
                        nested[k.strip()] = v
                        j += 1
                    else:
                        j += 1
                if nested and key not in result:
                    result[key] = nested
            else:
                val = rest.strip().strip("'\"")
                if val.startswith("["):
                    val = [v.strip().strip("'\"") for v in val[1:-1].split(",")]
                result[key] = val
        i += 1
    return result
